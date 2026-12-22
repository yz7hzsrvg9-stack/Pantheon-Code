import Foundation
import CryptoKit

/// A standalone PEF import. Ghidra owns PEF relocation and function discovery;
/// this path retains the original file and labels the resulting C experimental.
enum PharosPEF {
    enum Invalid: LocalizedError {
        case malformed, unsupported, engine, output, noFunctions, stopped
        var errorDescription: String? {
            switch self {
            case .malformed: return "The PEF header or section table is malformed."
            case .unsupported: return "This PEF architecture or version is not supported."
            case .engine: return "The PEF analysis engine could not run. Check the log for details."
            case .output: return "PEF analysis did not produce a result. Check the log or try an executable address."
            case .noFunctions: return "No functions were discovered. Reopen the file and enter an analysis address."
            case .stopped: return "Analysis was stopped."
            }
        }
    }
    enum Architecture: String {
        case powerPC = "pwpc", m68k = "m68k"
        var label: String { self == .powerPC ? "PowerPC" : "68K" }
        var profile: String { self == .powerPC ? "pharos.ppc32be.pef.v1" : "pharos.m68k.pef.v1" }
        static func from(profile: String) -> Self? { [Self.powerPC, .m68k].first { $0.profile == profile } }
        var alignment: UInt64 { self == .powerPC ? 4 : 2 }
        var language: String { self == .powerPC ? "PowerPC:BE:32:default" : "68000:BE:32:default" }
    }
    static func detect(_ data: Data) throws -> Architecture? {
        guard data.count >= 8, data.prefix(8).elementsEqual("Joy!peff".utf8) else { return nil }
        return try data.withUnsafeBytes { raw -> Architecture? in
            let b = raw.bindMemory(to:UInt8.self)
            guard b.count >= 40 else { throw Invalid.malformed }
            func word(_ p: Int) -> UInt32 { b[p..<p+4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } }
            let arch = String(bytes:b[8..<12],encoding:.ascii).flatMap(Architecture.init(rawValue:))
            guard let arch, word(12) == 1 else { throw Invalid.unsupported }
            let count = Int(b[32]) * 256 + Int(b[33]), instantiated = Int(b[34]) * 256 + Int(b[35])
            guard count > 0, count <= 32767, instantiated <= count, count <= (b.count - 40) / 28 else { throw Invalid.malformed }
            var totalMemory: UInt64 = 0
            for index in 0..<count {
                let p = 40 + index * 28
                let total = UInt64(word(p+8)), unpacked = UInt64(word(p+12)), stored = UInt64(word(p+16)), offset = UInt64(word(p+20))
                let kind = b[p+24]
                guard kind <= 8 else { throw Invalid.unsupported }
                let isInstantiated = [0,1,2,3,6].contains(Int(kind))
                guard isInstantiated == (index < instantiated) else { throw Invalid.malformed }
                if isInstantiated {
                    guard unpacked <= total else { throw Invalid.malformed }
                    totalMemory += total
                    guard totalMemory <= 1024 * 1024 * 1024 else { throw Invalid.unsupported }
                    if kind != 2 && stored != unpacked { throw Invalid.malformed }
                }
                if stored > 0 && (offset > UInt64(b.count) || stored > UInt64(b.count) - offset) { throw Invalid.malformed }
            }
            return arch
        }
    }
    // Fixed empty dictionary in the existing packet metadata slot.
    static let packetMetadata = Data("<plist version=\"1.0\"><dict/></plist>\n".utf8)

    static func packetLocation(_ data: Data, architecture: Architecture, selector: [String: String]) throws -> GeneralMachOSlice.Location {
        guard selector["kind"] == "SECTION_OFFSET", selector["segment"] == "PEF",
              let name = selector["section"], let number = Int(name), number > 0, String(number) == name,
              let offsetText = selector["section_offset"], let offset = UInt64(offsetText.dropFirst(2), radix: 16) else {
            throw MachOSlice.AdmissionError.unsupported
        }
        return try data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            guard bytes.count >= 40 else { throw MachOSlice.AdmissionError.malformed }
            let count = Int(bytes[32]) * 256 + Int(bytes[33])
            guard count <= (bytes.count - 40) / 28 else { throw MachOSlice.AdmissionError.malformed }
            guard number <= count else { throw MachOSlice.AdmissionError.notFound }
            let header = 40 + (number - 1) * 28
            func word(_ p: Int) -> UInt64 { bytes[p..<p+4].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } }
            let kind = bytes[header + 24], size = word(header + 16)
            guard (kind == 0 || kind == 6), offset % architecture.alignment == 0,
                  offset <= size, size - offset >= architecture.alignment else { throw MachOSlice.AdmissionError.invalidEntry }
            return GeneralMachOSlice.Location(sectionIndex: UInt32(number), segment: "PEF", section: name,
                                              sectionOffset: offset, fileOffset: word(header + 20) + offset, linkedVA: 0)
        }
    }
    static func digest(_ data: Data) -> String { SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined() }
}

final class PharosPEFService {
    struct Result { let folder: URL; let count: Int; let completed: Int }
    private let worker = PharosWorker()
    private let lock = NSLock()
    private var stopped = false
    private var currentLogURL: URL?
    var logURL: URL? { lock.lock(); defer { lock.unlock() }; return currentLogURL }
    func stop() { lock.lock(); stopped = true; lock.unlock(); worker.stop() }
    func start(data: Data, label: String, architecture: PharosPEF.Architecture, address: UInt64?,
               engineRoot: URL, exporterDirectory: URL, base: URL,
               onActivity: @escaping (String) -> Void, onFinish: @escaping (Swift.Result<Result, Error>) -> Void) {
        DispatchQueue.global(qos:.userInitiated).async {
            do {
                let id = UUID().uuidString
                let folder = base.appendingPathComponent("PEF-"+id,isDirectory:true)
                let work = folder.appendingPathComponent("Work",isDirectory:true)
                try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
                try FileManager.default.createDirectory(at:work,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
                for component in ["project","config","cache","temp"] {
                    try FileManager.default.createDirectory(at:work.appendingPathComponent(component),withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
                }
                let source = folder.appendingPathComponent("executable.pef")
                try data.write(to:source,options:.atomic)
                let resultURL = folder.appendingPathComponent("result.json"), logPath = folder.appendingPathComponent("analysis.log")
                let log = try PharosLog(url:logPath,activity:onActivity)
                self.lock.lock(); self.currentLogURL = logPath; self.lock.unlock()
                let headless = engineRoot.appendingPathComponent("ghidra/support/analyzeHeadless")
                let jdk = engineRoot.appendingPathComponent("jdk/Contents/Home")
                guard FileManager.default.isExecutableFile(atPath:headless.path),
                      FileManager.default.isExecutableFile(atPath:jdk.appendingPathComponent("bin/java").path),
                      FileManager.default.isReadableFile(atPath:exporterDirectory.appendingPathComponent("PharosPEFExport.java").path) else { log.close(); throw PharosPEF.Invalid.engine }
                let arguments = [work.appendingPathComponent("project").path, "PharosPEF-"+id,
                    "-import",source.path,"-loader","PefLoader","-processor",architecture.language,"-cspec","default",
                    "-scriptPath",exporterDirectory.path,"-postScript","PharosPEFExport.java",resultURL.path,
                    PharosPEF.digest(data), architecture.language, address.map { String($0,radix:16) } ?? "", "name:"+label, jdk.path,
                    "-log",folder.appendingPathComponent("ghidra.log").path,"-scriptlog",folder.appendingPathComponent("exporter.log").path,"-deleteProject"]
                let environment = ["JAVA_HOME":jdk.path, "PATH":jdk.appendingPathComponent("bin").path+":/usr/bin:/bin:/usr/sbin:/sbin",
                    "XDG_CONFIG_HOME":work.appendingPathComponent("config").path,"XDG_CACHE_HOME":work.appendingPathComponent("cache").path,
                    "TMPDIR":work.appendingPathComponent("temp").path,"LANG":"en_US.UTF-8"]
                onActivity("Importing and analysing the PEF file")
                do {
                    try self.worker.start(executable:headless.path,arguments:arguments,environment:environment,beforeResume:{ _ in },
                        onOutput:{ stream, bytes in log.append(stream:stream,data:bytes) },onExit:{ status in
                            log.close(); try? FileManager.default.removeItem(at:work)
                            self.lock.lock(); let stopped = self.stopped; self.lock.unlock()
                            if stopped { onFinish(.failure(PharosPEF.Invalid.stopped)); return }
                            do {
                                guard status == 0 else { throw PharosPEF.Invalid.engine }
                                guard let bytes = try? Data(contentsOf:resultURL) else { throw PharosPEF.Invalid.output }
                                let report = try PharosContract.parseStrictObject(bytes)
                                guard report["format"] as? String == "PEF", report["specimen"] as? String == label,
                                      report["compiler_spec"] as? String == "default", report["input_sha256"] as? String == PharosPEF.digest(data),
                                      report["language"] as? String == architecture.language,
                                      let rows = report["functions"] as? [[String:Any]] else { throw PharosPEF.Invalid.output }
                                guard !rows.isEmpty else { throw PharosPEF.Invalid.noFunctions }
                                let done = rows.filter { ($0["c"] as? String)?.isEmpty == false }.count
                                var text = "/* Experimental PEF decompilation; import and relocation coverage is unknown.\n"
                                text += "   Original SHA-256: \(PharosPEF.digest(data)) */\n\n"
                                for row in rows {
                                    guard let name = row["name"] as? String, let entry = row["analysis_entry"] as? String,
                                          let c = row["c"] as? String else { throw PharosPEF.Invalid.output }
                                    let safeName = name.replacingOccurrences(of:"*/",with:"* /").replacingOccurrences(of:"\n",with:" ")
                                    text += "/* \(safeName) at \(entry) */\n\(c)\n"
                                }
                                try Data(text.utf8).write(to:folder.appendingPathComponent("decompiled.c"),options:.atomic)
                                onFinish(.success(Result(folder:folder,count:rows.count,completed:done)))
                            } catch { onFinish(.failure(error)) }
                        })
                } catch { log.close(); try? FileManager.default.removeItem(at:work); throw error }
            } catch {
                self.lock.lock(); let stopped = self.stopped; self.lock.unlock()
                onFinish(.failure(stopped ? PharosPEF.Invalid.stopped : error))
            }
        }
    }
}
