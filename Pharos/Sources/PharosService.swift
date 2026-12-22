import Foundation
import Darwin

/// Owns a single active packet and its existing acquisition return, without a
/// persistent worker queue. Callbacks run off the UI thread.
final class PharosService {
    enum Failure: LocalizedError {
        case alreadyStarted, previousWorkerActive, workDirectory, invalidCheckpoint
        var errorDescription: String? {
            switch self {
            case .alreadyStarted: return "This request is already being processed."
            case .previousWorkerActive: return "The earlier worker may still be active. Reopen this request after it has stopped."
            case .workDirectory: return "Pharos could not create its private work or log directory."
            case .invalidCheckpoint: return "The saved current-job checkpoint could not be safely recovered."
            }
        }
    }
    private let packet: PharosPacket.Admitted
    private let engineRoot: URL
    private let exporterDirectory: URL
    private let base: URL
    private let store: PharosJobStore
    private let queue = DispatchQueue(label:"org.pharos.current-job", qos:.userInitiated)
    private let lock = NSLock()
    private var started = false
    private var stopping = false
    private var worker: PharosWorker?
    private var currentLogURL: URL?
    var logURL: URL? { lock.lock(); defer { lock.unlock() }; return currentLogURL }

    init(packet: PharosPacket.Admitted, engineRoot: URL, exporterDirectory: URL, privateBase: URL) throws {
        self.packet = packet; self.engineRoot = engineRoot; self.exporterDirectory = exporterDirectory; self.base = privateBase
        self.store = try PharosJobStore(base:privateBase)
    }
    func stop() {
        lock.lock(); stopping = true; let active = worker; lock.unlock()
        active?.stop()
    }
    private func wasStopped() -> Bool { lock.lock(); defer { lock.unlock() }; return stopping }
    func start(onActivity: @escaping (String) -> Void, onFinish: @escaping (Result<URL, Error>) -> Void) {
        lock.lock()
        guard !started else { lock.unlock(); onFinish(.failure(Failure.alreadyStarted)); return }
        started = true; lock.unlock()
        queue.async {
            do {
                if try PharosPublication.existing(packet:self.packet) != nil {
                    if try self.store.hasCurrentJob(), let state = try? self.store.load(request:self.packet.request, prepared:self.packet.prepared), !PharosJobStore.processGroupMayBeAlive(state.workerPID) {
                        try? self.store.removeAfterPublication(request:self.packet.request, prepared:self.packet.prepared)
                    }
                    onFinish(.success(self.packet.directory.appendingPathComponent("Results/result.json"))); return
                }
                if try self.store.hasCurrentJob() {
                    let state = try self.store.load(request:self.packet.request, prepared:self.packet.prepared)
                    guard !PharosJobStore.processGroupMayBeAlive(state.workerPID) else { throw Failure.previousWorkerActive }
                    onActivity("Recovering interrupted work")
                    try self.finish(state:state, termination:.interrupted, onFinish:onFinish)
                    return
                }
                try self.store.initialize(request:self.packet.request, prepared:self.packet.prepared)
                if self.wasStopped() {
                    let state = try self.store.load(request:self.packet.request, prepared:self.packet.prepared)
                    try self.finish(state:state, termination:.stopped, onFinish:onFinish); return
                }
                let headless = self.engineRoot.appendingPathComponent("ghidra/support/analyzeHeadless")
                let jdk = self.engineRoot.appendingPathComponent("jdk/Contents/Home", isDirectory:true)
                let java = jdk.appendingPathComponent("bin/java")
                let native = self.engineRoot.appendingPathComponent("ghidra/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile")
                let script = self.exporterDirectory.appendingPathComponent("PharosExport.java")
                guard FileManager.default.isExecutableFile(atPath:headless.path), FileManager.default.isExecutableFile(atPath:java.path),
                      FileManager.default.isExecutableFile(atPath:native.path), FileManager.default.isReadableFile(atPath:script.path) else {
                    let state = try self.store.load(request:self.packet.request, prepared:self.packet.prepared)
                    try self.finish(state:state, termination:.engineUnavailable, onFinish:onFinish); return
                }
                let work = self.base.appendingPathComponent("work-" + UUID().uuidString, isDirectory:true)
                try FileManager.default.createDirectory(at:work, withIntermediateDirectories:false, attributes:[.posixPermissions:0o700])
                for name in ["project", "config", "cache", "temp"] { try FileManager.default.createDirectory(at:work.appendingPathComponent(name), withIntermediateDirectories:false, attributes:[.posixPermissions:0o700]) }
                let logs = self.base.appendingPathComponent("Logs", isDirectory:true)
                try FileManager.default.createDirectory(at:logs, withIntermediateDirectories:true, attributes:[.posixPermissions:0o700])
                let runID = UUID().uuidString
                let log = try PharosLog(url:logs.appendingPathComponent("Pharos-" + runID + ".log"), activity:onActivity)
                self.lock.lock(); self.currentLogURL = log.url; let active = PharosWorker(); self.worker = active; let stopped = self.stopping; self.lock.unlock()
                if stopped { active.stop() }
                let job = self.store.currentURL
                let loader = self.packet.prepared.fileType == 0 ? ["-loader", "PefLoader"]
                    : ["-loader", "MachoLoader", "-loader-loadLibraries", "false", "-loader-linkExistingProjectLibraries", "false"]
                let arguments = [work.appendingPathComponent("project").path, "Pharos-" + runID,
                    "-import", job.appendingPathComponent("executable.thin").path] + loader + [
                    "-processor", self.packet.prepared.engine["language_id"] as! String,
                    "-cspec", self.packet.prepared.engine["compiler_spec"] as! String,
                    "-scriptPath", self.exporterDirectory.path, "-postScript", "PharosExport.java",
                    job.appendingPathComponent("manifest.json").path, job.appendingPathComponent("checkpoint.json").path, jdk.path,
                    "-log", logs.appendingPathComponent("Ghidra-" + runID + ".log").path,
                    "-scriptlog", logs.appendingPathComponent("Exporter-" + runID + ".log").path, "-deleteProject"]
                let environment = ["JAVA_HOME":jdk.path, "PATH":jdk.appendingPathComponent("bin").path + ":/usr/bin:/bin:/usr/sbin:/sbin",
                    "XDG_CONFIG_HOME":work.appendingPathComponent("config").path, "XDG_CACHE_HOME":work.appendingPathComponent("cache").path,
                    "TMPDIR":work.appendingPathComponent("temp").path, "LANG":"en_US.UTF-8"]
                onActivity("Importing and analysing the selected slice")
                do {
                    try active.start(executable:headless.path, arguments:arguments, environment:environment,
                                     beforeResume:{ pid in try self.store.recordWorkerPID(pid, request:self.packet.request, prepared:self.packet.prepared) },
                                     onOutput:{ stream, data in log.append(stream:stream, data:data) },
                                     onExit:{ status in
                        self.queue.async {
                            log.close()
                            self.lock.lock(); self.worker = nil; self.lock.unlock()
                            defer { try? FileManager.default.removeItem(at:work) }
                            do {
                                let state = try self.store.load(request:self.packet.request, prepared:self.packet.prepared)
                                let termination: PharosCompletion.Termination
                                if self.wasStopped() { termination = .stopped }
                                else if !state.engineObserved && state.completedCount == 0 { termination = .engineUnavailable }
                                else { termination = .workerFailed }
                                if status != 0 { onActivity("Worker ended; preparing the bound return") }
                                try self.finish(state:state, termination:termination, onFinish:onFinish)
                            } catch { onFinish(.failure(error)) }
                        }
                    })
                } catch {
                    log.close(); self.lock.lock(); self.worker = nil; self.lock.unlock()
                    try? FileManager.default.removeItem(at:work)
                    let state = try self.store.load(request:self.packet.request, prepared:self.packet.prepared)
                    try self.finish(state:state, termination:self.wasStopped() ? .stopped : .engineUnavailable, onFinish:onFinish)
                }
            } catch { onFinish(.failure(error)) }
        }
    }
    private func finish(state: PharosJobStore.Snapshot, termination: PharosCompletion.Termination,
                        onFinish: (Result<URL, Error>) -> Void) throws {
        guard !PharosJobStore.processGroupMayBeAlive(state.workerPID) else { throw Failure.previousWorkerActive }
        let report = try PharosCompletion.build(request:packet.request, checkpoint:state.checkpoint, thinSHA256:state.thinSHA256,
                                                fileType:packet.prepared.fileType, engine:state.engine, host:state.host, termination:termination)
        let coverage: PharosContract.ImportCoverage = state.importCoverage == "unresolved" ? .unresolved : .unknown
        try PharosPublication.publish(report, packet:packet, importCoverage:coverage)
        // The result is already valid and published if private cleanup fails.
        try? store.removeAfterPublication(request:packet.request, prepared:packet.prepared)
        onFinish(.success(packet.directory.appendingPathComponent("Results/result.json")))
    }
}

final class PharosLog {
    let url: URL
    private let fd: Int32
    private let lock = NSLock()
    private var lineBuffer = ""
    private let activity: (String) -> Void
    init(url: URL, activity: @escaping (String) -> Void) throws {
        self.url = url; self.activity = activity
        fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw PharosService.Failure.workDirectory }
    }
    func append(stream: PharosWorker.Stream, data: Data) {
        lock.lock(); defer { lock.unlock() }
        data.withUnsafeBytes { raw in
            guard let pointer = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let count = Darwin.write(fd, pointer.advanced(by:offset), raw.count - offset)
                if count < 0 { if errno == EINTR { continue }; break }
                if count == 0 { break }; offset += count
            }
        }
        lineBuffer += String(decoding:data, as:UTF8.self)
        while let newline = lineBuffer.firstIndex(of:"\n") {
            let line = String(lineBuffer[..<newline]); lineBuffer.removeSubrange(...newline)
            if let marker = line.range(of:"PHAROS_FUNCTION ") {
                let suffix = line[marker.upperBound...].split(whereSeparator:{$0 == " " || $0 == "\t"}).first ?? ""
                if !suffix.isEmpty { activity("Analysing " + suffix) }
            }
        }
        if lineBuffer.utf8.count > 65536 { lineBuffer = String(lineBuffer.suffix(4096)) }
    }
    func close() { lock.lock(); _ = fsync(fd); Darwin.close(fd); lock.unlock() }
}
