import Foundation
import CryptoKit
import Darwin

/// Makes a private, source-bound packet for the same worker as Pantheon requests.
enum PharosManual {
    enum Failure: LocalizedError {
        case invalidBundle, noFunctions, invalidFile
        var errorDescription: String? {
            switch self {
            case .invalidBundle: return "The KEXT bundle does not contain a valid Info.plist and executable."
            case .noFunctions: return "No named code entries were found in this slice."
            case .invalidFile: return "The selected input must be a stable regular file or KEXT bundle."
            }
        }
    }
    struct Input {
        let label: String, executable: Data, info: Data
        let slices: [MachOArchitectures.Slice]
        let pefArchitecture: PharosPEF.Architecture?
    }
    static func read(_ url: URL) throws -> Input {
        var directory: ObjCBool = false
        guard url.isFileURL, FileManager.default.fileExists(atPath:url.path, isDirectory:&directory) else { throw Failure.invalidBundle }
        let executable: Data, info: Data
        // A selected file may live under an ordinary symlinked directory (for
        // example /tmp); only the selected file itself must not be a symlink.
        let rootURL = directory.boolValue ? url : url.deletingLastPathComponent()
        let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | (directory.boolValue ? O_NOFOLLOW : 0)
        let root = Darwin.open(rootURL.path, flags)
        guard root >= 0 else { throw Failure.invalidFile }
        defer { close(root) }
        if directory.boolValue {
            info = try PharosPacket.readFile(root:root,parts:["Contents","Info.plist"],maximum:16 * 1024 * 1024)
            guard let plist = try PropertyListSerialization.propertyList(from:info, options:[], format:nil) as? [String:Any],
                  plist["CFBundlePackageType"] as? String == "KEXT", let name = plist["CFBundleExecutable"] as? String,
                  !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains(":") else { throw Failure.invalidBundle }
            executable = try PharosPacket.readFile(root:root,parts:["Contents","MacOS",name],maximum:1024 * 1024 * 1024)
        } else {
            executable = try PharosPacket.readFile(root:root,parts:[url.lastPathComponent],maximum:1024 * 1024 * 1024)
            // A standalone executable has no bundle metadata. The private packet
            // records synthetic metadata so it can use the same validation path.
            info = try PropertyListSerialization.data(fromPropertyList:["CFBundlePackageType":"KEXT", "CFBundleExecutable":"manual-executable"], format:.xml, options:0)
        }
        if !directory.boolValue, let pef = try PharosPEF.detect(executable) {
            return Input(label:url.lastPathComponent,executable:executable,info:info,slices:[],pefArchitecture:pef)
        }
        return Input(label:url.lastPathComponent,executable:executable,info:info,slices:try MachOArchitectures.enumerate(executable),pefArchitecture:nil)
    }
    static func makePacket(input: Input, index: UInt32, base: URL, address: UInt64? = nil) throws -> URL {
        let slice = try GeneralMachOSlice.select(input.executable,index:index)
        let symbols = try address.map { [GeneralMachOSlice.Candidate(name:"Requested entry", location:try slice.resolveVA($0))] } ?? slice.codeSymbols()
        guard !symbols.isEmpty else { throw Failure.noFunctions }
        let identity = UUID().uuidString
        func digest(_ d: Data) -> String { SHA256.hash(data:d).map { String(format:"%02x",$0) }.joined() }
        let functions: [[String:Any]] = symbols.enumerated().map { number, symbol in
            let loc = symbol.location
            let selector: [String:String]
            if slice.fileType == 1 {
                selector = ["kind":"SECTION_OFFSET", "symbol":"", "linked_va":"", "segment":loc.segment, "section":loc.section, "section_offset":"0x" + String(loc.sectionOffset,radix:16)]
            } else {
                selector = ["kind":"LINKED_VA", "symbol":"", "linked_va":"0x" + String(loc.linkedVA,radix:16), "segment":"", "section":"", "section_offset":""]
            }
            return ["function_request_id":"F-\(number + 1): \(symbol.name)", "selector":selector]
        }
        let request: [String:Any] = ["schema_version":1, "operation":"KEXT_FUNCTION_DECOMPILATION", "acquisition_packet_id":"MANUAL-"+identity,
            "evidence_request_id":"MANUAL-"+identity, "contract_set_id":"MANUAL-"+identity, "profile_id":slice.architecture.profileID,
            "specimen_label":"\(input.label) (\(slice.architecture.rawValue), manual)",
            "source":["evidence_id":"MANUAL-"+identity, "executable_sha256":digest(input.executable), "info_plist_sha256":digest(input.info), "slice_index":index], "functions":functions]
        let requestBytes = try PharosCompletion.encode(request)
        // Preflight before creating any visible job folder.
        _ = try PharosManifest.prepare(request:requestBytes, executable:input.executable, infoPlist:input.info)
        let folder = base.appendingPathComponent("Manual-"+identity,isDirectory:true)
        let payload = folder.appendingPathComponent("Pharos/Payload",isDirectory:true)
        do {
            try FileManager.default.createDirectory(at:payload,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
            try requestBytes.write(to:folder.appendingPathComponent("Pharos/request.json"),options:.atomic)
            try input.executable.write(to:payload.appendingPathComponent("executable"),options:.atomic)
            try input.info.write(to:payload.appendingPathComponent("Info.plist"),options:.atomic)
            let envelope: [String:Any] = ["packetSchema":"acquisition", "requestKind":"KEXT_FUNCTION_DECOMPILATION", "state":"MODEL_REVIEW_ACCEPTED",
                "pharosRequestSHA256":digest(requestBytes), "acquisitionPacketIdentifier":"MANUAL-"+identity, "evidenceRequestIdentifier":"MANUAL-"+identity,
                "contractSetID":"MANUAL-"+identity, "contractSetFingerprint":"manual-local"]
            try PropertyListSerialization.data(fromPropertyList:envelope,format:.xml,options:0).write(to:folder.appendingPathComponent("PACKET.plist"),options:.atomic)
            _ = try PharosPacket.read(directory:folder)
            return folder
        } catch { try? FileManager.default.removeItem(at:folder); throw error }
    }
}
