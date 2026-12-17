import Foundation
import CryptoKit
import CoreFoundation
import Darwin

/// The single private current-job checkpoint; this is not an acquisition queue.
final class PharosJobStore {
    enum Invalid: LocalizedError {
        case storage(Int32), binding, active, malformed
        var errorDescription: String? {
            switch self {
            case .storage: return "Pharos could not read or update its private current-job files."
            case .binding: return "The saved job does not match this request and its retained input."
            case .active: return "A current job is still present or its worker may still be active."
            case .malformed: return "The saved current-job checkpoint is malformed."
            }
        }
    }
    struct Snapshot { let checkpoint: Data; let manifest: Data; let workerPID: pid_t; let currentID: String; let completedCount: Int; let engineObserved: Bool; let importCoverage: String; let engine: [String: Any]; let host: [String: Any]; let thinSHA256: String }
    private let root: Int32
    private let base: URL
    private let currentName = "current-job"
    private let privateLimit = 5 * 16 * 1024 * 1024 + 65536
    init(base: URL) throws {
        self.base = base.standardizedFileURL
        root = open(base.standardizedFileURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw Invalid.storage(errno) }
    }
    deinit { close(root) }
    var currentURL: URL { base.appendingPathComponent(currentName, isDirectory:true) }
    func hasCurrentJob() throws -> Bool {
        var info = stat()
        if fstatat(root, currentName, &info, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFDIR else { throw Invalid.malformed }
            return true
        }
        if errno == ENOENT { return false }
        throw Invalid.storage(errno)
    }
    static func processGroupMayBeAlive(_ pid: pid_t) -> Bool {
        guard pid > 0 else { return false }
        if kill(-pid, 0) == 0 { return true }
        return errno != ESRCH
    }
    private func currentDirectory() throws -> Int32 {
        let fd = openat(root, currentName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Invalid.storage(errno) }; return fd
    }
    private func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format:"%02x", $0) }.joined() }
    private func exact(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    func initialize(request: Data, prepared: PharosManifest.Prepared) throws {
        let descriptor = try PharosContract.parseStrictObject(prepared.descriptor, maximumBytes: privateLimit)
        guard let requestHash = descriptor["request_sha256"] as? String, exact(requestHash, digest(request)),
              let executableHash = descriptor["executable_sha256"] as? String,
              let thinHash = descriptor["thin_sha256"] as? String, exact(thinHash, digest(prepared.thin)),
              let base = descriptor["report_base"] as? [String: Any], let baseHash = descriptor["report_base_sha256"] as? String,
              try exact(baseHash, digest(PharosCompletion.encode(base))) else { throw Invalid.binding }
        let initial: [String: Any] = ["request_sha256":requestHash, "executable_sha256":executableHash, "thin_sha256":thinHash,
                                     "report_base_sha256":baseHash, "current_function_id":"", "worker_pid":0, "engine_observed":false, "import_coverage":"unknown", "completed":[Any]()]
        let temporary = ".creating-" + UUID().uuidString
        guard mkdirat(root, temporary, mode_t(0o700)) == 0 else { throw Invalid.storage(errno) }
        let stage = openat(root, temporary, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard stage >= 0 else { _ = unlinkat(root, temporary, AT_REMOVEDIR); throw Invalid.storage(errno) }
        var published = false
        defer {
            if !published {
                for name in ["request.json", "manifest.json", "executable.thin", "checkpoint.json"] { _ = unlinkat(stage, name, 0) }
            }
            close(stage)
            if !published { _ = unlinkat(root, temporary, AT_REMOVEDIR) }
        }
        try PharosAtomicFile.write(request, toDirectory:stage, name:"request.json", replace:false)
        try PharosAtomicFile.write(prepared.descriptor, toDirectory:stage, name:"manifest.json", replace:false)
        try PharosAtomicFile.write(prepared.thin, toDirectory:stage, name:"executable.thin", replace:false)
        try PharosAtomicFile.write(PharosCompletion.encode(initial), toDirectory:stage, name:"checkpoint.json", replace:false)
        guard fsync(stage) == 0 else { throw Invalid.storage(errno) }
        guard renameatx_np(root, temporary, root, currentName, UInt32(RENAME_EXCL)) == 0 else {
            let code = errno; if code == EEXIST { throw Invalid.active }; throw Invalid.storage(code)
        }
        published = true
        guard fsync(root) == 0 else { throw Invalid.storage(errno) }
    }
    private func load(directory: Int32, request: Data, prepared: PharosManifest.Prepared) throws -> Snapshot {
        let savedRequest = try PharosPacket.readFile(root:directory, parts:["request.json"], maximum:16 * 1024 * 1024)
        guard savedRequest == request else { throw Invalid.binding }
        let manifestBytes = try PharosPacket.readFile(root:directory, parts:["manifest.json"], maximum:privateLimit)
        let savedManifest = try PharosContract.parseStrictObject(manifestBytes, maximumBytes:privateLimit)
        let expectedManifest = try PharosContract.parseStrictObject(prepared.descriptor, maximumBytes:privateLimit)
        for key in ["request_sha256", "executable_sha256", "thin_sha256"] {
            guard let saved = savedManifest[key] as? String, let expected = expectedManifest[key] as? String, exact(saved, expected) else { throw Invalid.binding }
        }
        for key in ["functions", "reservation_rows"] {
            guard let saved = savedManifest[key], let expected = expectedManifest[key],
                  try PharosCompletion.encode(saved) == PharosCompletion.encode(expected) else { throw Invalid.binding }
        }
        guard let base = savedManifest["report_base"] as? [String: Any], let expectedBase = expectedManifest["report_base"] as? [String: Any],
              let reservations = savedManifest["reservation_rows"] as? [Any], let baseHash = savedManifest["report_base_sha256"] as? String,
              let engine = base["engine"] as? [String: Any], let host = base["analysis_host"] as? [String: Any],
              try exact(baseHash, digest(PharosCompletion.encode(base))) else { throw Invalid.malformed }
        var savedAuthority = base, expectedAuthority = expectedBase
        savedAuthority.removeValue(forKey:"analysis_host"); expectedAuthority.removeValue(forKey:"analysis_host")
        guard try PharosCompletion.encode(savedAuthority) == PharosCompletion.encode(expectedAuthority) else { throw Invalid.binding }
        var minimum = base; minimum["results"] = reservations
        try PharosContract.validate(request: request, result: PharosCompletion.encode(minimum))
        let thin = try PharosPacket.readFile(root:directory, parts:["executable.thin"], maximum:prepared.thin.count)
        guard thin == prepared.thin else { throw Invalid.binding }
        let checkpoint = try PharosPacket.readFile(root:directory, parts:["checkpoint.json"], maximum:32 * 1024 * 1024 + 8192)
        let state = try PharosContract.parseStrictObject(checkpoint, maximumBytes:32 * 1024 * 1024 + 8192)
        guard Set(state.keys) == ["request_sha256", "executable_sha256", "thin_sha256", "report_base_sha256", "current_function_id", "worker_pid", "engine_observed", "import_coverage", "completed"],
              let requestHash = state["request_sha256"] as? String, exact(requestHash, digest(request)),
              let executableHash = state["executable_sha256"] as? String, let expectedExecutable = expectedManifest["executable_sha256"] as? String, exact(executableHash, expectedExecutable),
              let thinHash = state["thin_sha256"] as? String, exact(thinHash, digest(thin)),
              let savedBaseHash = state["report_base_sha256"] as? String, exact(savedBaseHash, baseHash),
              let number = state["worker_pid"] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              !["f", "d"].contains(String(cString:number.objCType)), number.int64Value >= 0, number.int64Value <= Int64(Int32.max),
              let observed = state["engine_observed"] as? NSNumber, CFGetTypeID(observed) == CFBooleanGetTypeID(),
              let coverage = state["import_coverage"] as? String, ["unknown", "unresolved"].contains(coverage),
              let current = state["current_function_id"] as? String, let completed = state["completed"] as? [[String: Any]],
              let req = try PharosContract.parseStrictObject(request)["functions"] as? [[String: Any]], completed.count <= req.count else { throw Invalid.malformed }
        for (index, entry) in completed.enumerated() {
            guard let id = entry["function_request_id"] as? String, let wanted = req[index]["function_request_id"] as? String, exact(id, wanted) else { throw Invalid.binding }
        }
        if !current.isEmpty {
            guard completed.count < req.count, let wanted = req[completed.count]["function_request_id"] as? String, exact(current, wanted) else { throw Invalid.binding }
        }
        return Snapshot(checkpoint:checkpoint, manifest:manifestBytes, workerPID:number.int32Value, currentID:current, completedCount:completed.count, engineObserved:observed.boolValue, importCoverage:coverage, engine:engine, host:host, thinSHA256:thinHash)
    }
    func load(request: Data, prepared: PharosManifest.Prepared) throws -> Snapshot {
        let directory = try currentDirectory(); defer { close(directory) }
        return try load(directory:directory, request:request, prepared:prepared)
    }
    func recordWorkerPID(_ pid: pid_t, request: Data, prepared: PharosManifest.Prepared) throws {
        guard pid > 0 else { throw Invalid.malformed }
        let directory = try currentDirectory(); defer { close(directory) }
        let previous = try load(directory:directory, request:request, prepared:prepared)
        guard previous.workerPID == 0 && previous.currentID.isEmpty && previous.completedCount == 0 else { throw Invalid.active }
        var state = try PharosContract.parseStrictObject(previous.checkpoint, maximumBytes:32 * 1024 * 1024 + 8192)
        state["worker_pid"] = pid
        try PharosAtomicFile.write(PharosCompletion.encode(state), toDirectory:directory, name:"checkpoint.json", replace:true)
    }
    /// Call only after final publication has been verified. A live or reused
    /// process-group ID is treated conservatively as still active.
    func removeAfterPublication(request: Data, prepared: PharosManifest.Prepared) throws {
        let directory = try currentDirectory(); defer { close(directory) }
        let state = try load(directory:directory, request:request, prepared:prepared)
        guard !Self.processGroupMayBeAlive(state.workerPID) else { throw Invalid.active }
        for name in ["request.json", "manifest.json", "executable.thin", "checkpoint.json"] {
            guard unlinkat(directory, name, 0) == 0 else { throw Invalid.storage(errno) }
        }
        guard fsync(directory) == 0, unlinkat(root, currentName, AT_REMOVEDIR) == 0, fsync(root) == 0 else { throw Invalid.storage(errno) }
    }
}
