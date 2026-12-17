import Foundation
import Darwin

/// Publishes only a completely validated, bound report. The final name is
/// installed without replacement and is never used for partial data.
enum PharosPublication {
    enum Invalid: LocalizedError {
        case binding, storage(Int32), changed
        var errorDescription: String? {
            switch self {
            case .binding: return "The request folder no longer matches the analysed input."
            case .storage: return "Pharos could not write the return folder."
            case .changed: return "The return folder changed during publication."
            }
        }
    }
    private static func exact(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }
    static func existing(packet: PharosPacket.Admitted) throws -> Data? {
        let root = open(packet.directory.standardizedFileURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw Invalid.storage(errno) }
        defer { close(root) }
        var identity = stat()
        guard fstat(root, &identity) == 0, identity.st_dev == packet.device, identity.st_ino == packet.inode else { throw Invalid.changed }
        if fstatat(root, "Results", &identity, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return nil }; throw Invalid.storage(errno)
        }
        guard (identity.st_mode & S_IFMT) == S_IFDIR else { throw Invalid.changed }
        let dir = openat(root, "Results", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { throw Invalid.storage(errno) }; defer { close(dir) }
        let expectedDevice = identity.st_dev, expectedInode = identity.st_ino
        guard fstat(dir, &identity) == 0, identity.st_dev == expectedDevice, identity.st_ino == expectedInode else { throw Invalid.changed }
        var file = stat()
        if fstatat(dir, "result.json", &file, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return nil }; throw Invalid.storage(errno)
        }
        let report = try PharosPacket.readFile(root:dir, parts:["result.json"], maximum:16 * 1024 * 1024)
        guard fstatat(root, "Results", &identity, AT_SYMLINK_NOFOLLOW) == 0, identity.st_dev == expectedDevice, identity.st_ino == expectedInode,
              lstat(packet.directory.standardizedFileURL.path, &identity) == 0, identity.st_dev == packet.device, identity.st_ino == packet.inode else { throw Invalid.changed }
        // A prior final report is structurally checked; Pantheon separately
        // establishes its retained integrity and scientific authority.
        try PharosContract.validateLocations(request:packet.request, result:report, executable:packet.executable,
                                             infoPlist:packet.infoPlist, importCoverage:.verifiedComplete)
        return report
    }
    static func publish(_ report: Data, packet: PharosPacket.Admitted, importCoverage: PharosContract.ImportCoverage) throws {
        let fresh = try PharosPacket.read(directory: packet.directory)
        guard fresh.device == packet.device, fresh.inode == packet.inode, fresh.request == packet.request,
              fresh.executable == packet.executable, fresh.infoPlist == packet.infoPlist,
              let oldFingerprint = packet.packet["contractSetFingerprint"] as? String,
              let newFingerprint = fresh.packet["contractSetFingerprint"] as? String, exact(oldFingerprint, newFingerprint) else { throw Invalid.binding }
        try PharosContract.validateLocations(request:fresh.request, result:report, executable:fresh.executable,
                                             infoPlist:fresh.infoPlist, importCoverage:importCoverage)
        let path = fresh.directory.standardizedFileURL.path
        let root = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw Invalid.storage(errno) }
        defer { close(root) }
        var rootState = stat()
        guard fstat(root, &rootState) == 0, rootState.st_dev == fresh.device, rootState.st_ino == fresh.inode else { throw Invalid.changed }
        if mkdirat(root, "Results", mode_t(0o700)) != 0 {
            guard errno == EEXIST else { throw Invalid.storage(errno) }
        } else if fsync(root) != 0 { throw Invalid.storage(errno) }
        let results = openat(root, "Results", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard results >= 0 else { throw Invalid.storage(errno) }
        defer { close(results) }
        var witnessed = stat(), current = stat()
        guard fstat(results, &witnessed) == 0, fstatat(root, "Results", &current, AT_SYMLINK_NOFOLLOW) == 0,
              witnessed.st_dev == current.st_dev, witnessed.st_ino == current.st_ino, (current.st_mode & S_IFMT) == S_IFDIR else { throw Invalid.changed }
        try PharosAtomicFile.write(report, toDirectory:results, name:"result.json", replace:false)
        let published = try PharosPacket.readFile(root:results, parts:["result.json"], maximum:16 * 1024 * 1024)
        guard published == report, fstatat(root, "Results", &current, AT_SYMLINK_NOFOLLOW) == 0,
              witnessed.st_dev == current.st_dev, witnessed.st_ino == current.st_ino,
              lstat(path, &current) == 0, current.st_dev == fresh.device, current.st_ino == fresh.inode else { throw Invalid.changed }
    }
}
