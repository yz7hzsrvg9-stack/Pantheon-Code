import Foundation
import CryptoKit
import Darwin

/// Reads the fixed packet paths through directory descriptors and witnesses each
/// regular file before and after the complete read. No payload paths come from
/// the request or the user.
enum PharosPacket {
    enum Invalid: LocalizedError {
        case input(String), changed, binding
        var errorDescription: String? {
            switch self {
            case .input(let message): return message
            case .changed: return "The request folder changed while it was being read. Reopen the original folder."
            case .binding: return "The packet identities or request digest do not match."
            }
        }
    }
    struct Admitted {
        let directory: URL
        let packet: [String: Any]
        let request: Data
        let executable: Data
        let infoPlist: Data
        let prepared: PharosManifest.Prepared
        let device: dev_t
        let inode: ino_t
    }
    private static func same(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }
    private static func sameIdentity(_ a: stat, _ b: stat) -> Bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode
    }
    private static func sameFile(_ a: stat, _ b: stat) -> Bool {
        sameIdentity(a, b) && a.st_size == b.st_size &&
        a.st_mtimespec.tv_sec == b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec &&
        a.st_ctimespec.tv_sec == b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
    }
    private static func snapshot(_ fd: Int32) throws -> stat {
        var result = stat()
        guard fstat(fd, &result) == 0 else { throw Invalid.input("Could not inspect packet input.") }
        return result
    }
    static func readFile(root: Int32, parts: [String], maximum: Int?) throws -> Data {
        precondition(!parts.isEmpty)
        var opened = [Int32]()
        var links: [(Int32, String, stat)] = []
        defer { for fd in opened.reversed() { close(fd) } }
        var parent = root
        for component in parts.dropLast() {
            let fd = openat(parent, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw Invalid.input("Packet directory is missing or not a contained directory.") }
            opened.append(fd)
            let witnessed = try snapshot(fd)
            guard (witnessed.st_mode & S_IFMT) == S_IFDIR else { throw Invalid.input("Packet path is not a directory.") }
            links.append((parent, component, witnessed)); parent = fd
        }
        let name = parts.last!
        // Opening a FIFO read-only can block before fstat can reject it.
        let fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Invalid.input("Packet file is missing or is a symbolic link.") }
        opened.append(fd)
        let before = try snapshot(fd)
        guard (before.st_mode & S_IFMT) == S_IFREG, before.st_size >= 0 else { throw Invalid.input("Packet input is not a regular file.") }
        if let limit = maximum, UInt64(before.st_size) > UInt64(limit) { throw Invalid.input("Packet document is too large.") }
        var data = Data(), chunk = [UInt8](repeating: 0, count: 65536)
        while true {
            let amount = Darwin.read(fd, &chunk, chunk.count)
            if amount < 0 { if errno == EINTR { continue }; throw Invalid.input("Could not read packet input.") }
            if amount == 0 { break }
            guard UInt64(data.count) + UInt64(amount) <= UInt64(before.st_size) else { throw Invalid.changed }
            data.append(contentsOf: chunk.prefix(amount))
        }
        let after = try snapshot(fd)
        guard sameFile(before, after), UInt64(data.count) == UInt64(before.st_size) else { throw Invalid.changed }
        var pathNow = stat()
        guard fstatat(parent, name, &pathNow, AT_SYMLINK_NOFOLLOW) == 0, sameFile(before, pathNow) else { throw Invalid.changed }
        for (directory, component, witnessed) in links {
            var now = stat()
            guard fstatat(directory, component, &now, AT_SYMLINK_NOFOLLOW) == 0, sameIdentity(witnessed, now) else { throw Invalid.changed }
        }
        return data
    }
    static func read(directory: URL) throws -> Admitted {
        guard directory.isFileURL else { throw Invalid.input("Choose a request folder on disk.") }
        let rootPath = directory.standardizedFileURL.path
        let root = open(rootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw Invalid.input("Could not open the request folder.") }
        defer { close(root) }
        let before = try snapshot(root)
        let packetBytes = try readFile(root: root, parts: ["PACKET.plist"], maximum: 16 * 1024 * 1024)
        let request = try readFile(root: root, parts: ["Pharos", "request.json"], maximum: 16 * 1024 * 1024)
        let executable = try readFile(root: root, parts: ["Pharos", "Payload", "executable"], maximum: nil)
        let info = try readFile(root: root, parts: ["Pharos", "Payload", "Info.plist"], maximum: nil)
        var rootNow = stat()
        guard lstat(rootPath, &rootNow) == 0, sameIdentity(before, rootNow), sameIdentity(before, try snapshot(root)) else { throw Invalid.changed }
        guard let packet = try PropertyListSerialization.propertyList(from: packetBytes, options: [], format: nil) as? [String: Any],
              let schema = packet["packetSchema"] as? String, schema == "acquisition",
              let kind = packet["requestKind"] as? String, kind == "KEXT_FUNCTION_DECOMPILATION",
              let packetHash = packet["pharosRequestSHA256"] as? String,
              let fingerprint = packet["contractSetFingerprint"] as? String, !fingerprint.isEmpty else { throw Invalid.binding }
        let digest = SHA256.hash(data: request).map { String(format: "%02x", $0) }.joined()
        guard same(packetHash, digest) else { throw Invalid.binding }
        let parsed = try PharosContract.parseStrictObject(request)
        for (packetKey, requestKey) in [("acquisitionPacketIdentifier", "acquisition_packet_id"), ("evidenceRequestIdentifier", "evidence_request_id"), ("contractSetID", "contract_set_id")] {
            guard let issued = packet[packetKey] as? String, let requested = parsed[requestKey] as? String,
                  !issued.isEmpty, same(issued, requested) else { throw Invalid.binding }
        }
        let prepared = try PharosManifest.prepare(request: request, executable: executable, infoPlist: info)
        return Admitted(directory: directory, packet: packet, request: request, executable: executable, infoPlist: info, prepared: prepared,
                        device:before.st_dev, inode:before.st_ino)
    }
}
