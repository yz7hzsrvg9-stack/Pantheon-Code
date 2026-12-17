import Foundation
import Darwin

/// Writes within an already-owned directory; publishing with replace=false
/// never overwrites an existing report. The temporary file is on that volume.
enum PharosAtomicFile {
    struct Failure: LocalizedError {
        let operation: String; let code: Int32
        var errorDescription: String? { "Pharos could not \(operation): \(String(cString:strerror(code)))." }
    }
    static func write(_ data: Data, to url: URL, replace: Bool) throws {
        guard url.isFileURL else { throw Failure(operation:"path", code:EINVAL) }
        let parentPath = url.deletingLastPathComponent().standardizedFileURL.path
        let name = url.lastPathComponent
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/") else { throw Failure(operation:"name", code:EINVAL) }
        let parent = open(parentPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw Failure(operation:"open directory", code:errno) }
        defer { close(parent) }
        try write(data, toDirectory: parent, name: name, replace: replace)
    }
    static func write(_ data: Data, toDirectory parent: Int32, name: String, replace: Bool) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/") else { throw Failure(operation:"name", code:EINVAL) }
        let temporary = ".pharos-" + UUID().uuidString + ".tmp"
        let fd = openat(parent, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw Failure(operation:"create temporary", code:errno) }
        var tempExists = true
        defer { close(fd); if tempExists { _ = unlinkat(parent, temporary, 0) } }
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let count = Darwin.write(fd, base.advanced(by:offset), raw.count - offset)
                if count < 0 { if errno == EINTR { continue }; throw Failure(operation:"write", code:errno) }
                guard count > 0 else { throw Failure(operation:"short write", code:EIO) }
                offset += count
            }
        }
        guard fsync(fd) == 0 else { throw Failure(operation:"sync file", code:errno) }
        if replace {
            guard renameat(parent, temporary, parent, name) == 0 else { throw Failure(operation:"replace", code:errno) }
            tempExists = false
        } else {
            guard linkat(parent, temporary, parent, name, 0) == 0 else { throw Failure(operation:"publish", code:errno) }
            guard unlinkat(parent, temporary, 0) == 0 else { throw Failure(operation:"remove temporary", code:errno) }
            tempExists = false
        }
        guard fsync(parent) == 0 else { throw Failure(operation:"sync directory", code:errno) }
    }
}
