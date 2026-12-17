import Foundation
import Darwin

/// One owned process group; no runtime deadline is imposed. `stop()` is the
/// only path that signals a live worker during analysis.
final class PharosWorker {
    enum WorkerError: Error { case alreadyRunning, cancelled, signalSetupFailed(Int32), pipeFailed(Int32), spawnFailed(Int32) }
    enum Stream { case stdout, stderr }
    private static let ownershipLock = NSLock()
    private static var ownsChildSignal = false
    private let lock = NSLock()
    private let cancellationLock = NSLock()
    private var runningPID: pid_t = 0
    private var stopping = false
    private var started = false
    private var cancellationRequested = false

    func start(executable: String, arguments: [String], environment: [String: String],
               beforeResume: @escaping (pid_t) throws -> Void,
               onOutput: @escaping (Stream, Data) -> Void, onExit: @escaping (Int32) -> Void) throws {
        lock.lock()
        guard !started else { lock.unlock(); throw WorkerError.alreadyRunning }
        started = true
        cancellationLock.lock(); let cancelled = cancellationRequested; cancellationLock.unlock()
        guard !cancelled else { lock.unlock(); throw WorkerError.cancelled }
        Self.ownershipLock.lock()
        guard !Self.ownsChildSignal else { Self.ownershipLock.unlock(); lock.unlock(); throw WorkerError.alreadyRunning }
        Self.ownsChildSignal = true
        Self.ownershipLock.unlock()
        // This one-job application owns SIGCHLD while its worker runs. An
        // inherited SIG_IGN would otherwise auto-reap the process-group leader
        // before descendants can be safely identified and terminated.
        var previousAction = sigaction(), defaultAction = sigaction()
        defaultAction.__sigaction_u.__sa_handler = SIG_DFL
        sigemptyset(&defaultAction.sa_mask)
        guard sigaction(SIGCHLD, &defaultAction, &previousAction) == 0 else {
            let code = errno; Self.ownershipLock.lock(); Self.ownsChildSignal = false; Self.ownershipLock.unlock()
            lock.unlock(); throw WorkerError.signalSetupFailed(code)
        }
        func releaseOwnership() {
            var action = previousAction
            _ = sigaction(SIGCHLD, &action, nil)
            Self.ownershipLock.lock(); Self.ownsChildSignal = false; Self.ownershipLock.unlock()
        }
        // Hold the lock through spawn so concurrent Stop cannot miss the child.
        var out: [Int32] = [-1, -1], err: [Int32] = [-1, -1]
        guard pipe(&out) == 0 else { let code = errno; releaseOwnership(); lock.unlock(); throw WorkerError.pipeFailed(code) }
        guard pipe(&err) == 0 else { let code = errno; close(out[0]); close(out[1]); releaseOwnership(); lock.unlock(); throw WorkerError.pipeFailed(code) }
        var actions: posix_spawn_file_actions_t?; posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO)
        for fd in [out[0], out[1], err[0], err[1]] { posix_spawn_file_actions_addclose(&actions, fd) }
        var attributes: posix_spawnattr_t?; posix_spawnattr_init(&attributes)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_START_SUSPENDED))
        posix_spawnattr_setpgroup(&attributes, 0)
        var controlled = environment
        for name in controlled.keys {
            if name.hasPrefix("GHIDRA_") || name.hasPrefix("DYLD_") || name.hasPrefix("LD_") ||
               ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "BASH_ENV", "ENV", "CDPATH"].contains(name) {
                controlled.removeValue(forKey: name)
            }
        }
        let args = ([executable] + arguments).map { strdup($0) }
        let vars = controlled.keys.sorted().map { strdup($0 + "=" + controlled[$0]!) }
        var argv = args + [nil], envp = vars + [nil]
        var child: pid_t = 0
        let code = posix_spawn(&child, executable, &actions, &attributes, &argv, &envp)
        for p in args + vars { free(p) }
        posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes)
        close(out[1]); close(err[1])
        guard code == 0 else { close(out[0]); close(err[0]); releaseOwnership(); lock.unlock(); throw WorkerError.spawnFailed(code) }
        runningPID = child; stopping = false
        do {
            try beforeResume(child)
            cancellationLock.lock()
            if cancellationRequested { cancellationLock.unlock(); throw WorkerError.cancelled }
            let resumed = kill(child, SIGCONT), resumeError = errno
            cancellationLock.unlock()
            guard resumed == 0 else { throw WorkerError.spawnFailed(resumeError) }
        } catch {
            _ = kill(-child, SIGKILL)
            var ignored: Int32 = 0
            while waitpid(child, &ignored, 0) < 0 && errno == EINTR {}
            runningPID = 0; stopping = false
            close(out[0]); close(err[0]); releaseOwnership(); lock.unlock()
            throw error
        }
        lock.unlock()

        let readers = DispatchGroup()
        func drain(_ fd: Int32, _ stream: Stream) {
            readers.enter()
            DispatchQueue.global(qos: .utility).async {
                var buffer = [UInt8](repeating: 0, count: 16384)
                while true {
                    let count = read(fd, &buffer, buffer.count)
                    if count > 0 { onOutput(stream, Data(buffer.prefix(count))); continue }
                    if count < 0 && errno == EINTR { continue }
                    break
                }
                close(fd); readers.leave()
            }
        }
        drain(out[0], .stdout); drain(err[0], .stderr)
        DispatchQueue.global(qos: .utility).async {
            // WNOWAIT keeps the group leader's PID reserved while descendants
            // are cleaned up; a delayed signal cannot hit a recycled group.
            var info = siginfo_t()
            var waitResult: Int32
            repeat { waitResult = waitid(P_PID, id_t(child), &info, WEXITED | WNOWAIT) } while waitResult < 0 && errno == EINTR
            if waitResult < 0 {
                self.lock.lock(); self.runningPID = 0; self.stopping = false; self.lock.unlock()
                readers.wait(); releaseOwnership(); onExit(-1); return
            }
            var status: Int32 = 0
            // A terminal launcher may leave JVM/native descendants alive.
            if kill(-child, 0) == 0 {
                _ = kill(-child, SIGTERM)
            }
            // Pipe EOF is not proof that descendants have exited. Hold the
            // unreaped leader through the cleanup grace period, then signal
            // the still-owned group even if all pipes were closed.
            Thread.sleep(forTimeInterval: 2)
            _ = kill(-child, SIGKILL)
            // Allow the kernel to deliver the final signal before announcing
            // termination to the owner.
            Thread.sleep(forTimeInterval: 0.1)
            readers.wait()
            self.lock.lock()
            self.runningPID = 0; self.stopping = false
            var reaped: pid_t
            repeat { reaped = waitpid(child, &status, 0) } while reaped < 0 && errno == EINTR
            self.lock.unlock()
            releaseOwnership()
            guard reaped == child else { onExit(-1); return }
            let signal = status & 0x7f
            onExit(signal == 0 ? ((status >> 8) & 0xff) : (128 + signal))
        }
    }
    func stop() {
        cancellationLock.lock(); cancellationRequested = true; cancellationLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { self.stopProcessGroup() }
    }
    private func stopProcessGroup() {
        lock.lock()
        let child = runningPID
        guard child > 0 && !stopping else { lock.unlock(); return }
        stopping = true
        _ = kill(-child, SIGTERM)
        lock.unlock()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) {
            self.lock.lock()
            if self.runningPID == child && self.stopping { _ = kill(-child, SIGKILL) }
            self.lock.unlock()
        }
    }
}
