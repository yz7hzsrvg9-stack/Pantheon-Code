#ifndef PC_BINARY_LAB_PROCESS_RUNNER_H
#define PC_BINARY_LAB_PROCESS_RUNNER_H

typedef struct PCBinaryLabProcessLimits {
    unsigned int wallClockSeconds;
    unsigned int cpuSeconds; /* 0: no CPU-time ceiling */
    unsigned long dataBytes;
    unsigned long stackBytes;
    unsigned long outputBytes;
    unsigned int maxOpenFiles;
    unsigned int maxProcesses;   /* unused since 19 Dec 2026: RLIMIT_NPROC is per-user on Darwin (see PCBinaryLabRunProcess) */
} PCBinaryLabProcessLimits;

typedef struct PCBinaryLabProcessResult {
    int launched;
    int exitStatus;
    int signalNumber;
    int timedOut;
    int limitSetupFailed;
    long processIdentifier;
    /* BINARY_LAB_MEASUREMENT_HAPPENED: appended fields.  execFailed is set
     * when the child could not reach execve() or execve() itself failed; the
     * target image was then never executed and `launched` is 0.  execErrno is
     * the child's errno for that failure.  waitFailed is set when the parent
     * lost the child's status (e.g. waitpid ECHILD because the host ignores
     * SIGCHLD); exitStatus is then -1, never a fabricated 0. */
    int execFailed;
    int execErrno;
    int waitFailed;
    /* G5C16 O-20 (provenance B.2): the identity of the two published output files, recorded when PCBinaryLabRunProcess
     * creates them (before the child exists).  outputIdentityRecorded is 0 when either could not be bound; a reader then
     * cannot distinguish a replaced file from a host read failure and must treat it as the host's. */
    int outputIdentityRecorded;
    unsigned long long stdoutDev;
    unsigned long long stdoutIno;
    unsigned long long stderrDev;
    unsigned long long stderrIno;
    /* RC585 Rev5 R3 (REV5-PROC-03): the launcher's own facts, previously dropped here.  exitStatus 0 is the LEADER's status only;
     * processGroupResidual says a member of the leader's process group outlived it (and was terminated or abandoned by the
     * launcher); captureComplete says both output logs were written without loss; pipesAbandoned says the launcher stopped
     * reading pipes held open by a surviving descendant.  All default to the unfavourable value (residual 0 = none observed,
     * captureComplete 0 = not established) so a path that never ran the launcher cannot claim a clean run. */
    int processGroupResidual;
    int captureComplete;
    int pipesAbandoned;
    /* RC585 Rev5 (Haiku BL-004 / B6-007 remainder): the two launcher facts still folded away.  terminationFailed: the group survived
     * bounded SIGTERM/SIGKILL (waitFailed is also set, exitStatus -1).  cancelled: a Stop reached the launcher (never set on this path
     * today, whose launcher is private; carried so a future caller cannot read a stopped run as a completed one).  The bound that
     * stopped a run is also kept apart: timedOut stays "either bound" for existing callers; outputLimitExceeded names the byte bound. */
    int terminationFailed;
    int cancelled;
    int outputLimitExceeded;
} PCBinaryLabProcessResult;

void PCBinaryLabProcessLimitsDefault(PCBinaryLabProcessLimits *limits);

/* F2-006/W1-08-018 family: one reading of the launcher facts for every Binary Lab consumer (was private to Observation).
 * EffectiveStatusName: NOT_LAUNCHED, OUTCOME_UNKNOWN, CANCELLED, TERMINATED_BY_LIMIT, LEADER_SIGNALLED,
 * LEADER_{EXITED_ZERO,FAILED}_WITH_RESIDUAL_PROCESSES, LEADER_{EXITED_ZERO,FAILED}_CAPTURE_INCOMPLETE, COMPLETED_CLEAN,
 * COMPLETED_NONZERO.  OutputComplete: the run ended by itself (any exit status) and everything it wrote was captured
 * with no surviving member, i.e. EffectiveStatusName is COMPLETED_CLEAN or COMPLETED_NONZERO. */
const char *PCBinaryLabProcessEffectiveStatusName(const PCBinaryLabProcessResult *pr);
int PCBinaryLabProcessOutputComplete(const PCBinaryLabProcessResult *pr);
/* Rev5 provenance M-5 / LN-02: 1 when the published stdout or stderr file is no longer the file the runner bound before the child
 * existed (missing, or a different dev/ino: the executed process replaced it).  Readers of the retained streams by name call this
 * before they trust the bytes.  0 when the identity holds, or when it was never recorded (outputIdentityRecorded == 0: not checkable,
 * as for the O-20 reader). */
int PCBinaryLabProcessOutputReplaced(const PCBinaryLabProcessResult *pr, const char *stdoutPath, const char *stderrPath);
/* Rev6 CE (A5, V1-NEW-01): the user's Stop reaches Binary Lab helper processes.  A tool executor marks the thread it dispatches a
 * model call on with itself as owner (the setter returns the previous owner, for restore); every PCBinaryLabRunProcess on that thread
 * registers its launcher under that owner for the length of the run, and PCBinaryLabCancelProcessesForOwner cancels those launchers
 * (the canonical PCProcessLauncher cancel: process-group SIGTERM then bounded SIGKILL; the result reads CANCELLED).  It reaches only
 * that owner's runs, never another session's; the Stop also cancels launchers registered later until cleared after settlement.  No owner (a host-internal caller): the run is not registered, exactly as before. */
const void *PCBinaryLabSetProcessOwnerForCurrentThread(const void *owner);
void PCBinaryLabCancelProcessesForOwner(const void *owner);
/* Clear only after stopped work has settled, or when its owner is destroyed. */
void PCBinaryLabClearStoppedOwner(const void *owner);
PCBinaryLabProcessResult PCBinaryLabRunProcess(const char *executable,
                                               char * const argv[],
                                               char * const envp[],
                                               const char *workingDirectory,
                                               const char *stdoutPath,
                                               const char *stderrPath,
                                               const PCBinaryLabProcessLimits *limits);

#endif
