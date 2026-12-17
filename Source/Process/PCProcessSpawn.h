#ifndef PC_PROCESS_SPAWN_H
#define PC_PROCESS_SPAWN_H

/*
 * D18-09: the one canonical fork/execve implementation in Pantheon Code
 * (implemented in PCProcessLauncher.m).  Every child process - batch runs,
 * the interactive terminal, the debugger, Binary Lab runs and the relaunch
 * helper - is created here, so child setup, descriptor hygiene, process
 * group/session identity and launch truth exist exactly once.
 *
 * Plain C so C translation units can use it.  The child performs only
 * async-signal-safe work between fork() and execve().
 *
 * Launch-truth records written by the child on a close-on-exec pipe:
 *   stage 1 chdir, 2 stdio/terminal setup, 3 execve  -> child _exit()s; never executed
 *   stage 4 resource-limit setup failed              -> recorded, execve still attempted
 */

typedef struct PCProcessSpawnLimit {
    int resource;              /* RLIMIT_* */
    unsigned long value;
} PCProcessSpawnLimit;

typedef struct PCProcessSpawnSpec {
    const char *path;                  /* absolute executable path */
    char * const *argv;
    char * const *envp;
    const char *workingDirectory;      /* NULL: inherit */
    int standardInputFD;               /* -1: /dev/null */
    int standardOutputFD;              /* -1: /dev/null */
    int standardErrorFD;               /* -1: /dev/null */
    int newSession;                    /* 1: setsid(); 0: own process group */
    const char *controllingTerminal;   /* non-NULL: open as stdin/stdout/stderr and make it the controlling tty (requires newSession) */
    const PCProcessSpawnLimit *limits;
    unsigned int limitCount;
} PCProcessSpawnSpec;

typedef struct PCProcessSpawnHandle {
    long pid;                          /* -1 when fork() failed */
    int forkErrno;
    int statusFD;                      /* parent end of the launch-truth pipe, or -1 */
} PCProcessSpawnHandle;

typedef struct PCProcessSpawnStatus {
    int execFailed;                    /* the image never executed */
    int stage;                         /* 1..3 when execFailed */
    int execErrno;
    int limitSetupFailed;
} PCProcessSpawnStatus;

/* Returns 1 when a child was created (handle->pid > 0). */
int PCProcessSpawn(const PCProcessSpawnSpec *spec, PCProcessSpawnHandle *handle);

/* Reads every launch-truth record up to EOF (which arrives as soon as the
 * image is executed or the child exits) and closes handle->statusFD.  Session
 * owners call it right after PCProcessSpawn() to learn launch truth; batch
 * runs call it after the child exits. */
void PCProcessSpawnCollectStatus(PCProcessSpawnHandle *handle, PCProcessSpawnStatus *status);

/* Releases the launch-truth pipe without reading it (detached children). */
void PCProcessSpawnRelease(PCProcessSpawnHandle *handle);

#endif
