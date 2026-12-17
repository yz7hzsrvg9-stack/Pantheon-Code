#import <Cocoa/Cocoa.h>

/*
 * Leopard-safe synchronous process primitive used by command/build paths.
 * The caller runs this object off the AppKit main thread. The child receives
 * only precomputed POSIX state between fork() and execve().
 */
/* EXECUTION_RECORD_OWNERSHIP: identifies this Pantheon process
 * incarnation (pid + per-process unique token; regenerated after fork).
 * Durable execution records carry it so a later process can recognise a
 * non-terminal record whose owner is gone (interrupted, outcome unknown). */
extern NSString *PCProcessIncarnationToken(void);

/* write(2) that never raises SIGPIPE: a pipe whose reader has gone fails with EPIPE instead (audit RP-01). */
extern ssize_t PCWriteNoSigPipe(int fd, const void *bytes, size_t length);

@class PCProcessLauncher;

/* The caller binds an operation owner to its thread. Registered launchers
 * remain cancellable by that owner, including before child publication. */
extern const void *PCProcessSetOwnerForCurrentThread(const void *owner);
extern NSArray *PCProcessRegisterOwnedLauncher(PCProcessLauncher *launcher);
extern void PCProcessUnregisterOwnedLauncher(NSArray *registration);
extern void PCProcessCancelForOwner(const void *owner);
extern void PCProcessClearStoppedOwner(const void *owner);

/* Informal observer protocol for the "observer" run option; both methods are
 * called on the launcher's thread and are optional. */
@interface NSObject (PCProcessLauncherObserver)
/* Returns bytes to write to the child's stdin (interactive_input runs), or nil. */
- (NSData *)processLauncher:(PCProcessLauncher *)launcher didReadOutput:(NSData *)data fromStandardError:(BOOL)isError;
/* YES stops the run (reported as cancelled). */
- (BOOL)processLauncher:(PCProcessLauncher *)launcher shouldStopAfterElapsed:(NSTimeInterval)elapsed;
@end

@interface PCProcessLauncher : NSObject
{
    int _activePID;
    int _activeProcessGroup;
    BOOL _running;
    BOOL _cancelRequested;
}

- (BOOL)isRunning;
- (int)processIdentifier;
- (void)cancel;

/* D18-09: the canonical batch run.  options: see PCProcessLauncher.m
 * (timeout_seconds, output_limit_bytes, environment, resource_limits,
 * interactive_input, observer). */
- (NSDictionary *)runExecutable:(NSString *)executable
                      arguments:(NSArray *)arguments
               currentDirectory:(NSString *)currentDirectory
                  stdoutLogPath:(NSString *)stdoutLogPath
                  stderrLogPath:(NSString *)stderrLogPath
                combinedLogPath:(NSString *)combinedLogPath
                        options:(NSDictionary *)options;

/* Batch run returning stdout_data / stderr_data (NSData) in the result.  G5C10 F-3: the result also carries capture_complete
 * (NSNumber BOOL) and, when it is NO, capture_failure_detail: TRUNCATED (a log write or pipe read failed), UNREADABLE (a log could
 * not be read back) or BYTE_COUNT_MISMATCH (the bytes read back differ from the bytes the child wrote).  Output must not be used
 * unless capture_complete is YES and output_limit_exceeded is NO. Callers that interpret cancellation may opt into the current
 * thread owner's Stop with the owner_cancellation option. */
+ (NSDictionary *)runCapturedExecutable:(NSString *)executable
                              arguments:(NSArray *)arguments
                       currentDirectory:(NSString *)currentDirectory
                                options:(NSDictionary *)options;

/* G5C10 F-3 (owner decision): the one typed host/tool capture failure for a captured run, or nil when the capture is complete and
 * within its output limit.  It uses the canonical HOST_INTERNAL route (code BINARY_LAB_HOST_OPERATION_FAILED) with a specific
 * reason: capture_failure = CAPTURE_OUTPUT_LIMIT, or CAPTURE_INCOMPLETE plus capture_failure_detail.  It is never empty output,
 * scientific absence, a JSON/parser failure or a model obligation.  `subject` names the tool in the message. */
+ (NSDictionary *)captureFailureResultForRun:(NSDictionary *)run subject:(NSString *)subject;

/* A child that must outlive Pantheon Code (relaunch helper). */
+ (NSDictionary *)launchDetachedExecutable:(NSString *)executable arguments:(NSArray *)arguments;

@end
