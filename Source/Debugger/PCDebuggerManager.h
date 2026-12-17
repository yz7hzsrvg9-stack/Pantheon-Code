#import <Cocoa/Cocoa.h>

extern NSString *PCDebuggerManagerDidUpdateNotification;

@interface PCDebuggerManager : NSObject
{
    NSString *_workspaceRoot;
    NSCondition *_condition;
    NSLock *_descriptorLock;   /* Rev5 closure S5 (W1-19-010): held across every write to, and the close of, the gdb input and transcript descriptors */

    int _gdbPID;
    int _gdbProcessGroup;
    int _gdbInputFD;
    int _gdbOutputFD;
    int _gdbErrorFD;
    int _inferiorFD;        /* Rev5 D-01: master side of the pty that is the inferior's terminal (never the MI channel) */
    int _inferiorSlaveFD;   /* our own open of the slave, so the master never sees hang-up while the session lives */
    int _transcriptFD;

    NSString *_supervisionStartTaskIdentifier;
    BOOL _supervisionStartReserved;
    BOOL _supervisionFinishing;
    BOOL _readerRunning;
    BOOL _expectedShutdown;
    BOOL _readerShouldStop;
    BOOL _transcriptCaptureComplete;

    NSString *_state;
    NSMutableDictionary *_activeRecord;
    NSMutableDictionary *_commandResults;
    NSDictionary *_lastStopRecord;
    NSMutableArray *_unclassifiedRecords;
    NSMutableArray *_streamRecords;
    NSMutableData *_stdoutBuffer;
    NSMutableData *_stderrBuffer;
    NSMutableData *_inferiorBuffer;
    NSMutableDictionary *_breakpointNumbersByKey;

    unsigned long long _nextToken;
    unsigned long long _stopGeneration;
    unsigned long long _streamGeneration;
    unsigned int _correlationFailures;
    unsigned int _structuralFailures;
}

+ (PCDebuggerManager *)sharedManagerForWorkspaceRoot:(NSString *)workspaceRoot;
+ (void)terminateAllDebuggerSessions;

- (NSString *)workspaceRoot;
- (NSString *)state;
- (BOOL)isSessionActive;
- (BOOL)hasUnsettledOperation;
- (NSDictionary *)capabilities;
- (NSDictionary *)debuggerStatus;
- (NSDictionary *)debuggerStatusSummary;
- (NSArray *)debuggerHistory;

- (NSDictionary *)debugLaunchLatestBuiltProductWithTaskIdentifier:(NSString *)taskIdentifier
                                                      buildResult:(NSDictionary *)buildResult;
- (NSDictionary *)debugAttachToProcessIdentifier:(int)processIdentifier
                                   taskIdentifier:(NSString *)taskIdentifier;
- (NSDictionary *)inspectCoreDumpAtPath:(NSString *)corePath
                              executablePath:(NSString *)executablePath
                              taskIdentifier:(NSString *)taskIdentifier;
- (NSDictionary *)setBreakpointAtWorkspaceRelativePath:(NSString *)relativePath
                                                   line:(unsigned int)line;
- (NSDictionary *)removeBreakpointAtWorkspaceRelativePath:(NSString *)relativePath
                                                      line:(unsigned int)line;
- (NSArray *)storedBreakpoints;
- (NSDictionary *)currentSourceLocation;
- (NSDictionary *)continueExecution;
- (NSDictionary *)stepExecutionWithKind:(NSString *)kind;
- (NSDictionary *)threads;
- (NSDictionary *)stackFrames;
- (NSDictionary *)selectFrame:(unsigned int)frame;
- (NSDictionary *)locals;
- (NSDictionary *)arguments;
- (NSDictionary *)readMemoryAtExpression:(NSString *)expression
                               byteCount:(unsigned int)byteCount;
- (NSDictionary *)detach;
- (NSDictionary *)terminateDebugger;
/* G5C16 F37-09: the latched evidence-transcript persistence facts of the active session ({} when none); every debug_*
 * result carries them as evidence_retention_status. */
- (NSDictionary *)evidenceRetentionStatus;

@end
