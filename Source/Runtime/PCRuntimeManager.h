#import <Cocoa/Cocoa.h>

@class PCProcessLauncher;

extern NSString *PCRuntimeManagerDidUpdateNotification;

@interface PCRuntimeManager : NSObject
{
    NSString *_workspaceRoot;
    PCProcessLauncher *_launcher;

    NSMutableData *_stdoutTailData;
    NSMutableData *_stderrTailData;
    unsigned long long _stdoutReadOffset;
    unsigned long long _stderrReadOffset;

    NSMutableDictionary *_activeRecord;
    NSDictionary *_lastRuntimeRecord;
    NSMutableDictionary *_unconfirmedRuntimeRecords; /* process-local owner observations, keyed by runtime identity */

    BOOL _userTerminationRequested;
    BOOL _timeoutTerminationRequested;
    BOOL _watchdogWarningPublished;
    BOOL _finishing;
    NSString *_launchReservedTaskIdentifier;
    BOOL _launchReserved;   /* P4-02: admission and reservation of a launch are one atomic step */
    NSTimeInterval _lastLivePublishReferenceTime;

    NSTimeInterval _warningInterval;
    NSTimeInterval _hardLimitInterval;
}

+ (PCRuntimeManager *)sharedManagerForWorkspaceRoot:(NSString *)workspaceRoot;
+ (void)terminateAllManagedProducts;

- (NSString *)workspaceRoot;
- (BOOL)isRunning;
- (BOOL)hasUnsettledRuntimeOperation;
- (NSDictionary *)currentRuntimeRecord;
- (NSArray *)runtimeHistoryWithFailure:(NSString **)failure;

- (NSDictionary *)launchLatestBuiltProductWithTaskIdentifier:
    (NSString *)taskIdentifier
                                               buildResult:
    (NSDictionary *)buildResult;

- (NSDictionary *)terminateProduct;
- (NSDictionary *)runtimeStatus;
- (NSDictionary *)codingPresentationForRuntimeEnvelope:(NSDictionary *)envelope;
/* Current-process owner record only; never falls back to disk. */
- (NSDictionary *)liveRuntimeRecord;
- (NSArray *)unconfirmedRuntimeRecords;
- (NSDictionary *)runtimeOutputWithMaximumCharacters:
    (NSUInteger)maximumCharacters;

@end
