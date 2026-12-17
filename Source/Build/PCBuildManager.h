#import <Cocoa/Cocoa.h>

@class PCBuildManager;
@class PCProcessLauncher;

extern NSString *PCBuildManagerDidFinishBuildNotification;

@protocol PCBuildManagerDelegate <NSObject>
- (void)buildManager:(PCBuildManager *)manager didFinishWithResult:(NSDictionary *)result;
@optional
- (void)buildManager:(PCBuildManager *)manager didFinishWithResult:(NSDictionary *)result completionContext:(id)context;
@end

@interface PCBuildManager : NSObject
{
    NSOperationQueue *_queue;
    NSDictionary *_lastBuildResult;
    NSDictionary *_testExecutionWitness;
    NSString *_currentBuildIdentifier;
    PCProcessLauncher *_activeLauncher;
    BOOL _cancelRequested;
    BOOL _cancelLatched;   /* LT (B1-006): the owning agent run's Stop also cancels a build not yet started */
}

+ (BOOL)hasAdmittedBuildInWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)admittedBuildIdentifiersInWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSDictionary *)reconcileUnresolvedBuildsInWorkspaceRoot:(NSString *)workspaceRoot;

- (void)buildProjectAtPath:(NSString *)projectPath workspaceRoot:(NSString *)workspaceRoot target:(NSString *)target configuration:(NSString *)configuration delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context;
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath workspaceRoot:(NSString *)workspaceRoot target:(NSString *)target configuration:(NSString *)configuration action:(NSString *)action testCallContext:(NSDictionary *)context;
- (void)buildProjectAtPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context;
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration action:(NSString *)action;
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration action:(NSString *)action testCallContext:(NSDictionary *)context;
- (void)resetTestExecutionWitness;
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context;
- (NSDictionary *)lastBuildResult;
- (NSString *)lastBuildLogPath;
- (NSString *)lastBuildLogWithMaxBytes:(unsigned int)maxBytes truncated:(BOOL *)truncated;
/* Read the log belonging to the already captured owner result, even if a
 * later Build completes before the read. */
- (NSString *)buildLogForResult:(NSDictionary *)result maxBytes:(unsigned int)maxBytes truncated:(BOOL *)truncated;
- (void)cancelAllBuilds;
- (BOOL)hasUnsettledBuildOperation;
/* LT (B1-006, A5): the agent run's Stop -- cancels the active build and every later one on this manager (PCToolExecutor's only). */
- (void)cancelAllBuildsIncludingPending;
- (void)resetStopAfterSettlement;

@end
