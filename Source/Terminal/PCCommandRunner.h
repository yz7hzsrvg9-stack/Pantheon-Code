#import <Cocoa/Cocoa.h>

@class PCCommandPolicy;
@class PCProcessLauncher;

@protocol PCCommandRunnerDelegate <NSObject>
- (void)commandRunnerDidStart:(id)runner record:(NSDictionary *)record;
- (void)commandRunnerDidFinish:(id)runner record:(NSDictionary *)record;
@end

@interface PCCommandRunner : NSObject
{
    NSString *_workspaceRoot;
    NSString *_taskIdentifier;
    id<PCCommandRunnerDelegate> _delegate;
    PCProcessLauncher *_activeLauncher;
    NSDictionary *_testExecutionWitness;
    NSMutableDictionary *_unconfirmedFinalAudits;
    NSMutableDictionary *_unconfirmedInitialAudits;
    NSMutableDictionary *_unresolvedCommandOutcomes;
    NSMutableDictionary *_unconfirmedClaimPins;
    id _activeClaimPin; /* retains custody if unresolved-map publication fails */
    long _ownerPID; /* inherited child does not use runner monitors */
    id _queuedHumanToken;
    NSString *_settlementState;
    NSString *_settlementIdentifier;
    NSString *_settlementDetail;
    BOOL _cancelRequested;
    BOOL _runReserved;   /* D18-06: held from admission to completion */
    BOOL _cancelLatched; /* LT (B1-006): a Stop for the owning agent run also cancels a command not yet reserved */
    BOOL _prePinOutcomeUncertain;
}

+ (NSDictionary *)reconcileUnresolvedOwnersForWorkspaceRoot:(NSString *)workspaceRoot;
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
             taskIdentifier:(NSString *)taskIdentifier;
- (void)setDelegate:(id<PCCommandRunnerDelegate>)delegate;
- (void)resetTestExecutionWitness;
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context;
- (BOOL)isRunning;
/* Projection of this owner's actual command, not an independent operation counter. */
- (void)cancel;
/* LT (B1-006, A5): the agent run's Stop.  Cancels the active command and every later one on this runner, including one admitted
 * but not yet reserved when the Stop arrived.  Only for a runner owned by a single agent run (PCToolExecutor's, released with it). */
- (void)cancelIncludingPendingRuns;
/* Called only after the stopped run has settled and the user resumes. */
- (void)resetStopAfterSettlement;

- (NSDictionary *)runAgentExecutable:(NSString *)executable
                           arguments:(NSArray *)arguments
                    currentDirectory:(NSString *)currentDirectory;
- (NSDictionary *)runAgentExecutable:(NSString *)executable arguments:(NSArray *)arguments
                    currentDirectory:(NSString *)currentDirectory callContext:(NSDictionary *)callContext;

/* Authority tiers (19 Dec 2026): an agent command at Medium or High authority.  The caller (PCToolExecutor) has already wrapped the
 * command in /usr/bin/sandbox-exec with the tier's containment profile and checked it; the Agent allowlist is therefore not applied.
 * Recorded, logged, previewed, cancelled and settled exactly as an ordinary agent command (origin "agent"); displayText is the
 * command as the model asked for it, without the containment wrapper. */
- (NSDictionary *)runContainedAgentExecutable:(NSString *)executable arguments:(NSArray *)arguments
                             currentDirectory:(NSString *)currentDirectory displayText:(NSString *)displayText
                                  callContext:(NSDictionary *)callContext;

/* project-native test execution after conservative local discovery. */
- (NSDictionary *)runProjectTestExecutable:(NSString *)executable
                                  arguments:(NSArray *)arguments
                           currentDirectory:(NSString *)currentDirectory;
- (NSDictionary *)runProjectTestExecutable:(NSString *)executable
                                  arguments:(NSArray *)arguments
                           currentDirectory:(NSString *)currentDirectory
                                callContext:(NSDictionary *)callContext;

- (void)runHumanShellCommand:(NSString *)command
            currentDirectory:(NSString *)currentDirectory;

@end
