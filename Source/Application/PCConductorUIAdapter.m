/* PCConductorUIAdapter.m -- implements PCConductorPresenting over the one PCConductor.  This file is an application target
 * Sources member; native supported-platform compilation and execution remain unverified.  No second lifecycle: every state shown comes from the conductor's own durable record; every lifecycle
 * change goes through a PCConductor entry.  A capability the conductor does not provide returns an explicit visible
 * "unavailable in this development build" result; nothing falls back to the retired session path. */
#import "PCConductorUIAdapter.h"
#import "../Conductor/PCConductor.h"
#import "../Conductor/PCConductorLiveProvider.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../AI/PCAIProviderRegistry.h"
#import "../Security/PCKeychain.h"
#import "../UI/PCExecutionPresentation.h"
#import "../Stage16/PCResourceLedger.h"
#import "../Stage16/PCLineageOwner.h"
#import "../Build/PCBuildHistoryStore.h"
#import "../JSON/PCJSON.h"
#import "../Runtime/PCRuntimeManager.h"
#import "../UI/PCInvestigationPanes.h"
#import "../Stage16/PCLineageCore.h"
#include "../Conductor/PCConductorPaging.h"
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

/* ------------------------------------------------------------------ constants re-homed from the retired session type */
NSString * const PCConductorAuthorityDefaultsKey = @"PantheonCode.PermissionMode";   /* same stored string: the user's setting survives */
NSString * const PCConductorAuthorityLow = @"LOW";
NSString * const PCConductorAuthorityMedium = @"MEDIUM";
NSString * const PCConductorAuthorityHigh = @"HIGH";
NSString * const PCConductorUserInputsPresentedNotification = @"PCConductorUserInputsPresentedNotification";
NSString * const PCConductorUserInputIdentifiersKey = @"identifiers";
NSString * const PCConductorUserInputTaskKey = @"task";
NSString * const PCConductorUnavailableSuffix = @"unavailable in this development build";

/* Cause bits and primary codes of the presentation vocabulary (PCExecutionVocabulary.h PC_EX_CAUSE_* / pc_ex_primary, checked by
 * QUALIFICATION/sonnet/check_ui_bindings.py).  Written as numbers because PCExecutionVocabulary.h's enum names collide with
 * PCConductorCore.h's (PC_EV_*, PC_TR_*) and the two must not share a translation unit. */
enum { PCUIPrimaryNone = 0, PCUIPrimaryHostDefect = 1, PCUIPrimaryUserRequested = 2, PCUIPrimaryStagnation = 3,
       PCUIPrimaryProviderFailure = 5 };
enum { PCUICauseHostDefect = 0x01, PCUICauseUserRequested = 0x02, PCUICauseStagnation = 0x04,
       PCUICauseProviderFailure = 0x10 };
enum { PCUIStagRepetition = 0x01 };
enum { PCUIDependencyExternalEvidence = 1, PCUIDependencyUserTest = 2, PCUIDependencyLocalAccess = 3 };

static NSDictionary *PCUIUnavailable(NSString *detail)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"ok", detail, @"error",
            [NSNumber numberWithBool:YES], @"deferred_intake_chain_stopped", nil];
}

static NSDictionary *PCUIResultWithPendingClose(NSDictionary *result, NSString *reason)
{
    NSMutableDictionary *copy=[NSMutableDictionary dictionaryWithDictionary:result];
    NSString *prior=[copy objectForKey:@"error"];
    NSString *closeReason=(reason ?: @"The investigation close is pending or uncertain.");
    [copy setObject:([prior isKindOfClass:[NSString class]] && [prior length]>0U ? [NSString stringWithFormat:@"%@ Close remains pending: %@",prior,closeReason] : closeReason) forKey:@"error"];
    return copy;
}

static NSString *PCUIUnavailableText(NSString *what, NSString *need)
{
    return [NSString stringWithFormat:@"%@ is %@: %@", what, PCConductorUnavailableSuffix, need];
}

static int PCUIStateCodeForRecord(const pc_cond_record *r)
{
    switch (r->state) {
        case PC_ST_ACTIVE:  return (int)PCUIStateRunning;   /* callers show INTERRUPTED instead when no run is open (see PCUIDisplayCode) */
        case PC_ST_WAITING: return (int)PCUIStateWaiting;
        case PC_ST_PAUSED:  return (int)PCUIStatePaused;
        case PC_ST_ENDED:   return (int)PCUIStateEnded;
        default:            return (int)PCUIStateNone;
    }
}

static int PCUIPrimaryForRecord(const pc_cond_record *r, unsigned int *causes, unsigned int *stag)
{
    *causes = 0U; *stag = 0U;
    if (r->state != PC_ST_PAUSED) return (int)PCUIPrimaryNone;
    switch (r->pause_reason) {
        case PC_PAUSE_USER:        *causes = PCUICauseUserRequested; return (int)PCUIPrimaryUserRequested;
        case PC_PAUSE_HOST_DEFECT: *causes = PCUICauseHostDefect; return (int)PCUIPrimaryHostDefect;
        case PC_PAUSE_PROVIDER:    *causes = PCUICauseProviderFailure; return (int)PCUIPrimaryProviderFailure;
        case PC_PAUSE_REPETITION:  *causes = PCUICauseStagnation; *stag = PCUIStagRepetition; return (int)PCUIPrimaryStagnation;
        case PC_PAUSE_TRAJECTORY:  *causes = PCUICauseStagnation; return (int)PCUIPrimaryStagnation;
        default:                   return (int)PCUIPrimaryNone;   /* ACTION_FAILED: shown as UNSPECIFIED with its detail, never relabelled */
    }
}

static BOOL PCUIBlankResumeEligible(const pc_cond_record *r)
{
    if (r==NULL || r->state!=PC_ST_PAUSED) return NO;
    return (r->pause_reason==PC_PAUSE_USER || r->pause_reason==PC_PAUSE_PROVIDER ||
            r->pause_reason==PC_PAUSE_REPETITION || r->pause_reason==PC_PAUSE_TRAJECTORY ||
            pc_cond_is_legacy_resource_pause(r));
}

static NSString *PCUIReasonName(const pc_cond_record *r)
{
    if (r->state != PC_ST_PAUSED) return @"";
    switch (r->pause_reason) {
        case PC_PAUSE_USER:        return @"USER_REQUESTED";
        case PC_PAUSE_HOST_DEFECT: return @"HOST_DEFECT";
        case PC_PAUSE_PROVIDER:    return @"PROVIDER_FAILURE";
        case PC_PAUSE_REPETITION:  return @"MODEL_STAGNATION";
        case PC_PAUSE_TRAJECTORY:  return @"TRAJECTORY";
        default:                   return @"ACTION_FAILED";
    }
}

/* A record still ACTIVE while no run is open was interrupted by process death (PCExecutionVocabulary.h PC_EX_INT_PROCESS_DEATH = 1). */
static int PCUIDisplayCode(const pc_cond_record *r, BOOL running, BOOL held)
{
    return (!running && !held && r->state==PC_ST_ACTIVE) ? (int)PCUIStateInterrupted : PCUIStateCodeForRecord(r);
}
static NSString *PCUIString(const char *s) { NSString *t = (s != NULL ? [NSString stringWithUTF8String:s] : nil); return (t != nil ? t : @""); }

@interface PCConductorUIAdapter (MonitorSafeProjection)
- (id<PCConductorProgressDelegate>)retainedDelegate;
- (BOOL)installRecoverableSnapshot:(NSDictionary *)snapshot error:(NSString **)error;
- (NSDictionary *)canonicalProjectionUnderLock;
- (NSDictionary *)taskPresentationSnapshotUnderLock;
- (NSDictionary *)recoverableTaskInfoUnderLock;
- (NSDictionary *)answerFollowUpQuestion:(NSString *)question;   /* 21 Dec: defined after its first use (gcc-4.0) */
- (void)closeAttemptInterruptedForConductor:(PCConductor *)conductor;
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut;
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl;
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault reentryText:(NSString *)reentryText identifier:(NSString **)identifier;
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault reentryText:(NSString *)reentryText identifier:(NSString **)identifier expectedLineage:(NSString *)expected;
- (NSDictionary *)finishRetained:(PCConductor *)conductor;
- (NSDictionary *)abandonRetained:(PCConductor *)conductor reason:(NSString *)reason;
- (void)noteInputsPresentedByConductor:(PCConductor *)conductor;
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault;
@end

typedef struct { PCConductorUIAdapter *adapter; PCConductor *conductor; int done, cleaned; } PCUICloseCleanup;
static void PCUIFinishCloseAttempt(void *opaque)
{
    PCUICloseCleanup *cleanup=(PCUICloseCleanup *)opaque;
    if (cleanup==NULL || cleanup->cleaned) return;
    cleanup->cleaned=1;
    if (!cleanup->done) [cleanup->adapter closeAttemptInterruptedForConductor:cleanup->conductor];
    [cleanup->adapter release];
}
static void PCUIReleaseRetainedConductor(void *opaque)
{
    PCConductor **slot=(PCConductor **)opaque;
    if (slot!=NULL && *slot!=nil) { PCConductor *conductor=*slot; *slot=nil; [conductor release]; }
}

/* 20-12 (Astra): counts conductor lifecycles begun (start or reopen, queued or synchronous), so the window can tell
 * whether a close it is about to retry still belongs to the operation Stop addressed.  One adapter; guarded by it. */
static unsigned long PCUIConductorLifecycleGeneration = 0UL;   /* advanced at admission, in the same lock that sets _running */
static unsigned long PCUIStopAddressedGeneration = 0UL;        /* set by requestUserStop: the lifecycle whose custody it found; 0 none */

@implementation PCConductorUIAdapter

- (BOOL)respondsToSelector:(SEL)selector
{
    if (selector == @selector(conductorRequestTaskApproval:)) {
        id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
        BOOL available=(delegate != nil && [delegate respondsToSelector:@selector(conductorPresenterRequestTaskApproval:)]);
        [delegate release];
        return available;
    }
    return [super respondsToSelector:selector];
}
- (BOOL)finishClosingConductor:(PCConductor *)conductor error:(NSString **)error
{
    NSString *why=nil;
    BOOL closed, designated=NO;
    PCConductor *oldRunning=nil, *oldBlocked=nil;
    PCUICloseCleanup cleanup;
    memset(&cleanup,0,sizeof(cleanup)); cleanup.adapter=self; cleanup.conductor=conductor;
    /* 20-12 (Astra): every operation exit closes here, driven or not (user-test returns, refused reopens, abandoned
     * actions, retries): no loop is left to consume a Stop, so any latch is retired before the close is attempted. */
    [conductor endRunnableExecution];
    [self retain];
    @synchronized(self) { if (!_uiClosing) { _uiClosing=YES; designated=YES; } }
    if (!designated) { if (error!=NULL) *error=@"An investigation close is already in progress."; [self release]; return NO; }
    @try {
        closed=[conductor closeChecked:&why];
        if ([[[conductor resourceUsageSummary] objectForKey:@"resource_observation_unknown"] boolValue]) {
            @synchronized(self) {
                if (_resourceSnapshot!=nil) {
                    NSMutableDictionary *qualified=[NSMutableDictionary dictionaryWithDictionary:_resourceSnapshot];
                    [qualified setObject:[NSNumber numberWithBool:YES] forKey:@"resource_observation_unknown"];
                    [_resourceSnapshot release]; _resourceSnapshot=[qualified copy];
                }
            }
        }
        if (closed) [conductor setActivityDelegate:nil];
        @synchronized(self) {
            _uiClosing=NO;
            if (closed) {
                _running=NO; _closeBlocked=NO;
                oldRunning=_runningConductor; _runningConductor=nil;
                oldBlocked=_blockedConductor; _blockedConductor=nil;
            }
            else {
                if (_blockedConductor!=conductor) { oldBlocked=_blockedConductor; _blockedConductor=[conductor retain]; }
                _running=YES; _closeBlocked=YES;
            }
        }
        [oldRunning release]; [oldBlocked release];
        if (!closed && error!=NULL) *error=(why!=nil ? why : @"The investigation close is pending or its outcome is uncertain.");
        cleanup.done=1;
    } @finally { PCUIFinishCloseAttempt(&cleanup); }
    return closed;
}

- (void)closeAttemptInterruptedForConductor:(PCConductor *)conductor
{
    PCConductor *oldBlocked=nil;
    @synchronized(self) {
        if (_uiClosing) {
            if (_blockedConductor!=conductor) { oldBlocked=_blockedConductor; _blockedConductor=[conductor retain]; }
            _running=YES; _closeBlocked=YES; _uiClosing=NO;
        }
    }
    [oldBlocked release];
}

- (BOOL)retryBlockedClose:(NSString **)error
{
    PCConductor *conductor=nil;
    BOOL blocked, closed=NO;
    @synchronized(self) { blocked=_closeBlocked; if (blocked) conductor=[_blockedConductor retain]; }
    if (!blocked) return YES;
    if (conductor==nil) { if (error!=NULL) *error=@"The retained close context is unavailable."; return NO; }
    @try { closed=[self finishClosingConductor:conductor error:error]; }
    @finally { PCUIReleaseRetainedConductor(&conductor); }
    return closed;
}

- (BOOL)hasExecutionCustody
{
    BOOL held;
    @synchronized(self) { held=(_running || _followUpActive || _runningConductor!=nil || _blockedConductor!=nil || _uiClosing || _closeBlocked); }
    return held;
}

- (BOOL)hasPendingClose
{
    BOOL pending;
    @synchronized(self) { pending=(_closeBlocked || _blockedConductor!=nil); }
    return pending;
}

- (NSDictionary *)retryPendingClose
{
    NSString *error=nil;
    if (![self retryBlockedClose:&error]) return PCUIUnavailable(error ?: @"The investigation close is still pending.");
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"The pending investigation close has settled.",@"answer",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
}
- (id)initWithWorkspaceRoot:(NSString *)root { return [self initWithWorkspaceRoot:root historyRoot:nil provider:nil]; }
- (id)initWithWorkspaceRoot:(NSString *)root historyRoot:(NSString *)history provider:(id<PCConductorProvider>)provider
{
    if ((self=[super init])) { _workspaceRoot=[root copy]; _historyRoot=[history copy]; _injectedProvider=[provider retain]; }
    return self;
}
- (void)dealloc
{
    [_conductor close]; [_conductor release]; [_injectedProvider release]; [_workspaceRoot release]; [_historyRoot release];
    [_runningConductor release]; [_blockedConductor release]; [_followUpProvider release];
    [_lineage release]; [_permissionMode release]; [_resourceSnapshot release]; [_terminalPresentationSnapshot release]; [_codingBuildSnapshot release]; [_codingBuildSnapshotLineage release]; [_pendingSnapshot release]; [_userActionSnapshot release];
    if (_snapshot != NULL) free(_snapshot);
    [super dealloc];
}
- (void)setPermissionMode:(NSString *)mode
{
    NSString *valid = (mode==nil ? PCConductorAuthorityMedium : mode);
    @synchronized(self) {
        [_permissionMode release]; _permissionMode=[valid copy];
        [_conductor setPermissionMode:valid];
    }
}
- (void)setProgressDelegate:(id<PCConductorProgressDelegate>)delegate { @synchronized(self) { _progressDelegate=delegate; } }

/* ----------------------------------------------------------------------------------------- presentation callbacks */
- (id<PCConductorProgressDelegate>)retainedDelegate { id d; @synchronized(self) { d=[_progressDelegate retain]; } return d; }
/* A single classification table; an unknown activity is never hidden. */
+ (NSString *)destinationForActivity:(NSString *)activity
{
    if ([activity hasPrefix:@"Requesting model decision "] || [activity hasPrefix:@"Retrying model request "]) return @"status";
    if ([activity hasPrefix:@"Checking "] || [activity hasPrefix:@"Committed decision "] || [activity hasPrefix:@"Completing interrupted turn "] || [activity hasPrefix:@"Rebasing context"] || [activity hasPrefix:@"Recovered retained user message"]) return @"run";
    if ([activity hasPrefix:@"Step: "] || [activity hasPrefix:@"Note: "]) return @"run";
    if ([activity hasPrefix:@"A finding was recorded"]) return @"finding";
    if ([activity hasPrefix:@"The rebased request cannot fit the selected context limit."]) return @"action";
    if ([activity hasPrefix:@"Supervision notice "] || [activity hasPrefix:@"Native continuation unavailable"] || [activity hasPrefix:@"Provider request capture failed"] || [activity hasPrefix:@"Context overhead"]) return @"diagnostics";
    return @"conversation";
}
static NSString *PCW36Arg(NSDictionary *arguments, NSString *key)
{
    id value=[arguments objectForKey:key];
    if ([value isKindOfClass:[NSString class]]) return ([value length]>0U ? value : nil);
    if ([value isKindOfClass:[NSNumber class]]) return [value stringValue];
    return nil;
}
static NSString *PCW36Place(NSString *path)
{
    if (path==nil || [path isEqual:@"."] || [path isEqual:@"./"]) return @"the workspace";
    return ([path hasPrefix:@"./"] ? [path substringFromIndex:2U] : path);
}
/* One plain line for one tool call, read from the committed decision: what the model looked at or did. */
+ (NSString *)w36DescribeCall:(NSString *)name arguments:(id)rawArguments
{
    NSDictionary *a=([rawArguments isKindOfClass:[NSDictionary class]] ? rawArguments : nil);
    if (a==nil && [rawArguments isKindOfClass:[NSString class]]) { id parsed=[PCJSON parseJSONString:rawArguments error:NULL]; if ([parsed isKindOfClass:[NSDictionary class]]) a=parsed; }
    if (a==nil) a=[NSDictionary dictionary];
    NSString *path=PCW36Arg(a,@"path"), *query=PCW36Arg(a,@"query");
    if ([name isEqual:@"read_file"]) return [NSString stringWithFormat:@"Read %@",PCW36Place(path)];
    if ([name isEqual:@"read_file_range"]) {
        NSInteger start=[PCW36Arg(a,@"start_line") integerValue], count=[PCW36Arg(a,@"line_count") integerValue];
        if ([[a objectForKey:@"from_end"] boolValue]) return [NSString stringWithFormat:@"Read the last %ld lines of %@",(long)count,PCW36Place(path)];
        if (start>0 && count>0) return [NSString stringWithFormat:@"Read %@, lines %ld–%ld",PCW36Place(path),(long)start,(long)(start+count-1)];
        return [NSString stringWithFormat:@"Read part of %@",PCW36Place(path)];
    }
    if ([name isEqual:@"list_directory"]) return [NSString stringWithFormat:@"Listed %@",PCW36Place(path)];
    if ([name isEqual:@"search_text"] || [name isEqual:@"search_files"] || [name isEqual:@"grep"])
        return ([path length]>0U && ![path isEqual:@"."] ? [NSString stringWithFormat:@"Searched %@ for “%@”",PCW36Place(path),(query?query:@"text")] : [NSString stringWithFormat:@"Searched for “%@”",(query?query:@"text")]);
    if ([name isEqual:@"read_tool_result"]) return (query!=nil ? [NSString stringWithFormat:@"Looked through an earlier result for “%@”",query] : @"Went back over an earlier result");
    if ([name isEqual:@"run_command"]) {
        NSString *command=PCW36Arg(a,@"executable"); id args=[a objectForKey:@"arguments"];
        if ([args isKindOfClass:[NSArray class]] && [args count]>0U) command=[NSString stringWithFormat:@"%@ %@",(command?command:@""),[args componentsJoinedByString:@" "]];
        return [NSString stringWithFormat:@"Ran %@",(command?command:@"a command")];
    }
    if ([name isEqual:@"workspace_info"]) return @"Looked at the workspace";
    if ([name isEqual:@"notebook_update"]) return @"Updated its notes";
    if ([name rangeOfString:@"write"].location!=NSNotFound || [name rangeOfString:@"create_file"].location!=NSNotFound) return [NSString stringWithFormat:@"Wrote %@",PCW36Place(path)];
    if ([name rangeOfString:@"edit"].location!=NSNotFound || [name rangeOfString:@"patch"].location!=NSNotFound || [name rangeOfString:@"replace"].location!=NSNotFound) return [NSString stringWithFormat:@"Edited %@",PCW36Place(path)];
    if ([name rangeOfString:@"build"].location!=NSNotFound) return @"Built the project";
    if ([name isEqual:@"run_tests"]) return @"Ran the tests";
    {
        NSString *words=[[name stringByReplacingOccurrencesOfString:@"_" withString:@" "] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([words length]==0U) return @"Took a step";
        return [[[words substringToIndex:1U] uppercaseString] stringByAppendingString:[words substringFromIndex:1U]];
    }
}
+ (NSArray *)w36ReadableStepsForDecision:(id)decision
{
    NSMutableArray *steps=[NSMutableArray array];
    if (![decision isKindOfClass:[NSDictionary class]]) return steps;
    id calls=[decision objectForKey:@"calls"]; if (![calls isKindOfClass:[NSArray class]] || [calls count]==0U) return steps;   /* a turn with no calls is the answer itself */
    id text=[decision objectForKey:@"text"];
    if ([text isKindOfClass:[NSString class]]) {
        NSString *note=[[[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] componentsJoinedByString:@" "] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([note length]>240U) note=[[note substringToIndex:239U] stringByAppendingString:@"…"];
        if ([note length]>0U) [steps addObject:[@"Note: " stringByAppendingString:note]];
    }
    for (id call in calls) {
        if (![call isKindOfClass:[NSDictionary class]] || ![[call objectForKey:@"name"] isKindOfClass:[NSString class]]) continue;
        [steps addObject:[@"Step: " stringByAppendingString:[self w36DescribeCall:[call objectForKey:@"name"] arguments:[call objectForKey:@"arguments"]]]];
    }
    return steps;
}
- (void)conductorDidEmitActivity:(NSString *)activity
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
    if (activity != nil && [delegate respondsToSelector:@selector(conductorPresenter:didEmitActivity:)]) {
        [delegate conductorPresenter:self didEmitActivity:activity];
        /* 12 Dec (owner): the live run says what was done. The committed decision is already on disk; read it, never change it. */
        if ([activity hasPrefix:@"Committed decision "]) {
            unsigned int turn=(unsigned int)[[activity substringFromIndex:19U] intValue];
            PCConductor *c=nil; @synchronized(self) { c=[_runningConductor retain]; }
            NSString *root=[[[c stateRoot] copy] autorelease]; [c release];
            if (turn>0U && [root length]>0U) {
                NSData *data=[NSData dataWithContentsOfFile:[root stringByAppendingPathComponent:[NSString stringWithFormat:@"decision-%06u-json",turn]]];
                id decision=(data!=nil ? [PCJSON parseJSONData:data error:NULL] : nil);
                for (NSString *step in [[self class] w36ReadableStepsForDecision:decision]) [delegate conductorPresenter:self didEmitActivity:step];
            }
        }
    }
    [delegate release];
}
/* Copy of the conductor's record, taken on the run's own thread between turns: the live record is never read from another
 * thread.  Returns the turn count of the copy. */
- (unsigned int)captureSnapshot:(PCConductor *)c
{
    const pc_cond_record *r=[c record]; unsigned int turns=0U; NSDictionary *resources, *userAction; NSArray *pending; BOOL pendingKnown, held;
    if (r==NULL) return 0U;
    resources=[[c resourceUsageSummary] copy];
    pending=[[NSArray alloc] initWithArray:[c pendingOperations] copyItems:YES];
    pendingKnown=[c pendingPresentationAvailable];
    userAction=[[c userActionProjection] copy];
    if (r->state==PC_ST_WAITING && r->wait_kind==PC_WAIT_QUESTION) {
        NSDictionary *check=[c userCheckProjection];
        [userAction release]; userAction=([check isKindOfClass:[NSDictionary class]] ? [[NSDictionary alloc] initWithObjectsAndKeys:@"USER_CHECK",@"kind",check,@"check",nil] : nil);
    }
    held=[c waitingForSupervisionSettlement];
    /* A concluded result is rendered from one matched terminal snapshot below.
     * Do not consume a separate owner read for telemetry before that snapshot. */
    BOOL concluded=(r->state==PC_ST_ENDED && r->end_reason==PC_END_CONCLUDED);
    NSDictionary *terminal=(concluded ? [[c terminalPresentation] copy] : nil);
    NSString *outcome=(concluded ? ([[terminal objectForKey:@"kind"] isEqual:@"TERMINAL_CONCLUSION"] ? [terminal objectForKey:@"outcome"] : nil) : ([c respondsToSelector:@selector(scientificOutcomeForPresentation)] ? [c scientificOutcomeForPresentation] : nil));
    int scientificCode=([outcome isEqual:@"NONE"] ? 0 : ([outcome isEqual:@"COMPLETED"] ? 1 : ([outcome isEqual:@"BLOCKED"] ? 2 : ([outcome isEqual:@"INCONCLUSIVE"] ? 3 : -1))));
    @synchronized(self) {
        _scientificOutcomeCode=scientificCode;
        [_terminalPresentationSnapshot release]; _terminalPresentationSnapshot=terminal;
        _supervisionSettlementHeld=held;
        if (_snapshot==NULL) _snapshot=malloc(sizeof(pc_cond_record));
        if (_snapshot != NULL) { memcpy(_snapshot, r, sizeof(pc_cond_record)); _haveSnapshot=YES; turns=((const pc_cond_record *)_snapshot)->turns_used; }
        if (resources==nil && _resourceSnapshot!=nil && [_lineage isEqual:[c lineageIdentifier]]) {
            NSMutableDictionary *known=[NSMutableDictionary dictionaryWithDictionary:_resourceSnapshot];
            [known setObject:[NSNumber numberWithBool:YES] forKey:@"resource_observation_unknown"];
            resources=[known copy];
        }
        [_resourceSnapshot release]; _resourceSnapshot=resources;
        [_pendingSnapshot release]; _pendingSnapshot=pending; _pendingCoverageKnown=pendingKnown;
        [_userActionSnapshot release]; _userActionSnapshot=userAction;
    }
    return turns;
}
/* Emits the state the snapshot shows.  Presentation only. */
- (void)emitExecutionState
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate]; NSDictionary *presentation=nil; NSString *task=nil;
    @synchronized(self) {
        if (_haveSnapshot && _snapshot != NULL) {
            const pc_cond_record *r=(const pc_cond_record *)_snapshot; int code=PCUIDisplayCode(r,_running,_supervisionSettlementHeld);
            NSMutableDictionary *state=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:code],@"state",
                PCUIString(pc_xp_state_name(code)),@"state_name",PCUIReasonName(r),@"reason_name",nil];
            if (r->state==PC_ST_PAUSED && r->pause_detail[0] != '\0') [state setObject:PCUIString(r->pause_detail) forKey:@"pause_detail"];
            if (r->state==PC_ST_ACTIVE && _supervisionSettlementHeld) {
                [state setObject:[NSNumber numberWithBool:YES] forKey:@"supervision_settlement_pending"];
                [state setObject:@"WAITING_FOR_OPERATION_SETTLEMENT" forKey:@"reason_name"];
            }
            [state setObject:[self taskPresentationSnapshotUnderLock] forKey:@"_l16_snapshot"];
            presentation=[NSDictionary dictionaryWithDictionary:state];
            task=[[_lineage copy] autorelease];
        }
    }
    if (presentation != nil && [delegate respondsToSelector:@selector(conductorPresenter:didChangeExecutionState:taskIdentifier:)])
        [delegate conductorPresenter:self didChangeExecutionState:presentation taskIdentifier:(task != nil ? task : @"")];
    [delegate release];
}
- (void)emitCommittedTurn:(unsigned int)turn
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
    if ([delegate respondsToSelector:@selector(conductorPresenter:didCommitTurn:)]) [delegate conductorPresenter:self didCommitTurn:turn];
    [delegate release];
}

/* ------------------------------------------------------------------------------------------------------ provider */
- (id<PCConductorProvider>)providerWithError:(NSString **)error
{
    NSString *name, *model, *key, *protocol; NSDictionary *config; NSError *keyError=nil; NSURL *url;
    if (_injectedProvider != nil) return _injectedProvider;
    name=[PCAIProviderRegistry selectedProvider]; config=[PCAIProviderRegistry configurationForProvider:name];
    model=[PCAIProviderRegistry selectedModelForProvider:name]; key=[PCKeychain secretForService:[PCAIProviderRegistry keychainServiceForProvider:name] error:&keyError];
    if (keyError != nil) { if(error) *error=[NSString stringWithFormat:@"Keychain access failed: %@",[keyError localizedDescription]]; return nil; }
    if (![model length]) { if(error) *error=@"No model is selected in Preferences."; return nil; }
    url=[NSURL URLWithString:[config objectForKey:@"baseURL"]]; protocol=([PCAIProviderRegistry usesResponsesAPI] ? @"responses" : @"chat");
    {
        PCConductorLiveProvider *p=[[[PCConductorLiveProvider alloc] initWithEndpointURL:url protocol:protocol model:model apiKey:(key != nil ? key : @"")
            reasoningEffort:[PCAIProviderRegistry reasoningEffortForProvider:name model:model]
            captureRequests:[[NSUserDefaults standardUserDefaults] boolForKey:PCAICaptureProviderRequestsDefaultsKey]] autorelease];
        [p setContextLimitTokens:[PCAIProviderRegistry contextLimitTokensForProvider:name model:model]];
        [p setAdditionalHeaders:[PCAIProviderRegistry requestHeadersForProvider:name workspaceID:[PCAIProviderRegistry workspaceIDForProvider:name]]];
        if (p==nil && error) *error=@"The configured provider endpoint is unavailable or invalid.";
        return p;
    }
}

/* ---------------------------------------------------------------------------------------------------- run results */
- (NSDictionary *)resultForConductor:(PCConductor *)c
{
    const pc_cond_record *r=[c record];
    if (_supervisionSettlementHeld || [c waitingForSupervisionSettlement])
        return PCUIUnavailable(@"A supervision pause is pending while a live runtime, debugger, or build operation settles. No further decision was requested; try again after it settles.");
    if ([c lifecyclePublicationError] != nil)
        return PCUIUnavailable([NSString stringWithFormat:@"A lifecycle transition could not be saved: %@. The displayed state is the last committed state; recovery is required before further work.", [c lifecyclePublicationError]]);
    if (r==NULL) return PCUIUnavailable(@"Conductor state is unavailable.");
    if (r->state==PC_ST_PAUSED && r->pause_reason!=PC_PAUSE_USER) {
        NSString *detail=PCUIString(r->pause_detail);
        NSDictionary *boundary=[c lastBoundaryDefect];
        if (r->pause_reason==PC_PAUSE_HOST_DEFECT) {
            NSMutableString *message=[NSMutableString stringWithFormat:@"Investigation paused because of a host failure: %@.",
                ([detail length] ? detail : @"the host did not provide a failure detail")];
            NSString *ownerRecord=[boundary objectForKey:@"record"];
            if ([ownerRecord isKindOfClass:[NSString class]] && [ownerRecord length])
                [message appendFormat:@"\nOwner diagnostic:\n%@",ownerRecord];
            if ([detail hasPrefix:@"PENDING_EVIDENCE_INTAKE_FAILED"]) {
                NSArray *diagnostics=[c pendingBreadcrumbs];
                if ([diagnostics count]) [message appendString:@"\nAvailable owner diagnostics (which may include earlier failures):"];
                for (id diagnostic in diagnostics)
                    if ([diagnostic isKindOfClass:[NSString class]] && [diagnostic length])
                        [message appendFormat:@"\n%@",diagnostic];
            }
            if ([detail hasPrefix:@"SCIENTIFIC_OWNER_INCOMPLETE"])
                [message appendString:@"\nScientific integrity is unresolved; the investigation cannot safely continue. Retained records are preserved."];
            else if (pc_cond_is_legacy_resource_pause(r))
                [message appendString:@"\nSend a message to continue from this legacy resource pause."];
            else if ([detail rangeOfString:@"COMMAND_PROCESS_SETTLEMENT_UNCONFIRMED"].location!=NSNotFound)
                /* Step 1 (20-12): sending a message cannot settle a command whose process settlement is unconfirmed. */
                [message appendString:@"\nSending a message does not settle this command. Use Stop to request cancellation of the processes this investigation still owns; the close is then retried. The close can remain pending if the host still cannot establish that the command's processes have ended. If the host failure persists, provide the diagnostic above when seeking help."];
            else
                [message appendString:@"\nAfter the cause clears, send a message to continue. If the host failure persists, provide the diagnostic above when seeking help."];
            NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:PCUIUnavailable(message)];
            if (boundary != nil) [failure setObject:boundary forKey:@"boundary_defect"];
            return failure;
        }
        if (boundary != nil) {
            NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:PCUIUnavailable([detail length] > 0U ? detail : @"Investigation paused by the host.")];
            [failure setObject:boundary forKey:@"boundary_defect"];
            return failure;
        }
        return PCUIUnavailable([detail length] > 0U ? detail : @"Investigation paused by the host.");
    }
    if (r->state==PC_ST_ENDED) {   /* the end is presented by what ended it; a user end is never a scientific conclusion */
        if (r->end_reason==PC_END_USER)
            return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",
                ([c resourceGapUnretained] ? @"Investigation ended by you (user-ended). This is not a scientific conclusion. Resource observation is unknown, and its gap marker could not be retained. Send a new nonempty message to re-enter." : @"Investigation ended by you (user-ended). This is not a scientific conclusion; its records and evidence are kept. Send a new nonempty message to re-enter."),@"answer",
                @"USER_ENDED",@"terminal_kind",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        if (r->end_reason==PC_END_RESERVED) {
            NSDictionary *presentation=[c terminalPresentation], *facts=[presentation objectForKey:@"coding_facts"], *build=[facts objectForKey:@"build"];
            NSString *outcome=[presentation objectForKey:@"outcome"], *report=[facts objectForKey:@"report"] ?: @"";
            if (![[presentation objectForKey:@"kind"] isEqual:@"ASSIGNMENT_COMPLETE"]) return PCUIUnavailable(@"The task has ended, but its completion details are unavailable.");
            NSString *detail=([build count]>0U ? [NSString stringWithFormat:@"%@, target %@, configuration %@ at %@",[build objectForKey:@"project"]?:@"unknown project",[build objectForKey:@"target"]?:@"default",[build objectForKey:@"configuration"]?:@"default",[build objectForKey:@"recorded_at"]?:@"unknown time"] : nil);
            NSString *answer, *kind;
            NSArray *elsewhere=[facts objectForKey:@"build_failed_elsewhere"];
            if ([outcome isEqual:@"COMPLETED"] && [elsewhere isKindOfClass:[NSArray class]] && [elsewhere count]>0U) { answer=[NSString stringWithFormat:@"%@\n\nNo errors in the files this task changed. The build still fails in files it did not change: %@. They are listed in Problems.",report,[elsewhere componentsJoinedByString:@", "]]; kind=@"CODING_COMPLETED"; }
            else if ([outcome isEqual:@"COMPLETED"] && [[facts objectForKey:@"not_built_since_change"] boolValue]) { answer=[NSString stringWithFormat:@"%@\n\nNot built since this change. Ask for a build when you want one.",report]; kind=@"CODING_COMPLETED"; }
            else if ([outcome isEqual:@"COMPLETED"]) { answer=[NSString stringWithFormat:@"%@\n\n%@",report,(detail!=nil ? [@"Build verified: " stringByAppendingString:detail] : @"No build required")]; kind=@"CODING_COMPLETED"; }
            else { answer=[NSString stringWithFormat:@"Not completed: build not verified\n%@%@",report,(detail!=nil ? [NSString stringWithFormat:@"\nLatest build: %@ (%@)",detail,[build objectForKey:@"build_truth_state"]?:@"unknown"] : @"\nNo build was run.")]; kind=@"CODING_NOT_COMPLETED"; }
            return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",answer,@"answer",kind,@"terminal_kind",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        }
        if (r->end_reason==PC_END_CONCLUDED) {
            NSDictionary *presentation=nil;
            @synchronized(self) {
                if (_haveSnapshot && _snapshot!=NULL && memcmp(_snapshot,r,sizeof(pc_cond_record))==0 &&
                    [_lineage isEqual:[c lineageIdentifier]]) presentation=[_terminalPresentationSnapshot retain];
            }
            if (presentation==nil) presentation=[[c terminalPresentation] retain];
            NSString *summary=[c finalSummaryForTerminalPresentation:presentation];
            [presentation release];
            if (summary!=nil) {
                NSString *modelText=([c lastModelText] != nil ? [c lastModelText] : @"");
                NSString *answer=([modelText length]>0U ? [modelText stringByAppendingFormat:@"\n\n%@",summary] : summary);
                return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",answer,@"answer",@"TERMINAL_CONCLUSION",@"terminal_kind",
                    [NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
            }
            return PCUIUnavailable(@"The investigation has ended, but its current conclusion details are unavailable.");
        }
    }
    {
        NSDictionary *check=[c userCheckProjection];
        if ([check isKindOfClass:[NSDictionary class]]) {
            NSDictionary *runtime=[[[PCRuntimeManager sharedManagerForWorkspaceRoot:_workspaceRoot] runtimeStatus] objectForKey:@"result"];
            NSString *state=([[runtime objectForKey:@"state"] isKindOfClass:[NSString class]] ? [runtime objectForKey:@"state"] : @"UNKNOWN");
            NSString *answer=[NSString stringWithFormat:@"Waiting for your check\n%@\nExpected: %@\nRuntime state: %@",[check objectForKey:@"instructions"],[check objectForKey:@"expected_observation"],state];
            return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",answer,@"answer",check,@"user_check",[NSNumber numberWithBool:YES],@"user_action_required",nil];
        }
        NSDictionary *action=[c userActionProjection];
        if ([[action objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"]) {
            NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",[NSNumber numberWithBool:YES],@"user_action_required",([action objectForKey:@"message"] ?: @""),@"answer",action,@"user_action",nil];
            if ([[action objectForKey:@"folder"] length] > 0U) [result setObject:[action objectForKey:@"folder"] forKey:@"intervention_workspace_path"];
            if ([action objectForKey:@"folderLabel"] != nil) [result setObject:[action objectForKey:@"folderLabel"] forKey:@"intervention_label"];
            return result;
        }
    }
    {   /* Gate 2 K: a recorded finding that did not end the run is said so, in the owner's words (NOT_PROVEN is a missing dependency, not an objection) */
        NSString *findingText=[[c terminalPresentation] objectForKey:@"a6_finding_text"];
        NSString *modelText=([c lastModelText] != nil ? [c lastModelText] : @"Investigation paused.");
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",
            (findingText != nil ? [modelText stringByAppendingFormat:@"\n\n%@",findingText] : modelText),@"answer",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
    }
}
/* The conductor owns the mode and per-epoch approval; an empty newly-approved
 * list can still mean that the selected mode already grants the class. */
- (BOOL)authoriseBinaryLabForConductor:(PCConductor *)conductor
{
    if ([conductor permissionGrantedForClass:@"binary_lab"]) return YES;
    (void)[conductor requestApprovalForClasses:[NSArray arrayWithObject:@"binary_lab"]];
    return [conductor permissionGrantedForClass:@"binary_lab"];
}
/* S6 hook 1: the typed Authority and the approval source reach the conductor before it starts or resumes (it applies them at its next turn
 * boundary).  The conductor does not retain the approval source (this adapter outlives its conductors). */
- (void)bindPermissionsOfConductor:(PCConductor *)c
{
    NSString *mode;
    @synchronized(self) { mode=[_permissionMode copy]; [c setPermissionMode:(mode != nil ? mode : PCConductorAuthorityMedium)]; }
    [c setApprovalSource:self];
    [mode release];
}
/* S6 hook 2: the conductor's task-approval request (any thread) is delivered to the window on the main thread, as the retired session's
 * approval callback was; no delegate or no answer leaves request[@"approved"] NO. */
/* S6: the conductor's Ask-mode web-research approval (any thread), delivered to the window on the main thread; no delegate/answer = NO. */
- (void)conductorRequestWebResearchApproval:(NSMutableDictionary *)request
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
    [request setObject:[NSNumber numberWithBool:NO] forKey:@"approved"];
    if (delegate != nil && [delegate respondsToSelector:@selector(conductorPresenterRequestWebResearchApproval:)])
        [(id)delegate performSelectorOnMainThread:@selector(conductorPresenterRequestWebResearchApproval:) withObject:request waitUntilDone:YES];
    [delegate release];
}
- (void)conductorRequestTaskApproval:(NSMutableDictionary *)request
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
    if (delegate != nil && [delegate respondsToSelector:@selector(conductorPresenterRequestTaskApproval:)]) {
        [request setObject:[NSNumber numberWithBool:NO] forKey:@"approved"];
        [(id)delegate performSelectorOnMainThread:@selector(conductorPresenterRequestTaskApproval:) withObject:request waitUntilDone:YES];
    }
    [delegate release];
}
/* Authority tiers (19 Dec 2026): Medium's veto of ONE command that changes locations outside the workspace, delivered to the window on
 * the main thread; no delegate or no answer = NO. */
- (void)conductorRequestCommandTargetApproval:(NSMutableDictionary *)request
{
    id<PCConductorProgressDelegate> delegate=[self retainedDelegate];
    [request setObject:[NSNumber numberWithBool:NO] forKey:@"approved"];
    @try {
        if (delegate != nil && [delegate respondsToSelector:@selector(conductorPresenterRequestCommandTargetApproval:)])
            [(id)delegate performSelectorOnMainThread:@selector(conductorPresenterRequestCommandTargetApproval:) withObject:request waitUntilDone:YES];
    } @finally {
        [delegate release];
    }
}
/* Runs the already-opened conductor to its next settled state, one turn at a time so presentation can follow. */
- (void)driveConductor:(PCConductor *)c
{
    pc_cond_state state; unsigned int before, after; BOOL held=NO, continueDriving=NO;
    before=[self captureSnapshot:c]; [self emitExecutionState];
    do {
        NSAutoreleasePool *iterationPool=[[NSAutoreleasePool alloc] init];
        @try {
            state=[c runTurns:1U];
            held=[c waitingForSupervisionSettlement];
            after=[self captureSnapshot:c];
            if (after != before) { [self emitCommittedTurn:after]; [self noteInputsPresentedByConductor:c]; before=after; }
            continueDriving=(state==PC_ST_ACTIVE && [c lifecyclePublicationError]==nil && !held);
        } @finally { [iterationPool drain]; }
    } while (continueDriving);
    [c endRunnableExecution];   /* 20-12 (Astra): before the result is built or the close attempted, no Stop is left latched */
    @synchronized(self) { _supervisionSettlementHeld=held; }
    [self emitExecutionState];
}

/* Resume an ordinary paused lineage without creating an empty user-input record. */
- (NSDictionary *)resumePausedTaskForLineage:(NSString *)expected
{
    BOOL eligible=NO; PCConductor *c=nil; NSString *error=nil;
    @synchronized(self) {
        const pc_cond_record *snapshot=(const pc_cond_record *)_snapshot;
        eligible=(!_running && [expected isKindOfClass:[NSString class]] && [expected length]>0U && [_lineage isEqual:expected] && _haveSnapshot && snapshot!=NULL &&
                  PCUIBlankResumeEligible(snapshot));
    }
    if (!eligible) return PCUIUnavailable(@"Only an ordinary paused investigation without outstanding dependencies can resume without a message.");
    NSDictionary *refusal=[self reopenRetainedFor:@"Resume the paused investigation" conductor:&c userControl:NO allowHostFault:NO reentryText:nil identifier:NULL expectedLineage:expected];
    if (refusal!=nil) return refusal;
    if (![[c lineageIdentifier] isEqual:expected] || [c record]==NULL || !PCUIBlankResumeEligible([c record]))
        return [self abandonRetained:c reason:@"The investigation is no longer ordinarily paused."];
    if (![c reconcilePendingOperations:&error])
        return [self abandonRetained:c reason:(error ?: @"Pending operations could not be verified.")];
    (void)[self captureSnapshot:c];
    NSDictionary *projection=[self canonicalProjection];
    if (![[projection objectForKey:@"pending_coverage_known"] boolValue] ||
        ![[projection objectForKey:@"dependencies"] isKindOfClass:[NSArray class]] ||
        [[projection objectForKey:@"dependencies"] count]!=0U)
        return [self abandonRetained:c reason:@"Outstanding or unavailable dependencies require their own user action."];
    if (![c userResume:&error]) return [self abandonRetained:c reason:(error ?: @"The investigation could not be resumed.")];
    return [self finishRetained:c];
}
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt
{
    return [self runReadOnlyPrompt:prompt userRequiredDeliverables:nil];
}
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables
{
    return [self runReadOnlyPrompt:prompt userRequiredDeliverables:deliverables taskClass:@"INVESTIGATION"];
}
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables taskClass:(NSString *)taskClass
{
    return [self runReadOnlyPrompt:prompt userRequiredDeliverables:deliverables taskClass:taskClass fixTargets:nil];
}

- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables taskClass:(NSString *)taskClass fixTargets:(NSArray *)fixTargets
{
    BOOL retained = NO, endedByUser=NO;
    if (fixTargets!=nil && (![taskClass isEqual:@"CODING"] || ![fixTargets isKindOfClass:[NSArray class]] || [fixTargets count]==0U)) return PCUIUnavailable(@"Fix is for Development tasks.");
    NSString *closeError=nil, *fixFrom=nil;
    if (![self retryBlockedClose:&closeError]) return PCUIUnavailable(closeError);
    {   /* 21 Dec (owner): "An ended investigation should remain ended. The user should be able to ... ask follow-up or clarification
         * questions, with the model having access to the existing investigation records. However, the model must not undertake
         * additional investigative work or modify the existing findings, evidence or conclusion."  A message to a concluded
         * investigation is answered from its records, and it stays ended; Task > New Investigation starts new work. */
        BOOL followUp=NO;
        @synchronized(self) {
            followUp=(fixTargets==nil && !_running && !_followUpActive && _lineage!=nil && _haveSnapshot && _snapshot!=NULL &&
                      ((pc_cond_record *)_snapshot)->state==PC_ST_ENDED && ((pc_cond_record *)_snapshot)->end_reason==PC_END_CONCLUDED);
        }
        if (followUp) return [self answerFollowUpQuestion:prompt];
    }
    @synchronized(self) {
        if (fixTargets!=nil) fixFrom=[[_lineage copy] autorelease];   /* 13 Dec (Astra F7): the task whose Problems the user is fixing */
        if (!_running && _lineage!=nil && _haveSnapshot && _snapshot!=NULL && ((pc_cond_record *)_snapshot)->state==PC_ST_ENDED && (((pc_cond_record *)_snapshot)->end_reason==PC_END_CONCLUDED || ((pc_cond_record *)_snapshot)->end_reason==PC_END_RESERVED)) {
            [_lineage release]; _lineage=nil; [_conductor release]; _conductor=nil; free(_snapshot); _snapshot=NULL; _haveSnapshot=NO; [_pendingSnapshot release]; _pendingSnapshot=nil; [_userActionSnapshot release]; _userActionSnapshot=nil; _pendingCoverageKnown=NO;
        }
        retained=(!_running && _lineage!=nil);
        endedByUser=(retained && _haveSnapshot && _snapshot!=NULL && ((pc_cond_record *)_snapshot)->state==PC_ST_ENDED && ((pc_cond_record *)_snapshot)->end_reason==PC_END_USER);
    }
    if (!retained) {   /* after New Investigation (17 Dec) discovery finds nothing to select, so a new task starts */
        NSString *discoveryError=nil; NSArray *discovered=[self discoverRecoverableLineages:&discoveryError];
        if (discovered==nil) { NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:PCUIUnavailable(discoveryError ?: @"Retained investigations could not be discovered.")]; [failure setObject:[NSNumber numberWithBool:YES] forKey:@"selection_required"]; return failure; }
        NSUInteger selectable=0U;
        @synchronized(self) {
            /* 21 Dec (Astra W61-1): a concluded investigation found here is never resumed (the conductor would open a segment in its
             * lineage before refusing).  This message follows a cleared task or New Investigation, so it starts a new task, as before
             * concluded investigations were listed; a concluded one is reached only by selecting it. */
            if (!_running && _lineage!=nil && _haveSnapshot && _snapshot!=NULL && ((pc_cond_record *)_snapshot)->state==PC_ST_ENDED && ((pc_cond_record *)_snapshot)->end_reason==PC_END_CONCLUDED) {
                [_lineage release]; _lineage=nil; [_conductor release]; _conductor=nil; free(_snapshot); _snapshot=NULL; _haveSnapshot=NO; [_pendingSnapshot release]; _pendingSnapshot=nil; [_userActionSnapshot release]; _userActionSnapshot=nil; _pendingCoverageKnown=NO;
            }
            retained=(!_running && _lineage!=nil); endedByUser=(retained && _haveSnapshot && _snapshot!=NULL && ((pc_cond_record *)_snapshot)->state==PC_ST_ENDED && ((pc_cond_record *)_snapshot)->end_reason==PC_END_USER);
        }
        for (NSDictionary *entry in discovered) if (![[entry objectForKey:@"end_reason"] isEqual:@"CONCLUDED"]) selectable++;
        if (!retained && selectable>0U) { NSString *message=([discoveryError length]>0U ? [NSString stringWithFormat:@"Choose an investigation in Investigations using Select Investigation, or choose Task > New Investigation, then Send. %@",discoveryError] : @"Choose an investigation in Investigations using Select Investigation, or choose Task > New Investigation, then Send."); NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:PCUIUnavailable(message)]; [failure setObject:[NSNumber numberWithBool:YES] forKey:@"selection_required"]; return failure; }
    }
    if (retained) {
        PCConductor *c=nil; NSString *error=nil, *ident=nil;
        BOOL genuine=([[prompt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]>0U);
        if (endedByUser && !genuine) return PCUIUnavailable(@"Send a message to reopen the user-ended investigation.");
        if (fixTargets!=nil) {   /* 13 Dec (owner, agreed with Astra): a retained task fixes only findings it reported or was bound to */
            NSString *lineage=nil, *history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
            @synchronized(self) { lineage=[[_lineage copy] autorelease]; }
            NSArray *bound=[[PCConductor developmentFindingsInHistoryRoot:history lineage:lineage] objectForKey:@"fix_targets"];
            for (NSString *target in fixTargets)
                if (![target isKindOfClass:[NSString class]] || !([target hasPrefix:[lineage stringByAppendingString:@"/"]] || [bound containsObject:target]))
                    return PCUIUnavailable(@"These problems were reported by another task. Select that task in Tasks, then press Fix; nothing was sent.");
        }
        NSDictionary *refusal=[self reopenRetainedFor:@"Send a message" conductor:&c userControl:NO allowHostFault:genuine reentryText:(endedByUser?prompt:nil) identifier:&ident];
        if (refusal != nil) return refusal;
        if (!endedByUser) {
            NSString *task=nil;
            if (![c submitUserInput:prompt identifier:&ident task:&task reason:&error]) {
                NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:[self abandonRetained:c reason:error]];
                if (ident!=nil && task!=nil) { [failure setObject:ident forKey:@"pending_input_identifier"]; [failure setObject:task forKey:@"pending_input_task"]; }
                return failure;
            }
        }
        BOOL continued=YES;
        if ([c record] != NULL && [c record]->state == PC_ST_PAUSED) continued=[c userResume:&error];
        if (continued && [c record] != NULL && ([c record]->state == PC_ST_WAITING || [c record]->state == PC_ST_ACTIVE)) continued=[c resumeWaitingForRetainedInput:ident error:&error];
        if (!continued) {
            NSString *receiptTask=nil; @synchronized(self) { receiptTask=[[_lineage copy] autorelease]; }
            NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:[self abandonRetained:c reason:[NSString stringWithFormat:@"Your message was retained but has not been presented. %@", (error ?: @"Continuation was not published.")]]];
            if (ident!=nil && receiptTask!=nil) { [failure setObject:ident forKey:@"input_identifier"]; [failure setObject:receiptTask forKey:@"input_task"]; }
            return failure;
        }
        NSDictionary *finished=[self finishRetained:c];
        if (ident!=nil) {
            NSString *receiptTask=nil; @synchronized(self) { receiptTask=[[_lineage copy] autorelease]; }
            NSMutableDictionary *withReceipt=[NSMutableDictionary dictionaryWithDictionary:finished]; [withReceipt setObject:ident forKey:@"input_identifier"]; if (receiptTask!=nil) [withReceipt setObject:receiptTask forKey:@"input_task"]; return withReceipt;
        }
        return finished;
    }
    NSMutableSet *seen=[NSMutableSet set];
    if (deliverables != nil) {
        if (![deliverables isKindOfClass:[NSArray class]]) return PCUIUnavailable(@"Requirements must be a list.");
        for (id entry in deliverables) {
            id did=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"deliverable_id"] : nil);
            id scope=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"scope_id"] : nil);
            const char *d=([did isKindOfClass:[NSString class]] ? [did UTF8String] : NULL);
            const char *s=([scope isKindOfClass:[NSString class]] ? [scope UTF8String] : NULL);
            if (!d || !d[0] || strlen(d)>=96U || [seen containsObject:did] || (scope!=nil && (!s || !s[0] || strlen(s)>=96U)))
                return PCUIUnavailable(@"Each requirement must be unique and nonempty; its optional scope must be nonempty. Each is limited to 95 UTF-8 bytes.");
            [seen addObject:did];
        }
    }
    NSString *error=nil, *history; id<PCConductorProvider> provider; PCConductor *c;
    NSString *admissionError=nil;
    @synchronized(self) {
        if (_running || _runningConductor!=nil || _blockedConductor!=nil || _uiClosing || _closeBlocked) admissionError=@"An investigation is running or its custody is still settling.";
        else if (_lineage!=nil) admissionError=@"A retained investigation is open; enter a message and select Send to continue.";
        else { _running=YES; PCUIConductorLifecycleGeneration++; }   /* admitted: a new lifecycle (Stop can address it from now) */
    }
    if (admissionError!=nil) return PCUIUnavailable(admissionError);
    history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
    provider=[self providerWithError:&error];
    if (history==nil || provider==nil) { @synchronized(self) { _running=NO; } return PCUIUnavailable(error != nil ? error : @"Workspace history is unavailable."); }
    c=[[PCConductor alloc] initWithWorkspaceRoot:_workspaceRoot historyRoot:history provider:provider];
    [c setActivityDelegate:self];
    [self bindPermissionsOfConductor:c];
    @synchronized(self) { [_conductor release]; _conductor=c; [_runningConductor release]; _runningConductor=[c retain]; [_conductor setPermissionMode:(_permissionMode != nil ? _permissionMode : PCConductorAuthorityMedium)]; }
    if (![taskClass isEqual:@"CODING"] && ![self authoriseBinaryLabForConductor:c]) {
        NSString *closeError=nil;
        if (![self finishClosingConductor:c error:&closeError]) return PCUIUnavailable(closeError);
        @synchronized(self) { [_conductor release]; _conductor=nil; _running=NO; }
        return PCUIUnavailable(@"Binary Lab requires approval under the selected authority; no investigation was started.");
    }
    NSMutableDictionary *commission=[NSMutableDictionary dictionaryWithObject:(prompt ?: @"") forKey:@"objective"];
    [commission setObject:([taskClass isEqual:@"CODING"] ? @"CODING" : @"INVESTIGATION") forKey:@"task_class"];
    if ([deliverables count]>0U) [commission setObject:deliverables forKey:@"user_required_deliverables"];
    if (fixTargets!=nil) [commission setObject:fixTargets forKey:@"_pc_fix_targets"];   /* host-owned; validated and stripped from the model's view by the conductor */
    if (fixTargets!=nil && [fixFrom length]>0U) [commission setObject:fixFrom forKey:@"_pc_fix_from"];
    if (![c startInvestigationWithCommission:commission error:&error]) {
        NSString *closeError=nil;
        if (![self finishClosingConductor:c error:&closeError]) return PCUIUnavailable([NSString stringWithFormat:@"%@ Close remains pending: %@",(error ?: @"Investigation start failed."),(closeError ?: @"cleanup unavailable")]);
        return PCUIUnavailable(error != nil ? error : @"Investigation start failed.");
    }
    @synchronized(self) { [_lineage release]; _lineage=[[c lineageIdentifier] copy]; [_userActionSnapshot release]; _userActionSnapshot=nil; _newTaskArmed=NO; }   /* the new task now exists */
    [self driveConductor:c];
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:[self resultForConductor:c]];
    [result setObject:[NSNumber numberWithBool:YES] forKey:@"commission_started"];
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) return PCUIResultWithPendingClose(result,closeError); }
    return result;
}
- (BOOL)requestUserStop
{
    PCConductor *conductor=nil;
    BOOL accepted=NO, closing=NO;
    {   /* 21 Dec: a follow-up answer has no conductor; Stop cancels its one request */
        id provider=nil;
        @synchronized(self) { if (_followUpActive) { provider=[_followUpProvider retain]; _followUpStopped=YES; } }   /* final for that question (Astra W61-1) */
        if (provider!=nil) {
            if ([provider respondsToSelector:@selector(cancelActiveRequest)]) [provider cancelActiveRequest];
            [provider release];
            return YES;
        }
    }
    /* 20-12 (Astra): once a close is in progress or held, no conductor loop is left to consume a latched Stop; it would
     * outlive the close and pause the next continuation.  Stop then only cancels what the conductor still owns. */
    @synchronized(self) {
        if (_running) conductor=[(_runningConductor!=nil ? _runningConductor : (_blockedConductor!=nil ? _blockedConductor : _conductor)) retain];
        closing=(_closeBlocked || _uiClosing || _blockedConductor!=nil);
        /* the custody this Stop found, whether or not the conductor then accepts it (a held close can refuse during
         * teardown yet still need a retry); read with the target, in the lock admission advances it in (20-12, Astra) */
        PCUIStopAddressedGeneration=(_running ? PCUIConductorLifecycleGeneration : 0UL);
    }
    if (conductor==nil) return NO;
    @try { accepted=(closing ? [conductor requestOwnedWorkCancellation] : [conductor requestStopIfActive]); }
    @finally { PCUIReleaseRetainedConductor(&conductor); }
    return accepted;
}

- (unsigned long)conductorLifecycleGeneration
{
    unsigned long generation;
    @synchronized(self) { generation=PCUIConductorLifecycleGeneration; }
    return generation;
}
- (unsigned long)stopAddressedGeneration
{
    unsigned long generation;
    @synchronized(self) { generation=PCUIStopAddressedGeneration; }
    return generation;
}

- (BOOL)requestHeldCloseCancellation
{
    PCConductor *conductor=nil;
    BOOL accepted=NO;
    @synchronized(self) { if (_running) conductor=[(_runningConductor!=nil ? _runningConductor : (_blockedConductor!=nil ? _blockedConductor : _conductor)) retain]; }
    if (conductor==nil) return NO;
    @try { accepted=[conductor requestOwnedWorkCancellation]; }
    @finally { PCUIReleaseRetainedConductor(&conductor); }
    return accepted;
}

/* Reopens the retained investigation of THIS process for one user action: single-run guard, the typed Authority and approval, then the
 * conductor's own resumeLineage (leases, new segment, RECOVER, settlement).  Returns nil on success (*conductorOut = retained conductor, _running
 * set); otherwise the visible refusal (nothing is held).  UNVERIFIED. */
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut
{
    return [self reopenRetainedFor:purpose conductor:conductorOut userControl:NO];
}
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl
{
    return [self reopenRetainedFor:purpose conductor:conductorOut userControl:userControl allowHostFault:NO];
}
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault
{
    return [self reopenRetainedFor:purpose conductor:conductorOut userControl:userControl allowHostFault:allowHostFault reentryText:nil identifier:NULL];
}
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault reentryText:(NSString *)reentryText identifier:(NSString **)identifier
{
    return [self reopenRetainedFor:purpose conductor:conductorOut userControl:userControl allowHostFault:allowHostFault reentryText:reentryText identifier:identifier expectedLineage:nil];
}
- (NSDictionary *)reopenRetainedFor:(NSString *)purpose conductor:(PCConductor **)conductorOut userControl:(BOOL)userControl allowHostFault:(BOOL)allowHostFault reentryText:(NSString *)reentryText identifier:(NSString **)identifier expectedLineage:(NSString *)expected
{
    PCConductor *c; NSString *lineage, *error=nil;
    (void)purpose;
    *conductorOut=nil;
    if (![self retryBlockedClose:&error]) return PCUIUnavailable(error);
    NSString *admissionError=nil;
    @synchronized(self) {
        if (_running || _lineage==nil) admissionError=@"No retained conductor investigation is available for this action.";
        else if (expected!=nil && ![_lineage isEqual:expected]) admissionError=@"The selected investigation changed before Resume.";
        else if (!userControl && !allowHostFault && _haveSnapshot && ((const pc_cond_record *)_snapshot)->pause_reason == PC_PAUSE_HOST_DEFECT && !pc_cond_is_legacy_resource_pause((const pc_cond_record *)_snapshot))
            admissionError=@"Host recovery is required before this investigation can continue.";
        else { _running=YES; PCUIConductorLifecycleGeneration++; c=(userControl ? nil : [_conductor retain]); lineage=[_lineage copy]; }   /* admitted: a new lifecycle */
    }
    if (admissionError!=nil) return PCUIUnavailable(admissionError);
    if (c==nil) {   /* a lineage found by startup discovery: no conductor yet; build one exactly as a fresh run does */
        NSString *history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
        id<PCConductorProvider> provider=(userControl ? nil : [self providerWithError:&error]);
        if (history==nil || (!userControl && provider==nil)) {
            @synchronized(self) { _running=NO; } [lineage release];
            return PCUIUnavailable(error != nil ? error : @"Workspace history is unavailable.");
        }
        c=[[PCConductor alloc] initWithWorkspaceRoot:_workspaceRoot historyRoot:history provider:provider];
        [c setActivityDelegate:self];
        if (!userControl) @synchronized(self) { [_conductor release]; _conductor=[c retain]; }
    }
    @synchronized(self) { [_runningConductor release]; _runningConductor=[c retain]; }
    [c setActivityDelegate:self];
    [self bindPermissionsOfConductor:c];
    NSString *selectedClass=nil;
    if (!userControl) {
        NSString *history=(_historyRoot!=nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
        PCLineageOwner *reader=[[[PCLineageOwner alloc] initWithHistoryRoot:history] autorelease];
        NSDictionary *intent=[reader intentForLineage:lineage revision:1UL];
        if (intent==nil) { NSString *closeError=nil; (void)[self finishClosingConductor:c error:&closeError]; [lineage release]; [c release]; return PCUIUnavailable(@"The retained task class is unavailable."); }
        selectedClass=[intent objectForKey:@"task_class"];
    }
    if (!userControl && ![selectedClass isEqual:@"CODING"] && ![self authoriseBinaryLabForConductor:c]) {
        NSString *closeError=nil;
        if (![self finishClosingConductor:c error:&closeError]) { [lineage release]; [c release]; return PCUIUnavailable(closeError); }
        [lineage release]; [c release]; return PCUIUnavailable(@"Binary Lab requires approval under the selected authority; the action was not taken.");
    }
    BOOL opened=(reentryText!=nil ? [c resumeUserEndedLineage:lineage withUserInput:reentryText identifier:identifier error:&error] : (userControl ? [c resumeLineageForUserControl:lineage error:&error] : [c resumeLineage:lineage error:&error]));
    if (!opened) {
        if ([c record]!=NULL) { (void)[self captureSnapshot:c]; [self emitExecutionState]; }
        NSString *closeError=nil;
        BOOL closed=[self finishClosingConductor:c error:&closeError];
        NSDictionary *initial=PCUIUnavailable((!closed && ![error hasPrefix:@"SCIENTIFIC_OWNER_INCOMPLETE"]) ? closeError : (error != nil ? error : @"The investigation could not be reopened."));
        BOOL closeAlreadyReported=([error hasPrefix:@"SCIENTIFIC_OWNER_INCOMPLETE"] && [closeError length]>0U && [error rangeOfString:closeError].location!=NSNotFound);
        NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithDictionary:(!closed && [error hasPrefix:@"SCIENTIFIC_OWNER_INCOMPLETE"] && !closeAlreadyReported ? PCUIResultWithPendingClose(initial,closeError) : initial)];
        if ([c record]!=NULL && [c record]->state==PC_ST_ENDED && [c record]->end_reason==PC_END_CONCLUDED) {
            NSString *historical=[c finalSummary]; if (historical!=nil) [failure setObject:historical forKey:@"answer"];
        }
        if (identifier!=NULL && *identifier!=nil) { BOOL pending=[c isUserInputPending:*identifier]; [failure setObject:*identifier forKey:(pending ? @"pending_input_identifier" : @"input_identifier")]; [failure setObject:lineage forKey:(pending ? @"pending_input_task" : @"input_task")]; }
        [lineage release]; [c release]; return failure;
    }
    @synchronized(self) { _supervisionSettlementHeld=NO; }
    [lineage release]; *conductorOut=c; return nil;
}
- (NSDictionary *)finishRetained:(PCConductor *)c
{
    NSDictionary *result;
    [self driveConductor:c];
    result=[[self resultForConductor:c] retain];
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(result,closeError); [result release]; [c release]; return pending; } }
    [c release]; return [result autorelease];
}
- (NSDictionary *)abandonRetained:(PCConductor *)c reason:(NSString *)reason
{
    (void)[self captureSnapshot:c]; [self emitExecutionState];
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) {
        NSString *combined=[NSString stringWithFormat:@"%@ Close remains blocked: %@", (reason ?: @"The action could not be applied."), (closeError ?: @"its outcome is uncertain.")];
        [c release]; return PCUIUnavailable(combined);
    } }
    [c release]; return PCUIUnavailable(reason != nil ? reason : @"The action could not be applied.");
}

/* User-test result: applied by the Binary Lab owner through the conductor (submitUserTestResult), which then reconciles the wait; the
 * owner's own envelope is returned under user_test_result.  The run continues only if the record became ACTIVE. */
- (NSDictionary *)resumeWithUserTestResult:(NSDictionary *)result
{
    PCConductor *c=nil; NSDictionary *refusal, *envelope, *final; NSString *error=nil;
    refusal=[self reopenRetainedFor:@"Apply the returned user-test result" conductor:&c];
    if (refusal != nil) return refusal;
    envelope=[c submitUserTestResult:result error:&error];
    if (![envelope isKindOfClass:[NSDictionary class]]) return [self abandonRetained:c reason:(error != nil ? error : @"The Binary Lab owner gave no valid answer to the user-test result.")];
    if ([error isKindOfClass:[NSString class]] && [error length]>0U) {
        (void)[self captureSnapshot:c]; [self emitExecutionState];
        final=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",error,@"answer",error,@"error",
            envelope,@"user_test_result",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(final,closeError); [c release]; return pending; } }
        [c release]; return final;
    }
    if (![[envelope objectForKey:@"ok"] boolValue]) {
        NSString *diagnostic = [envelope objectForKey:@"error"];
        if (![diagnostic isKindOfClass:[NSString class]] || [diagnostic length] == 0U)
            diagnostic = (error != nil ? error : @"The owner did not accept the user-test result.");
        (void)[self captureSnapshot:c]; [self emitExecutionState];
        final=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",diagnostic,@"answer",
            diagnostic,@"error",envelope,@"user_test_result",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(final,closeError); [c release]; return pending; } }
        [c release]; return final;
    }
    if ([c record] == NULL) {
        (void)[self captureSnapshot:c]; [self emitExecutionState];
        final=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",
            @"The owner answered, but the investigation state is unavailable; continuation requires recovery.",@"answer",
            envelope,@"user_test_result",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(final,closeError); [c release]; return pending; } }
        [c release]; return final;
    }
    if ([c record]->state != PC_ST_ACTIVE) {
        (void)[self captureSnapshot:c]; [self emitExecutionState];
        final=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"The owner recorded the user-test result; the investigation is not runnable yet.",@"answer",
            envelope,@"user_test_result",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
        { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(final,closeError); [c release]; return pending; } }
        [c release]; return final;
    }
    final=[self finishRetained:c];
    NSMutableDictionary *withResult=[NSMutableDictionary dictionaryWithDictionary:final];
    [withResult setObject:envelope forKey:@"user_test_result"];
    [withResult setObject:[NSNumber numberWithBool:YES] forKey:@"deferred_intake_chain_stopped"];
    return withResult;
}

/* ------------------------------------------------------------------- capabilities the conductor still does not provide */
/* End Investigation: the conductor's own userEnd (a durable receipt, then the user-ended lifecycle state; never scientific completion).  Reopens the
 * retained investigation for the one action (note: the reopen path asks the Binary Lab approval of the typed Authority). */
- (NSDictionary *)endRecoverableTaskByUser
{
    PCConductor *c=nil; NSDictionary *refusal, *result; NSString *error=nil;
    refusal=[self reopenRetainedFor:@"End the retained investigation (recorded as ended by you; not a scientific conclusion)" conductor:&c userControl:YES];
    if (refusal != nil) return refusal;
    if (![c userEnd:&error]) return [self abandonRetained:c reason:(error != nil ? error : @"The investigation could not be ended.")];
    (void)[self captureSnapshot:c]; [self emitExecutionState];
    result=[self resultForConductor:c];
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(result,closeError); [c release]; return pending; } }
    [c release];
    return result;
}
/* Gate 2 K (UNVERIFIED): the user's explicit scope change.  Same reopen/close discipline as End Investigation; the conductor does the retention and
 * the S1 revision (never this adapter, never model text).  The run is not resumed. */
- (NSDictionary *)recordUserScopeChangeForDeliverable:(NSString *)deliverable change:(NSString *)change statement:(NSString *)statement
{
    PCConductor *c=nil; NSDictionary *refusal; NSString *reason=nil, *record=nil; unsigned long revision=0UL; BOOL ok; NSDictionary *result;
    refusal=[self reopenRetainedFor:@"Record your scope change for the retained investigation (an authorised amendment of the commission; the investigation is not resumed)" conductor:&c userControl:YES];
    if (refusal != nil) return refusal;
    ok=[c recordUserAuthorisedScopeChangeForDeliverable:deliverable change:change statement:statement userRecord:&record revision:&revision reason:&reason];
    if (!ok) return [self abandonRetained:c reason:(reason != nil ? reason : @"The scope change could not be recorded; nothing was written.")];
    (void)[self captureSnapshot:c]; /* The unchanged state is presented after the scope receipt. */
    NSArray *unsettled=[c unsettledRecoveryEffects];
    NSMutableDictionary *scopeResult=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",
        [NSString stringWithFormat:@"Scope change recorded: %@ is %@ by your authority (your message %@, commission revision %lu). The investigation was not resumed.%@",deliverable,change,record,revision,
            ([unsettled count]>0U ? [NSString stringWithFormat:@" Interrupted effects remain unsettled for %@; recover them before further work.", [[unsettled valueForKey:@"call_id"] componentsJoinedByString:@", "]] : @"")],@"answer",
        [NSNumber numberWithBool:YES],@"scope_change_recorded",record,@"user_record",[NSNumber numberWithUnsignedLong:revision],@"intent_revision",
        [NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
    if ([unsettled count]>0U) [scopeResult setObject:unsettled forKey:@"unsettled_effects"];
    result=scopeResult;
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { NSDictionary *pending=PCUIResultWithPendingClose(result,closeError); [c release]; return pending; } }
    [c release];
    return result;
}
- (NSDictionary *)runNextDeferredIntake { return nil; }   /* the conductor defers no intake: nothing is eligible, the chain ends */
/* Mid-run message: the conductor retains it durably before this returns and shows it verbatim in the next turn's context; when it was shown,
 * -noteInputsPresentedByConductor: reports it (the conductor drains its own list). */
- (BOOL)submitUserInput:(NSString *)text identifier:(NSString **)identifier task:(NSString **)task reason:(NSString **)reason
{
    PCConductor *c=nil; BOOL running, ok; NSString *ident=nil;
    @synchronized(self) { running=_running; if (running) c=[_conductor retain]; }
    if (!running || c==nil) { [c release]; if (identifier) *identifier=nil; if (task) *task=nil; if (reason) *reason=@"NOT_RUNNING"; return NO; }
    ok=[c submitUserInput:text identifier:&ident task:task reason:reason];
    if (identifier) *identifier=ident;
    [c release];
    return ok;
}
/* After a committed turn: the identifiers the conductor says it showed to the model (it drains them), reported once on the main thread. */
- (void)noteInputsPresentedByConductor:(PCConductor *)c
{
    NSArray *shown=[c takePresentedUserInputIdentifiers];
    NSString *task = [c lineageIdentifier];
    if ([shown count] > 0U && [task isKindOfClass:[NSString class]] && [task length] > 0U)
        [[NSNotificationCenter defaultCenter] performSelectorOnMainThread:@selector(postNotification:)
            withObject:[NSNotification notificationWithName:PCConductorUserInputsPresentedNotification object:self
                userInfo:[NSDictionary dictionaryWithObjectsAndKeys:shown, PCConductorUserInputIdentifiersKey, task, PCConductorUserInputTaskKey, nil]] waitUntilDone:NO];
}
/* Startup discovery (workspace open): PCConductor's read-only lister (no lease, no write).  Exactly one non-ended lineage becomes the
 * retained candidate, shown from the lister's own fields; nothing is resumed, ended or granted until the user acts.  Several candidates
 * or damaged records are returned for the window to say so; none is picked or skipped silently.  A record that was ACTIVE is a crash
 * interruption and is presented as INTERRUPTED(PROCESS_DEATH). */
- (NSArray *)discoverRecoverableLineages
{
    return [self discoverRecoverableLineages:NULL];
}
- (NSArray *)discoverRecoverableLineages:(NSString **)error
{
    if (error!=NULL) *error=nil;
    NSArray *found; NSMutableArray *live=[NSMutableArray array]; NSEnumerator *e; NSDictionary *d; NSString *history;
    BOOL occupied=NO;
    @synchronized(self) { occupied=(_running || _lineage!=nil || _newTaskArmed); }
    if (occupied) return [NSArray array];   /* a retained investigation of this process wins; or the owner chose a new task (17 Dec) */
    NSError *historyError=nil;
    history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:&historyError]);
    if (history==nil) { if(error)*error=([historyError localizedDescription] ?: @"The retained history location is unavailable."); return nil; }
    found=[PCConductor recoverableLineagesInHistoryRoot:history error:error];
    if (found==nil) return nil;
    {
        NSMutableArray *checked=[NSMutableArray array];
        e=[found objectEnumerator];
        while ((d=[e nextObject]) != nil) {
            if ([[d objectForKey:@"state"] isEqual:@"WAITING"] &&
                ([[d objectForKey:@"wait_kind"] isEqual:@"USER_TEST"] || [[d objectForKey:@"wait_kind"] isEqual:@"ACQUISITION"] || [[d objectForKey:@"wait_kind"] isEqual:@"CONSENT"] || [[d objectForKey:@"wait_kind"] isEqual:@"QUESTION"])) {
                id ident=[d objectForKey:@"wait_id"];
                const char *bytes=([ident isKindOfClass:[NSString class]] ? [ident UTF8String] : NULL);
                NSUInteger n=([ident isKindOfClass:[NSString class]] ? [ident lengthOfBytesUsingEncoding:NSUTF8StringEncoding] : 0U);
                if (bytes == NULL || n == 0U || n >= sizeof(((pc_cond_record *)0)->wait_id) || strlen(bytes) != n) {
                    NSMutableDictionary *damaged=[NSMutableDictionary dictionaryWithDictionary:d];
                    [damaged setObject:[NSNumber numberWithBool:YES] forKey:@"damaged"];
                    [damaged setObject:@"INVALID_WAIT_ID" forKey:@"reason"];
                    if (error != NULL && *error == nil) *error=@"Some retained investigations could not be verified; select a readable investigation explicitly.";
                    [checked addObject:damaged]; continue;
                }
            }
            [checked addObject:d];
            if (![[d objectForKey:@"damaged"] boolValue]) [live addObject:d];
        }
        found=checked;
    }
    NSMutableArray *ordinary=[NSMutableArray array]; BOOL damaged=NO;
    for (NSDictionary *entry in found) {
        if ([[entry objectForKey:@"damaged"] boolValue]) damaged=YES;
        else if (![[entry objectForKey:@"state"] isEqual:@"ENDED"]) [ordinary addObject:entry];
    }
    NSArray *automatic=([ordinary count]>0U ? ordinary : live);
    if (!damaged && [found count]==1U && [automatic count]==1U) @synchronized(self) {
        if (!_running && _lineage==nil && _runningConductor==nil && _blockedConductor==nil && !_uiClosing && !_closeBlocked)
            if (![self installRecoverableSnapshot:[automatic objectAtIndex:0] error:error]) return nil;
    }
    return found;
}
- (BOOL)installRecoverableSnapshot:(NSDictionary *)d error:(NSString **)error
{
    if ([[d objectForKey:@"state"] isEqual:@"WAITING"] && ([[d objectForKey:@"wait_kind"] isEqual:@"USER_TEST"] || [[d objectForKey:@"wait_kind"] isEqual:@"ACQUISITION"] || [[d objectForKey:@"wait_kind"] isEqual:@"CONSENT"] || [[d objectForKey:@"wait_kind"] isEqual:@"QUESTION"])) {
        id wait=[d objectForKey:@"wait_id"]; const char *u=([wait isKindOfClass:[NSString class]] ? [wait UTF8String] : NULL); NSUInteger n=([wait isKindOfClass:[NSString class]] ? [wait lengthOfBytesUsingEncoding:NSUTF8StringEncoding] : 0U);
        if(u==NULL || n==0U || n>=sizeof(((pc_cond_record *)0)->wait_id) || strlen(u)!=n) { if(error)*error=@"The selected investigation has an invalid wait identity."; return NO; }
    }
    pc_cond_record *r=(pc_cond_record *)calloc(1U, sizeof(pc_cond_record)); int i;
        if (r==NULL) { if(error)*error=@"The retained investigation could not be represented in memory."; return NO; }
        if (r != NULL) {
            NSString *st=[d objectForKey:@"state"], *pr=[d objectForKey:@"pause_reason"], *wk=[d objectForKey:@"wait_kind"];
            r->state=([st isEqualToString:@"ENDED"] ? PC_ST_ENDED : ([st isEqualToString:@"WAITING"] ? PC_ST_WAITING : ([st isEqualToString:@"PAUSED"] ? PC_ST_PAUSED : PC_ST_ACTIVE)));
            if(r->state==PC_ST_ENDED && [[d objectForKey:@"end_reason"] isEqual:@"USER"]) r->end_reason=PC_END_USER;
            if(r->state==PC_ST_ENDED && [[d objectForKey:@"end_reason"] isEqual:@"CONCLUDED"]) r->end_reason=PC_END_CONCLUDED;   /* 21 Dec: selectable, follow-up only */
            for (i=0; i<=(int)PC_PAUSE_TRAJECTORY; i++) {
                const char *pauseName=pc_cond_pause_name((pc_cond_pause_reason)i);
                if (pauseName != NULL && [pr isEqualToString:PCUIString(pauseName)]) r->pause_reason=(pc_cond_pause_reason)i;
            }
            for (i=0; i<=(int)PC_WAIT_QUESTION; i++) if ([wk isEqualToString:PCUIString(pc_cond_wait_name((pc_cond_wait_kind)i))]) r->wait_kind=(pc_cond_wait_kind)i;
            if (r->state == PC_ST_WAITING && (r->wait_kind == PC_WAIT_USER_TEST || r->wait_kind == PC_WAIT_ACQUISITION || r->wait_kind == PC_WAIT_CONSENT || r->wait_kind == PC_WAIT_QUESTION))
                strcpy(r->wait_id, [[d objectForKey:@"wait_id"] UTF8String]);
            if ([[d objectForKey:@"objective"] isKindOfClass:[NSString class]]) strncpy(r->objective, [[d objectForKey:@"objective"] UTF8String], sizeof(r->objective)-1U);
            if ([[d objectForKey:@"pause_detail"] isKindOfClass:[NSString class]]) strncpy(r->pause_detail, [[d objectForKey:@"pause_detail"] UTF8String], sizeof(r->pause_detail)-1U);
            r->turns_used=[[d objectForKey:@"turnsUsed"] unsignedIntValue];
            @synchronized(self) {
                if (_snapshot != NULL) free(_snapshot);
                if (![_lineage isEqual:[d objectForKey:@"lineageIdentifier"]]) { [_resourceSnapshot release]; _resourceSnapshot=nil; _supervisionSettlementHeld=NO; }
                [_pendingSnapshot release]; _pendingSnapshot=nil; [_userActionSnapshot release]; _userActionSnapshot=nil; _pendingCoverageKnown=NO;
                _snapshot=r; _haveSnapshot=YES; _newTaskArmed=NO; if ([[d objectForKey:@"user_check"] isKindOfClass:[NSDictionary class]]) _userActionSnapshot=[[NSDictionary alloc] initWithObjectsAndKeys:@"USER_CHECK",@"kind",[d objectForKey:@"user_check"],@"check",nil]; _scientificOutcomeCode=-1; [_terminalPresentationSnapshot release]; _terminalPresentationSnapshot=nil; [_lineage release]; _lineage=[[d objectForKey:@"lineageIdentifier"] copy];
            }
        }
    return YES;
}

- (BOOL)leaveRetainedTaskForNewTask:(NSString **)error
{
    if (error!=NULL) *error=nil;
    @synchronized(self) {
        if (_running || _runningConductor!=nil || _blockedConductor!=nil || _uiClosing || _closeBlocked) { if (error!=NULL) *error=@"Investigation custody is still active."; return NO; }
        /* the same in-memory reset as after a conclusion (runReadOnlyPrompt:), for a task that is not concluded: it stays on disk as it is */
        [_lineage release]; _lineage=nil; [_conductor release]; _conductor=nil; if (_snapshot!=NULL) free(_snapshot); _snapshot=NULL; _haveSnapshot=NO;
        [_pendingSnapshot release]; _pendingSnapshot=nil; [_userActionSnapshot release]; _userActionSnapshot=nil; _pendingCoverageKnown=NO;
        [_resourceSnapshot release]; _resourceSnapshot=nil; _supervisionSettlementHeld=NO; _scientificOutcomeCode=-1;
        [_terminalPresentationSnapshot release]; _terminalPresentationSnapshot=nil;
        _newTaskArmed=YES;
    }
    return YES;
}

/* ---- 21 Dec (owner): follow-up questions about a concluded investigation ----------------------------------------------------
 * The investigation stays ENDED: no conductor is opened, no lease is taken and nothing in its lineage is written.  Its records are
 * read with the Overview's own read-only reader (PCInvestigationReadSnapshot: it opens no store and writes nothing) and the
 * conversation reader below, and sent with the question as ONE model request offering no tools (PCConductorLiveProvider
 * -answerWithoutToolsInstruction:...), so the model can answer but can do no work.  The questions and answers are kept in the
 * task's existing history folder, <history>/AgentTasks/<lineage>/follow-ups.plist: outside the lineage (the scientific record),
 * beside the task.plist projection the Tasks pane reads, and copied by the investigation Export with the rest of that folder. */

static NSString * const PCUIFollowUpInstruction = @"You are Pantheon Code, answering a follow-up question about an investigation that has ended. The investigation is closed and stays closed. You have no tools: you cannot run commands, read further files, request tests or acquisitions, or add to or change any finding, hypothesis, evidence or the conclusion. Answer only from the investigation's records and the earlier follow-up questions and answers given below, and say which records you rely on. If the records do not settle the question, say so plainly; do not guess, and do not present speculation as a finding. If a proper answer needs new investigative work, say briefly what work would be needed and that the user can start it as a new investigation (Task > New Investigation); do not carry it out or claim to have done it.";

/* the task's history folder, only when it already exists as a plain folder (it is the conductor's; a folder without its task.plist
 * would be an unknown task to the workspace relocation, so it is never created here) */
static NSString *PCUIFollowUpPath(NSString *history, NSString *lineage)
{
    NSString *folder; struct stat st;
    if (![history isKindOfClass:[NSString class]] || [history length]==0U || ![lineage isKindOfClass:[NSString class]] || !pc_ln_identifier_valid([lineage UTF8String])) return nil;
    folder=[[history stringByAppendingPathComponent:@"AgentTasks"] stringByAppendingPathComponent:lineage];
    if (lstat([folder fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode) || st.st_uid!=getuid()) return nil;
    return [folder stringByAppendingPathComponent:@"follow-ups.plist"];
}

+ (NSArray *)followUpsInHistoryRoot:(NSString *)history lineage:(NSString *)lineage
{
    NSString *path=PCUIFollowUpPath(history,lineage);
    NSData *data=(path!=nil ? [NSData dataWithContentsOfFile:path] : nil);
    id list=(data!=nil && [data length]<=(NSUInteger)(32U*1024U*1024U) ? [NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    NSMutableArray *out=[NSMutableArray array];
    if (![list isKindOfClass:[NSArray class]]) return out;
    for (id entry in (NSArray *)list)
        if ([entry isKindOfClass:[NSDictionary class]] && [[entry objectForKey:@"question"] isKindOfClass:[NSString class]] && [[entry objectForKey:@"answer"] isKindOfClass:[NSString class]] &&
            [[entry objectForKey:@"asked"] isKindOfClass:[NSDate class]] && [[entry objectForKey:@"answered"] isKindOfClass:[NSDate class]]) [out addObject:entry];
    return out;
}

/* The text of a recorded model decision, without Pantheon's tag lines; nil for a technical rejection, no text, or (unless allowed)
 * a decision with calls.  *readable says whether the record was read and parsed, so a failed read is never taken as "no text". */
+ (NSString *)answerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls readable:(BOOL *)readable
{
    NSData *data=[NSData dataWithContentsOfFile:path];
    NSDictionary *decision=(data!=nil ? [PCJSON parseJSONData:data error:NULL] : nil);
    NSString *text;
    NSMutableArray *kept=[NSMutableArray array];
    if (readable!=NULL) *readable=[decision isKindOfClass:[NSDictionary class]];
    if (![decision isKindOfClass:[NSDictionary class]] || ![[decision objectForKey:@"calls"] isKindOfClass:[NSArray class]] || (!allowCalls && [[decision objectForKey:@"calls"] count]>0U) || [decision objectForKey:@"technical_rejection"]!=nil) return nil;
    text=[decision objectForKey:@"text"];
    if (![text isKindOfClass:[NSString class]]) return nil;
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        NSString *probe=[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (([probe hasPrefix:@"<pantheon_"] || [probe hasPrefix:@"</pantheon_"]) && [probe hasSuffix:@">"]) continue;
        [kept addObject:line];
    }
    return [[kept componentsJoinedByString:@"\n"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

/* 21 Dec (owner): some models (GPT-6 Luna) say nothing in plain text with their calls, only a reasoning summary, so the web page's
 * story and the Investigation conversation showed nothing but the request.  A working step's words: its text, or with none its
 * reasoning summary (every summary part, in order), as the conductor's own context shows it (PCCModelDisplayText).  Only for the
 * story and the Investigation view's progress notes: never an answer, a run's last word or a follow-up's context (Astra RS-1). */
+ (NSString *)stepWordsOfDecisionAtPath:(NSString *)path readable:(BOOL *)readable
{
    NSData *data;
    id decision, native, output;
    NSMutableArray *parts;
    NSString *text=[self answerTextOfDecisionAtPath:path allowCalls:YES readable:readable];
    if ([text length]>0U || (readable!=NULL && !*readable)) return text;
    data=[NSData dataWithContentsOfFile:path];
    decision=(data!=nil ? [PCJSON parseJSONData:data error:NULL] : nil);
    if (![decision isKindOfClass:[NSDictionary class]] || [decision objectForKey:@"technical_rejection"]!=nil) return text;
    native=[decision objectForKey:@"native_response"];
    output=([native isKindOfClass:[NSDictionary class]] ? [native objectForKey:@"output"] : nil);
    parts=[NSMutableArray array];
    if ([output isKindOfClass:[NSArray class]]) for (id item in (NSArray *)output) {
        id summary=([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"type"] isEqual:@"reasoning"] ? [item objectForKey:@"summary"] : nil);
        if ([summary isKindOfClass:[NSArray class]]) for (id part in (NSArray *)summary) {
            id words=([part isKindOfClass:[NSDictionary class]] && [[part objectForKey:@"type"] isEqual:@"summary_text"] ? [part objectForKey:@"text"] : nil);
            if ([words isKindOfClass:[NSString class]]) words=[(NSString *)words stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([words isKindOfClass:[NSString class]] && [(NSString *)words length]>0U) [parts addObject:words];
        }
    }
    return ([parts count]>0U ? [parts componentsJoinedByString:@"\n\n"] : text);
}

/* 17 Dec (owner), 21 Dec: a task's conversation from Pantheon's own records, read only, oldest first: the request, later messages
 * ("uin-NNNN"), each answer (a decision with text and no calls), the steps' words as `steps` asks, and the follow-up questions about
 * it and their answers.  The one reader for the conversation pane, the web page, the Development replay and follow-up questions.
 * A finished message or decision never changes, so each is examined once and remembered (20 Dec, G5 Working-stage lag): what it is,
 * when, and its text; only the records of one conductor folder are kept, and only those it still lists.  newest > 0 keeps only the
 * newest that many entries and examines only the newest records that could be among them (the latest `newest` messages, decisions
 * read newest first until `newest` entries of any kind are newer than the next).  *incomplete is set when a record could not be read (read again next time). */
+ (NSMutableArray *)recordedConversationInHistoryRoot:(NSString *)history lineage:(NSString *)lineage request:(NSString *)request started:(NSDate *)started
                                               steps:(PCRecordedSteps)steps newest:(NSUInteger)newest incomplete:(BOOL *)incomplete
{
    static NSString *cachedConductor=nil;
    static NSMutableDictionary *cachedRecords=nil, *stepTexts=nil, *stepWords=nil;   /* stepWords: with summaries, PCRecordedStepsAll only */
    NSFileManager *files=[NSFileManager defaultManager];
    NSString *conductor=[[[[history stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:lineage] stringByAppendingPathComponent:@"conductor"];
    NSMutableArray *events=[NSMutableArray array], *messages=[NSMutableArray array], *decisions=[NSMutableArray array];
    NSArray *listing=[files contentsOfDirectoryAtPath:conductor error:NULL];
    BOOL missing=(listing==nil);
    NSUInteger i;
    for (NSDictionary *followUp in [self followUpsInHistoryRoot:history lineage:lineage]) {   /* questions about a concluded investigation */
        [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:[followUp objectForKey:@"asked"],@"time",@"You",@"who",[followUp objectForKey:@"question"],@"text",[NSNumber numberWithBool:YES],@"follow_up",nil]];
        [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:[followUp objectForKey:@"answered"],@"time",@"Pantheon",@"who",[followUp objectForKey:@"answer"],@"text",[NSNumber numberWithBool:YES],@"follow_up",nil]];
    }
    if ([request length]>0U) [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:(started ?: [NSDate distantPast]),@"time",@"You",@"who",request,@"text",nil]];
    for (NSString *name in listing) {
        if ([name hasPrefix:@"uin-"] && [name length]==8U) [messages addObject:name];
        else if ([name hasPrefix:@"decision-"] && [name hasSuffix:@"-json"]) [decisions addObject:name];   /* only these are examined */
    }
    [messages sortUsingSelector:@selector(compare:)]; [decisions sortUsingSelector:@selector(compare:)];   /* zero-padded numbers: name order is record order */
    if (newest>0U && [messages count]>newest) [messages removeObjectsInRange:NSMakeRange(0U,[messages count]-newest)];
    @synchronized([PCConductorUIAdapter class]) {   /* the window (main thread) and a follow-up question (worker) share the cache */
        NSMutableDictionary *records=[NSMutableDictionary dictionary];
        if (![conductor isEqual:cachedConductor]) {
            [cachedRecords release]; cachedRecords=nil; [stepTexts release]; stepTexts=[[NSMutableDictionary alloc] init];
            [stepWords release]; stepWords=[[NSMutableDictionary alloc] init];
            [cachedConductor release]; cachedConductor=[conductor copy];
        }
        for (NSString *name in listing) if ([cachedRecords objectForKey:name]!=nil) [records setObject:[cachedRecords objectForKey:name] forKey:name];
        /* messages and decisions together, newest first (each list is in record order; their times are compared, read without
         * opening the file), so a limit stops at the first record that `newest` entries are already newer than (Astra W61-3) */
        NSUInteger mi=[messages count], di=[decisions count];
        NSDate *mt=nil, *dt=nil;
        while (mi>0U || di>0U) {
            BOOL message;
            NSString *name, *path, *text=nil, *kind=nil;
            NSDictionary *record;
            NSDate *when;
            if (mi>0U && mt==nil) {
                NSString *n=[messages objectAtIndex:mi-1U];
                mt=([[records objectForKey:n] objectForKey:@"time"] ?: [[files attributesOfItemAtPath:[conductor stringByAppendingPathComponent:n] error:NULL] fileModificationDate]);
                if (mt==nil) { missing=YES; mi--; continue; }
            }
            if (di>0U && dt==nil) {
                NSString *n=[decisions objectAtIndex:di-1U];
                dt=([[records objectForKey:n] objectForKey:@"time"] ?: [[files attributesOfItemAtPath:[conductor stringByAppendingPathComponent:n] error:NULL] fileModificationDate]);
                if (dt==nil) { missing=YES; di--; continue; }
            }
            message=(mi>0U && (di==0U || [mt compare:dt]==NSOrderedDescending));
            if (message) { name=[messages objectAtIndex:--mi]; when=mt; mt=nil; } else { name=[decisions objectAtIndex:--di]; when=dt; dt=nil; }
            path=[conductor stringByAppendingPathComponent:name];
            record=[records objectForKey:name];
            if (newest>0U) {   /* everything still to come is older than this record */
                NSUInteger newer=0U;
                for (NSDictionary *event in events) if ([(NSDate *)[event objectForKey:@"time"] compare:when]==NSOrderedDescending) newer++;
                if (newer>=newest) break;
            }
            if (record==nil) {
                if (message) {
                    text=[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
                    if (text==nil) { missing=YES; continue; }   /* unread: tried again next time */
                    kind=([text length]>0U ? @"You" : @"none");
                } else {
                    /* 19 Dec (G5 lag): the head below is all a working step needs, so the whole file is not read for each one. */
                    char bytes[256]; ssize_t got=-1; int fd=open([path fileSystemRepresentation],O_RDONLY);
                    if (fd>=0) { do got=read(fd,bytes,sizeof(bytes)); while (got<0 && errno==EINTR); close(fd); }
                    if (got<=0) { missing=YES; continue; }
                    NSString *head=[[[NSString alloc] initWithBytes:bytes length:(NSUInteger)got encoding:NSISOLatin1StringEncoding] autorelease];
                    if ([head rangeOfString:@"\"calls\":[{"].location!=NSNotFound) kind=@"step";   /* a working step, not an answer: skip the parse */
                    else {
                        BOOL readable=NO;
                        text=[self answerTextOfDecisionAtPath:path allowCalls:NO readable:&readable];
                        kind=([text length]>0U ? @"Pantheon" : @"step");   /* its calls came after a long text (Sol r2) */
                        if (!readable) kind=@"unread";   /* shown as before (a step), but read again next time (Astra) */
                    }
                }
                record=[NSDictionary dictionaryWithObjectsAndKeys:when,@"time",kind,@"kind",(text ?: @""),@"text",nil];
            }
            if ([[record objectForKey:@"kind"] isEqual:@"unread"]) { kind=@"step"; missing=YES; }
            else { [records setObject:record forKey:name]; kind=[record objectForKey:@"kind"]; }
            text=[record objectForKey:@"text"];
            if ([kind isEqual:@"You"] || [kind isEqual:@"Pantheon"]) [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:when,@"time",kind,@"who",text,@"text",nil]];
            else if ([kind isEqual:@"step"] && steps==PCRecordedStepsLastWord)   /* resolved below, only if it is the run's last word */
                [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:when,@"time",@"Pantheon",@"who",path,@"step",nil]];
            else if ([kind isEqual:@"step"] && steps==PCRecordedStepsAll) {   /* what Pantheon said with a working step: a progress line */
                BOOL readable=YES;
                text=[stepWords objectForKey:name];
                if (text==nil) {
                    text=[self stepWordsOfDecisionAtPath:path readable:&readable];   /* its text, or its reasoning summary */
                    if (readable) [stepWords setObject:(text ?: @"") forKey:name]; else missing=YES;
                }
                if ([text length]>0U) [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:when,@"time",@"Pantheon",@"who",text,@"text",[NSNumber numberWithBool:YES],@"progress",nil]];
            }
        }
        [cachedRecords release]; cachedRecords=[records retain];
        if (steps==PCRecordedStepsLastWord) {   /* keep a working step only when it is Pantheon's last word before the owner's next message */
            BOOL answered=NO;
            [events sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"time" ascending:YES] autorelease]]];
            i=[events count];
            while (i>0U) {
                NSDictionary *event=[events objectAtIndex:--i];
                NSString *step=[event objectForKey:@"step"], *text;
                if ([[event objectForKey:@"who"] isEqual:@"You"]) { answered=NO; continue; }
                if (step==nil) { answered=YES; continue; }
                if (answered) text=nil;
                else {   /* 20 Dec (Astra): a step's text is read once; an unreadable one is tried again */
                    BOOL readable=NO;
                    text=[stepTexts objectForKey:[step lastPathComponent]];
                    if (text==nil) {
                        text=[self answerTextOfDecisionAtPath:step allowCalls:YES readable:&readable];
                        if (readable) [stepTexts setObject:(text ?: @"") forKey:[step lastPathComponent]]; else missing=YES;
                    }
                }
                if ([text length]>0U) { [events replaceObjectAtIndex:i withObject:[NSDictionary dictionaryWithObjectsAndKeys:[event objectForKey:@"time"],@"time",@"Pantheon",@"who",text,@"text",nil]]; answered=YES; }
                else [events removeObjectAtIndex:i];
            }
        }
    }
    [events sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"time" ascending:YES] autorelease]]];
    if (newest>0U && [events count]>newest) [events removeObjectsInRange:NSMakeRange(0U,[events count]-newest)];
    if (incomplete!=NULL) *incomplete=missing;
    return events;
}

static NSString *PCUIFollowUpBounded(id text, NSUInteger limit)
{
    NSString *s=([text isKindOfClass:[NSString class]] ? (NSString *)text : @"");
    if ([s length]<=limit) return s;
    return [[s substringToIndex:limit] stringByAppendingString:@" … [shortened]"];
}

/* The whole conversation (the reader above: the request, messages, answers, each run's last word, earlier follow-ups) as "You:" /
 * "Pantheon:" lines, oldest first; the newest are kept when it does not fit in `limit` characters. */
static NSString *PCUIFollowUpConversation(NSString *history, NSString *lineage, NSString *request, NSUInteger limit)
{
    NSArray *events=[PCConductorUIAdapter recordedConversationInHistoryRoot:history lineage:lineage request:request started:nil steps:PCRecordedStepsLastWord newest:0U incomplete:NULL];
    NSMutableArray *lines=[NSMutableArray array];
    NSUInteger used=0U, i;
    for (i=[events count]; i>0U; i--) {
        NSDictionary *event=[events objectAtIndex:i-1U];
        NSString *line=[NSString stringWithFormat:@"%@%@: %@\n\n",[event objectForKey:@"who"],([[event objectForKey:@"follow_up"] boolValue] ? @" (follow-up)" : @""),PCUIFollowUpBounded([event objectForKey:@"text"],12000U)];
        if (used+[line length]>limit) { [lines insertObject:@"[Earlier messages are left out here; they are in the investigation's records.]\n\n" atIndex:0U]; break; }
        [lines insertObject:line atIndex:0U]; used+=[line length];
    }
    return [lines componentsJoinedByString:@""];
}

/* Everything the model is given: the records, the earlier follow-ups, then the question.  Sections are bounded so the whole
 * stays within `budget` characters: the conclusion and report first, the conversation, then findings, hypotheses and evidence. */
static NSString *PCUIFollowUpContext(NSString *workspaceRoot, NSString *history, NSString *lineage, NSString *objective, NSString *question, NSUInteger budget)
{
    NSMutableString *records=[NSMutableString string];
    NSDictionary *located=PCInvestigationLocate(workspaceRoot,lineage), *snapshot=nil, *conclusion;
    NSString *inv=[located objectForKey:@"investigationPath"], *nb=[located objectForKey:@"notebookPath"], *report=nil, *reportState=nil;
    NSUInteger remaining;
    if (located!=nil) snapshot=PCInvestigationReadSnapshot(([inv length]>0U ? inv : nil),([nb length]>0U ? nb : nil));
    conclusion=[snapshot objectForKey:@"conclusion"];
    remaining=(budget>[question length]+2000U ? budget-[question length]-2000U : 20000U);
    if (![conclusion isKindOfClass:[NSDictionary class]]) [records appendString:@"CONCLUSION\nThe conclusion record could not be read.\n\n"];
    else {
        [records appendFormat:@"CONCLUSION\nOutcome: %@\nSummary: %@\n",PCUIFollowUpBounded([conclusion objectForKey:@"outcomeText"],400U),PCUIFollowUpBounded([conclusion objectForKey:@"summary"],20000U)];
        for (NSString *finding in [conclusion objectForKey:@"findings"]) [records appendFormat:@"- Concluded finding: %@\n",PCUIFollowUpBounded(finding,4000U)];
        for (NSDictionary *q in [conclusion objectForKey:@"questions"]) [records appendFormat:@"- Open question: %@ %@\n",PCUIFollowUpBounded([q objectForKey:@"question"],2000U),PCUIFollowUpBounded([q objectForKey:@"reason"],2000U)];
        for (id note in [conclusion objectForKey:@"notes"]) if ([note isKindOfClass:[NSString class]]) [records appendFormat:@"- Note: %@\n",PCUIFollowUpBounded(note,4000U)];
        [records appendString:@"\n"];
        if ([[conclusion objectForKey:@"conclusionIdentifier"] isKindOfClass:[NSString class]] && [inv length]>0U)
            report=PCInvestigationConclusionReport(inv,[conclusion objectForKey:@"conclusionIdentifier"],&reportState);
        if ([report length]>0U) [records appendFormat:@"INVESTIGATION REPORT (written by the model with the conclusion)\n%@\n\n",PCUIFollowUpBounded(report,MAX((NSUInteger)20000U,remaining/3U))];
    }
    [records appendFormat:@"CONVERSATION (with any earlier follow-up questions and answers)\n%@\n",PCUIFollowUpConversation(history,lineage,([[conclusion objectForKey:@"objective"] length]>0U ? [conclusion objectForKey:@"objective"] : objective),MAX((NSUInteger)20000U,(remaining>[records length] ? (remaining-[records length])/2U : 0U)))];
    {
        NSMutableString *rest=[NSMutableString string];
        NSArray *findings=[snapshot objectForKey:@"findings"], *hypotheses=[snapshot objectForKey:@"hypotheses"], *evidence=[snapshot objectForKey:@"evidence"];
        if ([findings count]>0U) { [rest appendString:@"FINDINGS (claim, status)\n"]; for (NSDictionary *row in findings) [rest appendFormat:@"- %@ (%@)\n",PCUIFollowUpBounded([row objectForKey:@"claim"],3000U),PCUIFollowUpBounded([row objectForKey:@"status"],80U)]; [rest appendString:@"\n"]; }
        if ([hypotheses count]>0U) { [rest appendString:@"HYPOTHESES (claim, maturity)\n"]; for (NSDictionary *row in hypotheses) [rest appendFormat:@"- %@ (%@) %@\n",PCUIFollowUpBounded([row objectForKey:@"claim"],3000U),PCUIFollowUpBounded([row objectForKey:@"maturity"],80U),PCUIFollowUpBounded([row objectForKey:@"reason"],2000U)]; [rest appendString:@"\n"]; }
        if ([evidence count]>0U) { [rest appendString:@"EVIDENCE (summary, kind, validity)\n"]; for (NSDictionary *row in evidence) [rest appendFormat:@"- %@ [%@, %@]\n",PCUIFollowUpBounded([row objectForKey:@"summary"],1500U),PCUIFollowUpBounded([row objectForKey:@"kind"],80U),PCUIFollowUpBounded([row objectForKey:@"validity"],80U)]; [rest appendString:@"\n"]; }
        if ([records length]<remaining) [records appendString:PCUIFollowUpBounded(rest,remaining-[records length])];
    }
    return [NSString stringWithFormat:@"INVESTIGATION RECORDS (read only; the investigation has ended)\n\n%@\nFOLLOW-UP QUESTION\n%@\n",records,question];
}

- (NSDictionary *)answerFollowUpQuestion:(NSString *)question
{
    NSString *lineage=nil, *objective=nil, *history, *error=nil, *answer=nil, *path;
    NSError *historyError=nil;
    NSDate *asked=[NSDate date];
    BOOL stopped=NO;
    id provider;
    NSUInteger budget=400000U;
    if (![[question stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]) return PCUIUnavailable(@"Type a question about this investigation, then Send.");
    history=(_historyRoot ?: [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:&historyError]);
    if (history==nil) return PCUIUnavailable([historyError localizedDescription] ?: @"The retained history location is unavailable.");
    provider=[self providerWithError:&error];
    if (provider==nil) return PCUIUnavailable(error ?: @"No model is configured.");
    if (![provider respondsToSelector:@selector(answerWithoutToolsInstruction:context:usage:error:)]) return PCUIUnavailable(@"The configured provider cannot answer follow-up questions.");
    if ([provider respondsToSelector:@selector(contextLimitTokens)] && [provider contextLimitTokens]>0U)
        budget=MIN((NSUInteger)400000U,MAX((NSUInteger)40000U,[provider contextLimitTokens]*2U));   /* about 4 characters a token, half the window */
    @synchronized(self) {
        if (_running || _followUpActive || _lineage==nil || !_haveSnapshot || _snapshot==NULL ||
            ((pc_cond_record *)_snapshot)->state!=PC_ST_ENDED || ((pc_cond_record *)_snapshot)->end_reason!=PC_END_CONCLUDED) return PCUIUnavailable(@"The selected investigation is no longer the concluded one; nothing was sent.");
        lineage=[[_lineage copy] autorelease];
        objective=[[[[self taskPresentationSnapshotUnderLock] objectForKey:@"task_objective"] copy] autorelease];
        _followUpActive=YES; _followUpStopped=NO; [_followUpProvider release]; _followUpProvider=[provider retain];
    }
    @try {
        answer=[provider answerWithoutToolsInstruction:PCUIFollowUpInstruction
                                               context:PCUIFollowUpContext(_workspaceRoot,history,lineage,objective,question,budget)
                                                 usage:NULL error:&error];
    } @finally {
        @synchronized(self) { stopped=_followUpStopped; _followUpActive=NO; _followUpStopped=NO; [_followUpProvider release]; _followUpProvider=nil; }
    }
    /* a Stop accepted at any point (while the records were read, before the request went out) is honoured: nothing is shown or kept */
    if (stopped) return PCUIUnavailable(@"Stopped. The question was not answered; the investigation is unchanged.");
    if (answer==nil) {
        if ([error isEqual:@"PROVIDER_REQUEST_CANCELLED"]) return PCUIUnavailable(@"Stopped. The question was not answered; the investigation is unchanged.");
        return PCUIUnavailable([NSString stringWithFormat:@"The question was not answered (%@). The investigation is unchanged; send the question again to retry.",(error ?: @"no answer")]);
    }
    path=PCUIFollowUpPath(history,lineage);
    {   /* kept for the conversation and later questions; a failure to keep it is said, the answer still shown */
        NSMutableArray *all=[NSMutableArray arrayWithArray:[[self class] followUpsInHistoryRoot:history lineage:lineage]];
        NSData *data;
        [all addObject:[NSDictionary dictionaryWithObjectsAndKeys:question,@"question",answer,@"answer",asked,@"asked",[NSDate date],@"answered",nil]];
        data=[NSPropertyListSerialization dataFromPropertyList:all format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        if (path==nil || data==nil || ![data writeToFile:path atomically:YES])
            answer=[answer stringByAppendingString:@"\n\n(This answer could not be saved with the investigation's follow-up questions.)"];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",answer,@"answer",@"FOLLOW_UP",@"terminal_kind",[NSNumber numberWithBool:YES],@"deferred_intake_chain_stopped",nil];
}

- (BOOL)selectRecoverableLineageIdentifier:(NSString *)identifier error:(NSString **)error
{
    NSString *discoveryError=nil;
    NSError *historyError=nil;
    BOOL installed=NO;
    if(error)*error=nil;
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U) { if(error)*error=@"Select a retained investigation."; return NO; }
    if ([self hasExecutionCustody]) { if(error)*error=@"Investigation custody is still active."; return NO; }
    NSString *history=(_historyRoot ?: [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:&historyError]);
    if(history==nil) { if(error)*error=([historyError localizedDescription] ?: @"The retained history location is unavailable."); return NO; }
    NSArray *found=[PCConductor recoverableLineagesInHistoryRoot:history error:&discoveryError];
    if(found==nil) { if(error)*error=discoveryError; return NO; }
    NSDictionary *selected=nil;
    for (NSDictionary *entry in found) if ([[entry objectForKey:@"lineageIdentifier"] isEqual:identifier]) {
        if ([[entry objectForKey:@"damaged"] boolValue] && [[entry objectForKey:@"reason"] isEqual:@"VERSION"]) {
            if (error) *error=@"The selected investigation uses an incompatible record format. Start a fresh investigation.";
            return NO;
        }
        if (![[entry objectForKey:@"damaged"] boolValue]) selected=entry;
    }
    if(selected==nil) { if(error)*error=@"The selected investigation is unavailable or no longer eligible."; return NO; }
    if ([[selected objectForKey:@"state"] isEqual:@"WAITING"] && ([[selected objectForKey:@"wait_kind"] isEqual:@"USER_TEST"] || [[selected objectForKey:@"wait_kind"] isEqual:@"ACQUISITION"] || [[selected objectForKey:@"wait_kind"] isEqual:@"CONSENT"])) {
        id wait=[selected objectForKey:@"wait_id"]; const char *u=([wait isKindOfClass:[NSString class]] ? [wait UTF8String] : NULL); NSUInteger n=([wait isKindOfClass:[NSString class]] ? [wait lengthOfBytesUsingEncoding:NSUTF8StringEncoding] : 0U);
        if(u==NULL || n==0U || n>=sizeof(((pc_cond_record *)0)->wait_id) || strlen(u)!=n) { if(error)*error=@"The selected investigation has an invalid wait identity."; return NO; }
    }
    @synchronized(self) {
        if (_running || _runningConductor!=nil || _blockedConductor!=nil || _uiClosing || _closeBlocked) {
            if(error)*error=@"Investigation custody is still active.";
        } else {
            BOOL different=![_lineage isEqual:identifier];
            installed=[self installRecoverableSnapshot:selected error:error];
            if (installed && different) { [_conductor release]; _conductor=nil; }
        }
    }
    return installed;
}

/* This is a user-invoked read of the conductor's owner-reconciled pending set.
 * A wait identity is only one member and must not hide other user tests. */
- (NSDictionary *)userTestReturnChoices
{
    PCConductor *c=nil;
    NSDictionary *refusal=[self reopenRetainedFor:@"Choose and apply a user-test result" conductor:&c];
    if (refusal!=nil) return refusal;
    NSString *error=nil;
    if (![c reconcilePendingOperations:&error] || ([c record]!=NULL && [c record]->state==PC_ST_PAUSED && [c record]->pause_reason==PC_PAUSE_HOST_DEFECT)) {
        (void)[self captureSnapshot:c];
        { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { [c release]; return PCUIUnavailable(closeError); } }
        [c release];
        return PCUIUnavailable(error?:@"Outstanding user-test authority could not be reconciled; recovery is required.");
    }
    NSMutableArray *identifiers=[NSMutableArray array];
    BOOL unknown=NO;
    for (NSDictionary *item in [c pendingOperations]) {
        if (![[item objectForKey:@"kind"] isEqual:@"USER_TEST"]) continue;
        NSString *state=[item objectForKey:@"owner_state"], *identifier=[item objectForKey:@"owner_ref"];
        if ([state isEqual:@"OUTSTANDING"] && [identifier isKindOfClass:[NSString class]] && [identifier length]>0U)
            [identifiers addObject:identifier];
        else if (![state isEqual:@"RETURNED"] && ![state isEqual:@"RETIRED"]) unknown=YES;
    }
    (void)[self captureSnapshot:c];
    { NSString *closeError=nil; if (![self finishClosingConductor:c error:&closeError]) { [c release]; return PCUIUnavailable(closeError); } }
    [c release];
    if (unknown) return PCUIUnavailable(@"An outstanding user-test identity could not be verified; recovery is required before choosing a result.");
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",identifiers,@"request_identifiers",nil];
}

- (NSDictionary *)refreshUserActionProjection
{
    PCConductor *c=nil;
    NSDictionary *refusal=[self reopenRetainedFor:@"Show the outstanding acquisition" conductor:&c userControl:YES];
    if (refusal!=nil) return refusal;
    (void)[self captureSnapshot:c];
    NSString *closeError=nil;
    if (![self finishClosingConductor:c error:&closeError]) { [c release]; return PCUIUnavailable(closeError); }
    [c release];
    return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"ok"];
}

- (void)cancelUserTestReturnChoice
{
    /* The chooser retains no separate authority; conductor grants remain epoch-bound. */
}

/* The record's selected wait identity remains available for older callers. */
- (NSString *)outstandingUserTestRequestIdentifier
{
    NSString *ident=nil;
    @synchronized(self) {
        if (!_running && _haveSnapshot && _snapshot != NULL && ((const pc_cond_record *)_snapshot)->state!=PC_ST_ENDED) {
            NSEnumerator *e=[_pendingSnapshot objectEnumerator]; NSDictionary *item;
            while ((item=[e nextObject])!=nil) {
                if ([[item objectForKey:@"kind"] isEqual:@"USER_TEST"] && [[item objectForKey:@"owner_state"] isEqual:@"OUTSTANDING"] && [[item objectForKey:@"owner_ref"] length]>0U) { ident=[[[item objectForKey:@"owner_ref"] copy] autorelease]; break; }
            }
            if (ident==nil && _pendingSnapshot==nil) {
                const pc_cond_record *r=(const pc_cond_record *)_snapshot;
                if (r->state==PC_ST_WAITING && r->wait_kind==PC_WAIT_USER_TEST && r->wait_id[0] != '\0') ident=PCUIString(r->wait_id);
            }
        }
    }
    return ident;
}

/* ----------------------------------------------------------------------------------------------- projections
 * canonicalProjection keys (all computed from the record copy; none is read back into authority):
 *   has_lineage, state_code (PCUIState), state_name, primary_code, interruption_code (always 0), surviving_causes,
 *   stagnation_causes, outstanding_count, dependencies [{kind, owner_state, identifier, dependent_scope}], requirements ([]),
 *   late_returns ([]), task_identifier, pause_detail.
 * Resources and scientific outcome are separate owner snapshots captured on the conductor thread. The lifecycle record
 * does not itself establish scientific outcome or resource_bound_capacity_id. */
- (NSDictionary *)canonicalProjection
{
    NSDictionary *result=nil;
    @synchronized(self) { result=[self canonicalProjectionUnderLock]; }
    return result;
}

- (NSDictionary *)canonicalProjectionUnderLock
{
    NSMutableDictionary *p; const pc_cond_record *r; int code; unsigned int causes, stag; int primary;
    if (!_haveSnapshot || _snapshot==NULL) {
        if (_running) return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"has_lineage",
            [NSNumber numberWithInt:(int)PCUIStateRunning],@"state_code",@"RUNNING",@"state_name",nil];
        return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"has_lineage"];
    }
    r=(const pc_cond_record *)_snapshot; code=PCUIDisplayCode(r,_running,_supervisionSettlementHeld); primary=PCUIPrimaryForRecord(r,&causes,&stag);
    p=[NSMutableDictionary dictionary];
    if (_resourceSnapshot!=nil) [p setObject:_resourceSnapshot forKey:@"resources"];
    if (r->state!=PC_ST_ENDED && [[_userActionSnapshot objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"]) {
        [p setObject:_userActionSnapshot forKey:@"user_action"];
        [p setObject:[NSNumber numberWithBool:YES] forKey:@"user_action_required"];
        if ([_userActionSnapshot objectForKey:@"message"] != nil) [p setObject:[_userActionSnapshot objectForKey:@"message"] forKey:@"answer"];
        if ([[_userActionSnapshot objectForKey:@"folder"] length] > 0U) [p setObject:[_userActionSnapshot objectForKey:@"folder"] forKey:@"intervention_workspace_path"];
        if ([_userActionSnapshot objectForKey:@"folderLabel"] != nil) [p setObject:[_userActionSnapshot objectForKey:@"folderLabel"] forKey:@"intervention_label"];
    }
    if (r->state==PC_ST_WAITING && r->wait_kind==PC_WAIT_QUESTION && [[_userActionSnapshot objectForKey:@"check"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *check=[_userActionSnapshot objectForKey:@"check"];
        [p setObject:check forKey:@"user_check"];
        [p setObject:[NSNumber numberWithBool:YES] forKey:@"user_action_required"];
        NSDictionary *runtime=[[[PCRuntimeManager sharedManagerForWorkspaceRoot:_workspaceRoot] runtimeStatus] objectForKey:@"result"];
        NSString *state=([[runtime objectForKey:@"state"] isKindOfClass:[NSString class]] ? [runtime objectForKey:@"state"] : @"UNKNOWN");
        [p setObject:state forKey:@"runtime_state"];
        [p setObject:[NSString stringWithFormat:@"Waiting for your check\n%@\nExpected: %@\nRuntime state: %@",[check objectForKey:@"instructions"],[check objectForKey:@"expected_observation"],state] forKey:@"answer"];
    }
    [p setObject:[NSNumber numberWithBool:YES] forKey:@"has_lineage"];
    [p setObject:[NSNumber numberWithInt:code] forKey:@"state_code"];
    [p setObject:PCUIString(pc_xp_state_name(code)) forKey:@"state_name"];
    [p setObject:[NSNumber numberWithInt:primary] forKey:@"primary_code"];
    if (r->state==PC_ST_PAUSED) {
        [p setObject:PCUIReasonName(r) forKey:@"reason_name"];
        [p setObject:[NSNumber numberWithBool:PCUIBlankResumeEligible(r)] forKey:@"blank_resume_eligible"];
    }
    else if (r->state==PC_ST_ENDED && r->end_reason==PC_END_USER) [p setObject:@"USER" forKey:@"reason_name"];
    else if (r->state==PC_ST_ENDED && r->end_reason==PC_END_CONCLUDED) [p setObject:@"CONCLUDED" forKey:@"reason_name"];
    [p setObject:[NSNumber numberWithInt:_scientificOutcomeCode] forKey:@"scientific_outcome_code"];
    [p setObject:[NSNumber numberWithInt:(code==(int)PCUIStateInterrupted ? 1 : 0)] forKey:@"interruption_code"];   /* PC_EX_INT_PROCESS_DEATH */
    if (r->state==PC_ST_ACTIVE && _supervisionSettlementHeld) {
        [p setObject:[NSNumber numberWithBool:YES] forKey:@"supervision_settlement_pending"];
        [p setObject:@"WAITING_FOR_OPERATION_SETTLEMENT" forKey:@"reason_name"];
    }
    [p setObject:[NSNumber numberWithUnsignedInt:causes] forKey:@"surviving_causes"];
    [p setObject:[NSNumber numberWithUnsignedInt:stag] forKey:@"stagnation_causes"];
    [p setObject:[NSArray array] forKey:@"requirements"];
    [p setObject:[NSArray array] forKey:@"late_returns"];
    if (_lineage != nil) [p setObject:_lineage forKey:@"task_identifier"];
    if (r->state==PC_ST_PAUSED && r->pause_detail[0] != '\0') [p setObject:PCUIString(r->pause_detail) forKey:@"pause_detail"];
    {
        NSMutableArray *deps=[NSMutableArray array]; unsigned int outstanding=0U;
        NSEnumerator *e=(r->state==PC_ST_ENDED ? nil : [_pendingSnapshot objectEnumerator]); NSDictionary *item;
        while ((item=[e nextObject])!=nil) {
            NSString *name=[item objectForKey:@"kind"], *owner=[item objectForKey:@"owner_state"];
            int kind=([name isEqual:@"EXTERNAL_EVIDENCE"] ? PCUIDependencyExternalEvidence : ([name isEqual:@"USER_TEST"] ? PCUIDependencyUserTest : ([name isEqual:@"LOCAL_ACCESS"] ? PCUIDependencyLocalAccess : 0)));
            if ([owner isEqual:@"RETURNED"] || [owner isEqual:@"RETIRED"]) continue;
            if ([owner isEqual:@"OUTSTANDING"]) outstanding++;
            [deps addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:kind],@"kind",
                [NSNumber numberWithInt:([owner isEqual:@"OUTSTANDING"] ? 0 : ([owner isEqual:@"HOST_WORK_REQUIRED"] ? 3 : -1))],@"owner_state",
                ([item objectForKey:@"owner_ref"] ?: @""),@"identifier",([item objectForKey:@"dependent_scope"] ?: @""),@"dependent_scope",
                ([item objectForKey:@"partial_returns"] ?: [NSNumber numberWithInt:0]),@"partial_returns",nil]];
        }
        if (_pendingSnapshot==nil && r->state==PC_ST_WAITING) {
            int kind=(r->wait_kind==PC_WAIT_ACQUISITION ? PCUIDependencyExternalEvidence : (r->wait_kind==PC_WAIT_USER_TEST ? PCUIDependencyUserTest : (r->wait_kind==PC_WAIT_CONSENT ? PCUIDependencyLocalAccess : 0)));
            BOOL found=NO; NSEnumerator *known=[deps objectEnumerator]; NSDictionary *dependency;
            while ((dependency=[known nextObject])!=nil)
                if ([[dependency objectForKey:@"kind"] intValue]==kind && [[dependency objectForKey:@"identifier"] isEqualToString:PCUIString(r->wait_id)]) { found=YES; break; }
            if (kind!=0 && !found) [deps addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:kind],@"kind",[NSNumber numberWithInt:-1],@"owner_state",PCUIString(r->wait_id),@"identifier",@"",@"dependent_scope",nil]];
        }
        [p setObject:[NSArray arrayWithArray:deps] forKey:@"dependencies"];
        [p setObject:[NSNumber numberWithBool:(r->state!=PC_ST_ENDED && _pendingCoverageKnown)] forKey:@"pending_coverage_known"];
        if (r->state!=PC_ST_ENDED && _pendingCoverageKnown) [p setObject:[NSNumber numberWithUnsignedInt:outstanding] forKey:@"outstanding_count"];
        if (r->state==PC_ST_WAITING) [p setObject:PCUIString(r->wait_id) forKey:@"global_wait_identifier"];

    }

    return [NSDictionary dictionaryWithDictionary:p];
}
/* Task presentation: identity, objective, workspace and committed turn count, from the record copy. */
- (NSDictionary *)taskPresentationSnapshot
{
    NSDictionary *result=nil;
    @synchronized(self) { result=[self taskPresentationSnapshotUnderLock]; }
    return result;
}

- (NSDictionary *)taskPresentationSnapshotUnderLock
{
    NSMutableDictionary *s=[NSMutableDictionary dictionary]; const pc_cond_record *r;
    NSString *history; struct stat st;
    if (!_haveSnapshot || _snapshot==NULL) return s;
    r=(const pc_cond_record *)_snapshot;
    if (_lineage != nil) [s setObject:_lineage forKey:@"task_identifier"];
    history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
    {
        PCLineageOwner *owner=([history length]>0U ? [[[PCLineageOwner alloc] initWithHistoryRoot:history] autorelease] : nil);
        NSDictionary *original=(_lineage != nil ? [owner intentForLineage:_lineage revision:1UL] : nil);
        id objective=[original objectForKey:@"objective"];
        [s setObject:([objective isKindOfClass:[NSString class]] && [objective length]>0U ? objective : [NSString stringWithFormat:@"Objective unavailable (%@)",(_lineage ?: @"unknown lineage")]) forKey:@"task_objective"];
        /* Audit UI-01: publish the Investigation class too.  Its absence meant "kind unknown", so the view guard let
         * Development-view Send/Fix/Resume reach a running Investigation. */
        if ([[original objectForKey:@"task_class"] isEqual:@"INVESTIGATION"]) [s setObject:@"INVESTIGATION" forKey:@"task_class"];
        if ([[original objectForKey:@"task_class"] isEqual:@"CODING"]) {
            [s setObject:@"CODING" forKey:@"task_class"];
            if (_codingBuildSnapshot==nil || ![_codingBuildSnapshotLineage isEqual:_lineage] || _codingBuildSnapshotTurn!=r->turns_used) {
                NSString *currentHistory=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL], *failure=nil;
                NSDictionary *latest=nil; unsigned int latestTurn=0U, latestIndex=0U; NSArray *builds=nil;
                if (![[history stringByResolvingSymlinksInPath] isEqual:[currentHistory stringByResolvingSymlinksInPath]]) failure=@"Selected build history unavailable";
                else if (PCWorkspaceIdentityResolvedDirectory(history,@"Builds",NO)!=nil) {
                    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:_workspaceRoot] autorelease];
                    builds=[store recentBuildsWithLimit:0U failure:&failure];
                } else { struct stat buildDir; if (lstat([[history stringByAppendingPathComponent:@"Builds"] fileSystemRepresentation],&buildDir)==0 || errno!=ENOENT) failure=@"Build history unavailable"; }
                for (NSDictionary *build in builds) {
                    unsigned int turn=[[build objectForKey:@"test_origin_turn"] unsignedIntValue], parsedTurn=0U, index=0U; NSString *call=[build objectForKey:@"test_origin_call_id"];
                    if (![[build objectForKey:@"action"] isEqual:@"build"] || ![[build objectForKey:@"test_origin_lineage_id"] isEqual:_lineage] || ![call isKindOfClass:[NSString class]] || sscanf([call UTF8String],"t%uc%u",&parsedTurn,&index)!=2 || turn!=parsedTurn || turn>r->turns_used) continue;
                    if (latest==nil || turn>latestTurn || (turn==latestTurn && index>latestIndex)) { latest=build; latestTurn=turn; latestIndex=index; }
                }
                {   /* 13 Dec (owner, agreed with Astra): the findings this task reported with report_problems, for Problems */
                    NSMutableDictionary *coding=[NSMutableDictionary dictionaryWithDictionary:(latest!=nil ? [NSDictionary dictionaryWithObject:latest forKey:@"latest_build_result"] : (failure!=nil ? [NSDictionary dictionaryWithObject:failure forKey:@"latest_build_error"] : [NSDictionary dictionary]))];
                    NSDictionary *findings=[PCConductor developmentFindingsInHistoryRoot:history lineage:_lineage];
                    [coding setObject:([findings objectForKey:@"state"] ?: @"UNAVAILABLE") forKey:@"review_reporting_state"];
                    [coding setObject:([findings objectForKey:@"findings"] ?: [NSArray array]) forKey:@"review_findings"];
                    [coding setObject:([findings objectForKey:@"fix_targets"] ?: [NSArray array]) forKey:@"review_fix_targets"];
                    [coding setObject:([findings objectForKey:@"refusal"] ?: @"") forKey:@"review_refusal"];
                    [_codingBuildSnapshot release]; _codingBuildSnapshot=[coding copy];
                }
                [_codingBuildSnapshotLineage release]; _codingBuildSnapshotLineage=[_lineage copy]; _codingBuildSnapshotTurn=r->turns_used;
            }
            [s addEntriesFromDictionary:_codingBuildSnapshot];
        }
        [s setObject:PCUIString(r->objective) forKey:@"_l16_objective_reference"];
    }
    [s setObject:(_workspaceRoot != nil ? _workspaceRoot : @"") forKey:@"workspace_root"];
    [s setObject:[NSNumber numberWithUnsignedInt:r->turns_used] forKey:@"turn_count"];
    [s setObject:[self canonicalProjectionUnderLock] forKey:@"_l16_canonical"];
    history=(_historyRoot != nil ? _historyRoot : [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]);
    if ([history length]>0U && lstat([history fileSystemRepresentation],&st)==0 && S_ISDIR(st.st_mode))
        [s setObject:[NSDictionary dictionaryWithObjectsAndKeys:history,@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_dev],@"device",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_ino],@"inode",nil] forKey:@"_l16_history"];

    return [NSDictionary dictionaryWithDictionary:s];
}
/* The retained investigation of THIS process (WAITING or PAUSED, not running).  Discovery of an investigation left by a
 * previous process needs an owner-side lineage enumeration the conductor does not offer yet, so none is reported after a
 * restart (report: Requests to integrator). */
- (NSDictionary *)recoverableTaskInfo
{
    NSDictionary *result=nil;
    @synchronized(self) { result=[self recoverableTaskInfoUnderLock]; }
    return result;
}

- (NSDictionary *)recoverableTaskInfoUnderLock
{
    NSMutableDictionary *info; const pc_cond_record *r;
    if (_running || !_haveSnapshot || _snapshot==NULL) return nil;
    r=(const pc_cond_record *)_snapshot;
    if (r->state == PC_ST_ENDED && r->end_reason==PC_END_USER) return [NSDictionary dictionaryWithObjectsAndKeys:@"ENDED",@"state",@"USER",@"reason",(_lineage?:@""),@"lineageIdentifier",([[self taskPresentationSnapshotUnderLock] objectForKey:@"task_objective"] ?: @"Objective unavailable"),@"prompt",@"Send a message to reopen this investigation.",@"resume_note",nil];
    /* 21 Dec (owner): a concluded investigation that was selected (or found on its own) stays ended; Send asks it a follow-up question */
    if (r->state == PC_ST_ENDED && r->end_reason==PC_END_CONCLUDED && _lineage!=nil) return [NSDictionary dictionaryWithObjectsAndKeys:@"ENDED",@"state",@"CONCLUDED",@"reason",_lineage,@"lineageIdentifier",([[self taskPresentationSnapshotUnderLock] objectForKey:@"task_objective"] ?: @"Objective unavailable"),@"prompt",@"Send a question about this investigation; it is answered from its records.",@"resume_note",nil];
    if (r->state != PC_ST_PAUSED && r->state != PC_ST_WAITING && r->state != PC_ST_ACTIVE) return nil;
    info=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCUIString(pc_xp_state_name(PCUIDisplayCode(r,NO,_supervisionSettlementHeld))),@"state",
        (_lineage != nil ? _lineage : @""),@"lineageIdentifier",([[self taskPresentationSnapshotUnderLock] objectForKey:@"task_objective"] ?: @"Objective unavailable"),@"prompt",nil];
    if (r->state==PC_ST_ACTIVE) [info setObject:(_supervisionSettlementHeld ? @"WAITING_FOR_OPERATION_SETTLEMENT" : @"PROCESS_DEATH") forKey:@"reason"];
    if (r->state==PC_ST_ACTIVE && _supervisionSettlementHeld) [info setObject:[NSNumber numberWithBool:YES] forKey:@"supervision_settlement_pending"];
    else if ([PCUIReasonName(r) length] > 0U) [info setObject:PCUIReasonName(r) forKey:@"reason"];
    if (r->state==PC_ST_PAUSED && r->pause_detail[0] != '\0') [info setObject:PCUIString(r->pause_detail) forKey:@"pause_detail"];
    if (_permissionMode != nil) [info setObject:_permissionMode forKey:@"permissionMode"];

    return info;
}
@end
