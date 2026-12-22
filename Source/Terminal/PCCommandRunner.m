#include "../Workspace/PCTextStreamCore.h"
#import "PCCommandRunner.h"
#import "../BinaryLab/PCBoundedFileRead.h"
#import "PCCommandRecord.h"
#import "PCCommandHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Changes/PCDurableFile.h"
#import "../Tools/PCCommandPolicy.h"
#import "../Process/PCProcessLauncher.h"
#import "../Tools/PCRefusalDeclaration.h"
#import "../Stage16/PCIdentityBridge.h"
#include <pthread.h>
#include <unistd.h>
#include <stdlib.h>

@interface PCProcessLauncher (PCCommandCustody)
- (int)ownedProcessGroupState;
@end

/* Retains the existing owner while its exact original group is unresolved. */
static NSMutableDictionary *PCCommandMaterialOwners = nil;

@interface PCCommandRunner (PinHandoffCleanup)
- (void)cancelClaimPinBeforeLaunch:(PCCommandHistoryClaimPin *)pin;
- (void)commandThreadExitedWithPin:(PCCommandHistoryClaimPin *)pin;
- (void)commandThreadExitedBeforePin:(NSString *)identifier uncertain:(BOOL)uncertain;
@end
typedef struct PCCommandThreadCustody { PCCommandRunner *runner; PCCommandHistoryClaimPin *pin; NSString *identifier; long ownerPID; BOOL uncertain; struct PCCommandThreadCustody *previous; } PCCommandThreadCustody;
static pthread_key_t PCCommandCustodyKey;
static pthread_once_t PCCommandCustodyOnce=PTHREAD_ONCE_INIT;
static int PCCommandCustodyKeyStatus=-1;
static void PCCommandCustodyDestroy(void *context)
{
    PCCommandThreadCustody *custody=(PCCommandThreadCustody *)context;
    while (custody!=NULL && custody->ownerPID==(long)getpid()) {
        PCCommandThreadCustody *previous=custody->previous;
        if (custody->pin!=nil) [custody->runner commandThreadExitedWithPin:custody->pin];
        else [custody->runner commandThreadExitedBeforePin:custody->identifier uncertain:custody->uncertain];
        [custody->identifier release]; [custody->pin release]; [custody->runner release]; free(custody); custody=previous;
    }
}
static void PCCommandCustodyInit(void) { PCCommandCustodyKeyStatus=pthread_key_create(&PCCommandCustodyKey,PCCommandCustodyDestroy); }
static BOOL PCCommandCustodyInstall(PCCommandRunner *runner, PCCommandHistoryClaimPin *pin)
{
    PCCommandThreadCustody *custody;
    if (pthread_once(&PCCommandCustodyOnce,PCCommandCustodyInit)!=0 || PCCommandCustodyKeyStatus!=0) return NO;
    custody=(PCCommandThreadCustody *)calloc(1,sizeof(*custody)); if (custody==NULL) return NO;
    @try { custody->runner=[runner retain]; custody->pin=[pin retain]; }
    @catch (id exception) { [custody->pin release]; [custody->runner release]; free(custody); @throw; }
    custody->ownerPID=(long)getpid();
    custody->previous=(PCCommandThreadCustody *)pthread_getspecific(PCCommandCustodyKey);
    if (pthread_setspecific(PCCommandCustodyKey,custody)!=0) { [custody->pin release]; [custody->runner release]; free(custody); return NO; }
    return YES;
}
static BOOL PCCommandCustodyClear(PCCommandRunner *runner, PCCommandHistoryClaimPin *pin)
{
    PCCommandThreadCustody *custody;
    if (PCCommandCustodyKeyStatus!=0) return NO;
    custody=(PCCommandThreadCustody *)pthread_getspecific(PCCommandCustodyKey);
    if (custody==NULL || custody->ownerPID!=(long)getpid() || custody->runner!=runner || custody->pin!=pin || pthread_setspecific(PCCommandCustodyKey,custody->previous)!=0) return NO;
    [custody->identifier release]; [custody->pin release]; [custody->runner release]; free(custody); return YES;
}
static BOOL PCCommandCustodySet(PCCommandRunner *runner, NSString *identifier, PCCommandHistoryClaimPin *pin, BOOL uncertain)
{
    PCCommandThreadCustody *custody;
    NSString *newIdentifier=nil; PCCommandHistoryClaimPin *newPin=nil;
    if (PCCommandCustodyKeyStatus!=0) return NO;
    custody=(PCCommandThreadCustody *)pthread_getspecific(PCCommandCustodyKey);
    if (custody==NULL || custody->ownerPID!=(long)getpid() || custody->runner!=runner || custody->pin!=nil) return NO;
    @try { newIdentifier=[identifier retain]; newPin=[pin retain]; }
    @catch (id exception) { [newIdentifier release]; [newPin release]; @throw; }
    [custody->identifier release]; custody->identifier=newIdentifier;
    custody->pin=newPin; custody->uncertain=uncertain; return YES;
}
typedef struct { PCCommandRunner *runner; PCCommandHistoryClaimPin **pin; BOOL *owned; BOOL *ownerFinished; BOOL *custody; } PCCommandPinHandoff;
static void PCCommandCancelPinHandoff(void *context)
{
    PCCommandPinHandoff *handoff=(PCCommandPinHandoff *)context;
    if (!*handoff->custody || PCCommandCustodyClear(handoff->runner,*handoff->pin)) {
        *handoff->custody=NO;
        [handoff->runner cancelClaimPinBeforeLaunch:*handoff->pin];
    } else [handoff->runner commandThreadExitedWithPin:*handoff->pin];
    if (*handoff->owned) { [*handoff->pin release]; *handoff->pin=nil; *handoff->owned=NO; }
    *handoff->ownerFinished=YES;
}

static const unsigned long PCCommandMaximumPresentedBytes = (1024UL * 1024UL);

/* Read from the start so redaction sees the context preceding a secret. */
static NSData *PCCommandAgentPrefix(NSString *path, BOOL *truncated, NSString **error)
{
    unsigned long long size = 0;
    BOOL limited = NO;
    NSData *data = PCBFRReadData(path, 0ULL, 0ULL, PCCommandMaximumPresentedBytes, YES, &size, &limited, NULL);
    if (truncated != NULL) *truncated = limited;
    if (data == nil) {
        if (error != NULL) *error = @"The captured log could not be read safely.";
        return nil;
    }
    if (limited) {
        const unsigned char *bytes = [data bytes];
        NSUInteger end = [data length];
        while (end > 0 && bytes[end - 1] != '\n') end--;
        if (end == 0) {
            if (error != NULL) *error = @"No complete line fits in the bounded beginning of the captured log.";
            return nil;
        }
        data = [data subdataWithRange:NSMakeRange(0, end)];
    }
    return data;
}

/* The held exact claim pin excludes the normal Runner, recovery and quota
 * writers for this identifier while this owner compares and confirms it. */
static NSDictionary *PCCommandRetainedAuditRead(NSString *root, NSString *identifier)
{
    NSString *path=PCWorkspaceIdentityRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO);
    NSData *data=(path!=nil ? PCBFRReadData(path,0ULL,0ULL,(unsigned long long)NSUIntegerMax,YES,NULL,NULL,NULL) : nil);
    id value=(data!=nil ? [NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}
static NSDictionary *PCCommandRetainedAuditNormalize(NSDictionary *record)
{
    NSData *data=([record isKindOfClass:[NSDictionary class]] ? [NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL] : nil);
    return (data!=nil ? [NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
}
static BOOL PCCommandConfirmRetainedAudit(NSDictionary *predecessor, NSDictionary *candidate, PCCommandHistoryClaimPin *pin, NSString *workspaceRoot)
{
    NSString *identifier=[candidate objectForKey:@"command_identifier"], *root=[PCCommandHistoryStore historyRoot], *path;
    NSDictionary *before=PCCommandRetainedAuditNormalize(predecessor), *after=PCCommandRetainedAuditNormalize(candidate), *current;
    if (![identifier isKindOfClass:[NSString class]] || ![identifier hasPrefix:@"COMMAND-"] ||
        ![[identifier lastPathComponent] isEqual:identifier] || ![[predecessor objectForKey:@"command_identifier"] isEqual:identifier] ||
        ![[candidate objectForKey:@"workspace_root"] isEqual:workspaceRoot] || ![[predecessor objectForKey:@"workspace_root"] isEqual:workspaceRoot] ||
        ![[candidate objectForKey:@"owner_process_incarnation"] isEqual:PCProcessIncarnationToken()] ||
        ![[predecessor objectForKey:@"owner_process_incarnation"] isEqual:PCProcessIncarnationToken()] || before==nil || after==nil ||
        ![PCCommandHistoryStore claimPin:pin validForIdentifier:identifier]) return NO;
    current=PCCommandRetainedAuditRead(root,identifier);
    if ([current isEqual:before]) {
        if (![PCCommandHistoryStore claimPin:pin validForIdentifier:identifier] || ![PCCommandHistoryStore persistRecord:candidate error:NULL]) return NO;
        current=PCCommandRetainedAuditRead(root,identifier);
    }
    path=PCWorkspaceIdentityRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO);
    return ([current isEqual:after] && path!=nil && [PCCommandHistoryStore claimPin:pin validForIdentifier:identifier] &&
        pc_df_sync_file([path fileSystemRepresentation])==0 && pc_df_confirm_parent_directory([path fileSystemRepresentation])==0 &&
        PCWorkspaceIdentityRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO)!=nil &&
        [PCCommandHistoryStore claimPin:pin validForIdentifier:identifier] && [PCCommandRetainedAuditRead(root,identifier) isEqual:after]);
}

@interface PCCommandRunner (Private)
- (NSDictionary *)runExecutable:(NSString *)executable
                      arguments:(NSArray *)arguments
               currentDirectory:(NSString *)currentDirectory
                         origin:(NSString *)origin
                    displayText:(NSString *)displayText
                    applyPolicy:(BOOL)applyPolicy
                   callContext:(NSDictionary *)callContext;
- (void)reconcileRetainedAudits;
- (void)humanCommandThread:(NSDictionary *)context;
- (void)publishStart:(NSDictionary *)record;
- (void)publishFinish:(NSDictionary *)record;
- (void)notifyStartOnMainThread:(NSDictionary *)record;
- (void)notifyFinishOnMainThread:(NSDictionary *)record;
- (NSData *)tailDataAtPath:(NSString *)path maximumBytes:(unsigned long)maximumBytes error:(NSString **)error;
- (NSString *)decodeData:(NSData *)data;
@end

@implementation PCCommandRunner

+ (NSDictionary *)reconcileUnresolvedOwnersForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSArray *owners;
    @synchronized([PCCommandRunner class]) { owners=[[PCCommandMaterialOwners allValues] copy]; }
    for (PCCommandRunner *owner in owners) (void)[owner isRunning];
    [owners release];
    return [PCCommandHistoryStore reconcileInterruptedRecordsForWorkspaceRoot:workspaceRoot];
}

- (void)cancelClaimPinBeforeLaunch:(PCCommandHistoryClaimPin *)pin
{
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) {
        if (_activeClaimPin==pin) { [_activeClaimPin release]; _activeClaimPin=nil; }
        _runReserved=NO;
        [_settlementState release]; _settlementState=[@"SETTLED" retain];
        [_settlementDetail release]; _settlementDetail=[@"COMMAND_CANCELLED_BEFORE_AUDIT" retain];
    }
}

- (void)commandThreadExitedWithPin:(PCCommandHistoryClaimPin *)pin
{
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) {
        if (_activeClaimPin==pin) {
            _runReserved=NO;
            [_settlementState release]; _settlementState=[@"UNKNOWN" retain];
            [_settlementDetail release]; _settlementDetail=[@"COMMAND_THREAD_EXITED_UNCONFIRMED" retain];
        }
    }
}

- (void)commandThreadExitedBeforePin:(NSString *)identifier uncertain:(BOOL)uncertain
{
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) {
        _runReserved=NO;
        if (_prePinOutcomeUncertain) uncertain=YES;
        [_settlementIdentifier release]; _settlementIdentifier=[identifier retain];
        if (uncertain) _prePinOutcomeUncertain=YES;
        [_settlementState release]; _settlementState=[(uncertain ? @"UNKNOWN" : @"SETTLED") retain];
        [_settlementDetail release]; _settlementDetail=[(uncertain ? @"COMMAND_IDENTITY_RESERVATION_UNCONFIRMED" : @"COMMAND_CANCELLED_BEFORE_AUDIT") retain];
    }
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
             taskIdentifier:(NSString *)taskIdentifier
{
    self = [super init];
    if (self) {
        _ownerPID=(long)getpid();
        _workspaceRoot = [[[[workspaceRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath] copy];
        _taskIdentifier = [taskIdentifier copy];
        _activeLauncher = nil;
        _settlementState = [@"SETTLED" copy];
        _unconfirmedFinalAudits=[[NSMutableDictionary alloc] init];
        _unconfirmedInitialAudits=[[NSMutableDictionary alloc] init];
        _unresolvedCommandOutcomes=[[NSMutableDictionary alloc] init];
        _unconfirmedClaimPins=[[NSMutableDictionary alloc] init];
        _cancelRequested = NO;
        _delegate = nil;
    }
    return self;
}

- (void)setDelegate:(id<PCCommandRunnerDelegate>)delegate { if (_ownerPID==(long)getpid()) _delegate = delegate; }

- (void)resetTestExecutionWitness
{
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) { [_testExecutionWitness release]; _testExecutionWitness=nil; }
}
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context
{
    if (_ownerPID!=(long)getpid()) return nil;
    NSString *identifier=nil;
    @synchronized(self) {
        BOOL matches=([context isKindOfClass:[NSDictionary class]] && _testExecutionWitness!=nil);
        if (matches) for (NSString *key in [NSArray arrayWithObjects:@"call_id",@"turn",@"journal_hash",@"lineage_id",nil])
            if ([context objectForKey:key]==nil || ![[_testExecutionWitness objectForKey:key] isEqual:[context objectForKey:key]]) { matches=NO; break; }
        if (matches) identifier=[[_testExecutionWitness objectForKey:@"command_identifier"] retain];
    }
    return [identifier autorelease];
}

- (BOOL)isRunning
{
    if (_ownerPID!=(long)getpid()) return YES;
    BOOL running = NO;
    @synchronized(self) {
        NSDictionary *record=[_unresolvedCommandOutcomes objectForKey:_settlementIdentifier];
        BOOL clean=(_activeLauncher!=nil && [[record objectForKey:@"launched"] boolValue] &&
            [[record objectForKey:@"process_group_residual"] boolValue] &&
            [[record objectForKey:@"wait_status_lost"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"wait_status_lost"] boolValue] &&
            [[record objectForKey:@"termination_failed"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"termination_failed"] boolValue] &&
            [[record objectForKey:@"pipes_abandoned_after_leader_exit"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue] &&
            ![[record objectForKey:@"observer_exception"] boolValue] && [[record objectForKey:@"command_history_persisted"] boolValue] &&
            [[record objectForKey:@"stdout_log_complete"] boolValue] && [[record objectForKey:@"stderr_log_complete"] boolValue] &&
            [[record objectForKey:@"combined_log_complete"] boolValue]);
        /* Incomplete operations (20 Dec 2026): what the run's record says (a lost wait status, abandoned pipes, incomplete
         * logs) is its historical outcome, kept as such; only a process still present holds the runner.  Custody is released
         * once its launcher has finished and its owned group is empty, as SETTLED when the record is clean, otherwise as
         * RELEASED_INCOMPLETE (the outcome stays unknown). */
        BOOL auditOnly=(record==nil && _settlementIdentifier!=nil && _activeLauncher==nil &&   /* finished; only its audit unconfirmed */
            ([_unconfirmedClaimPins objectForKey:_settlementIdentifier]!=nil || [_unconfirmedFinalAudits objectForKey:_settlementIdentifier]!=nil));
        if (!_runReserved && (record!=nil || clean || auditOnly) &&
            (_activeLauncher==nil || (![_activeLauncher isRunning] && [_activeLauncher ownedProcessGroupState]==0))) {
            [[self retain] autorelease];
            [_activeLauncher release]; _activeLauncher=nil;
            [_unresolvedCommandOutcomes removeObjectForKey:_settlementIdentifier];
            [_unconfirmedFinalAudits removeObjectForKey:_settlementIdentifier];
            [_unconfirmedClaimPins removeObjectForKey:_settlementIdentifier];
            if (clean) { [_settlementState release]; _settlementState=[@"SETTLED" copy]; [_settlementDetail release]; _settlementDetail=nil; }
            else { [_settlementState release]; _settlementState=[@"RELEASED_INCOMPLETE" copy]; }
            @synchronized([PCCommandRunner class]) { [PCCommandMaterialOwners removeObjectForKey:_settlementIdentifier]; }
        }
        running = (_runReserved || _activeLauncher != nil);
    }
    return running;
}

- (BOOL)ownerCustodySettled
{
    BOOL settled=NO;
    if (_ownerPID!=(long)getpid()) return NO;
    @synchronized(self) {
        (void)[self isRunning];
        settled=(!_runReserved && _activeLauncher==nil && _activeClaimPin==nil && !_prePinOutcomeUncertain &&
            [_unconfirmedClaimPins count]==0U && [_unresolvedCommandOutcomes count]==0U && ([_settlementState isEqual:@"SETTLED"] || [_settlementState isEqual:@"RELEASED_INCOMPLETE"]));
    }
    return settled;
}

- (void)cancelIncludingPendingRuns
{
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) { _cancelLatched = YES; }
    [self cancel];
}

/* Caller holds the run reservation; no monitor is held during disk I/O. */
- (void)reconcileRetainedAudits
{
    NSDictionary *audits, *initialAudits, *pins;
    @synchronized(self) { audits=[_unconfirmedFinalAudits copy]; initialAudits=[_unconfirmedInitialAudits copy]; pins=[_unconfirmedClaimPins copy]; }
    @try {
        NSMutableDictionary *all=[NSMutableDictionary dictionaryWithDictionary:initialAudits];
        [all addEntriesFromDictionary:audits];
        for (NSString *identifier in all) {
            NSDictionary *entry=[all objectForKey:identifier];
            PCCommandHistoryClaimPin *pin=[pins objectForKey:identifier];
            if (pin==nil || !PCCommandConfirmRetainedAudit([entry objectForKey:@"predecessor"],[entry objectForKey:@"candidate"],pin,_workspaceRoot)) continue;
            @synchronized(self) {
                NSMutableDictionary *source=([audits objectForKey:identifier]==entry ? _unconfirmedFinalAudits : _unconfirmedInitialAudits);
                NSDictionary *unresolved=[_unresolvedCommandOutcomes objectForKey:identifier];
                if ([source objectForKey:identifier]==entry && [_unconfirmedClaimPins objectForKey:identifier]==pin && unresolved!=nil) {
                    NSMutableDictionary *confirmed=[NSMutableDictionary dictionaryWithDictionary:unresolved];
                    [confirmed setObject:[NSNumber numberWithBool:YES] forKey:@"command_history_persisted"];
                    [_unresolvedCommandOutcomes setObject:confirmed forKey:identifier];
                }
                if ([source objectForKey:identifier]==entry && [_unconfirmedClaimPins objectForKey:identifier]==pin &&
                    unresolved==nil && _activeLauncher==nil) {
                    [source removeObjectForKey:identifier];
                    [_unconfirmedClaimPins removeObjectForKey:identifier];
                    if ([_settlementIdentifier isEqual:identifier]) {
                        [_settlementState release]; _settlementState=[@"SETTLED" copy];
                        [_settlementDetail release]; _settlementDetail=nil;
                    }
                }
            }
        }
    } @finally { [audits release]; [initialAudits release]; [pins release]; }
}

- (void)resetStopAfterSettlement
{
    BOOL reserved=NO;
    if (_ownerPID!=(long)getpid()) return;
    @synchronized(self) { (void)[self isRunning]; if (!_runReserved && _activeClaimPin==nil && !_prePinOutcomeUncertain) { _runReserved=YES; reserved=YES; if (_activeLauncher==nil) { _cancelLatched=NO; _cancelRequested=NO; } } }
    if (!reserved) return;
    @try { [self reconcileRetainedAudits]; }
    @finally { @synchronized(self) { _runReserved=NO; } }
}

- (void)cancel
{
    if (_ownerPID!=(long)getpid()) return;
    PCProcessLauncher *launcher = nil;
    @synchronized(self) {
        _cancelRequested = YES;
        launcher = [_activeLauncher retain];
    }
    [launcher cancel];
    [launcher release];
}

- (NSData *)tailDataAtPath:(NSString *)path maximumBytes:(unsigned long)maximumBytes error:(NSString **)error
{
    if (error != NULL) *error = nil;
    unsigned long long length=0ULL;
    NSData *probe=PCBFRReadData(path,0ULL,0ULL,1ULL,YES,&length,NULL,NULL);
    NSData *result=nil;
    if (probe!=nil) {
        unsigned long long start=(length>maximumBytes ? length-maximumBytes : 0ULL);
        unsigned long long readStart=(start>3ULL ? start-3ULL : 0ULL);
        unsigned long long offset=readStart;
        NSMutableData *data=[NSMutableData data];
        BOOL valid=YES;
        while (offset<length) {
            unsigned long long count=length-offset, actualSize=0ULL;
            if (count>16ULL*1024ULL) count=16ULL*1024ULL;
            NSData *chunk=PCBFRReadData(path,offset,count,count,NO,&actualSize,NULL,NULL);
            if (chunk==nil || actualSize!=length) { valid=NO; break; }
            [data appendData:chunk]; offset+=count;
        }
        if (valid) {
            NSUInteger cut=pc_ts_utf8_safe_tail_start([data bytes],[data length],(size_t)(start-readStart));
            result=[data subdataWithRange:NSMakeRange(cut,[data length]-cut)];
        }
    }
    if (result == nil && error != NULL) *error = @"Could not read the captured log for presentation.";
    return result;
}

- (NSString *)decodeData:(NSData *)data
{
    if ([data length] == 0) return @"";
    NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil)
        text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return (text != nil ? text : @"<non-text command output>");
}

- (NSDictionary *)runExecutable:(NSString *)executable
                      arguments:(NSArray *)arguments
               currentDirectory:(NSString *)currentDirectory
                         origin:(NSString *)origin
                    displayText:(NSString *)displayText
                    applyPolicy:(BOOL)applyPolicy
                   callContext:(NSDictionary *)callContext
{
    BOOL staleQueued=NO, busy=NO, threadCustody=NO, custodyUnavailable=NO, reservedHere=NO, ownQueue=NO;
    int admissionCancel;
    if (_ownerPID!=(long)getpid()) return nil;
    if ([executable length] == 0)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"No executable supplied.");

    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&admissionCancel)!=0) return nil;
    @try { @synchronized(self) {
        /* Admission and reservation are one atomic step. */
        id queuedToken=[[[NSThread currentThread] threadDictionary] objectForKey:@"PCCommandRunnerQueuedHumanToken"];
        ownQueue=(_queuedHumanToken!=nil && queuedToken==_queuedHumanToken);
        (void)[self isRunning];
        staleQueued=(queuedToken!=nil && !ownQueue);
        busy=(!ownQueue && (_runReserved || _activeClaimPin!=nil || _prePinOutcomeUncertain || _activeLauncher != nil));
        if (!staleQueued && !busy) {
            if (ownQueue) { [_queuedHumanToken release]; _queuedHumanToken=nil; }
            _runReserved=YES; reservedHere=YES;
            _cancelRequested=(_cancelLatched || (ownQueue && _cancelRequested));
        }
    }
    if (!staleQueued && !busy) {
        if (!ownQueue) [self reconcileRetainedAudits];
        @synchronized(self) {
            if (!ownQueue && ([_unconfirmedClaimPins count]!=0U || [_unresolvedCommandOutcomes count]!=0U)) { _runReserved=NO; reservedHere=NO; busy=YES; }
            else {
                [_settlementState release]; _settlementState=[@"QUEUED_OR_RESERVED" copy];
                [_settlementIdentifier release]; _settlementIdentifier=nil;
                [_settlementDetail release]; _settlementDetail=nil;
            }
        }
        if (!busy) {
            threadCustody=PCCommandCustodyInstall(self,nil);
            if (!threadCustody) { @synchronized(self) { _runReserved=NO; [_settlementState release]; _settlementState=[@"SETTLED" retain]; } custodyUnavailable=YES; }
        }
    }
    } @catch (id exception) {
        PCCommandRunner *lifetime=[self retain];
        @try {
            BOOL cleared=(!threadCustody || PCCommandCustodyClear(self,nil));
            @synchronized(self) {
                if (reservedHere) {
                    _runReserved=NO;
                    [_settlementState release]; _settlementState=[(cleared ? @"SETTLED" : @"UNKNOWN") retain];
                    [_settlementDetail release]; _settlementDetail=[(cleared ? @"COMMAND_ADMISSION_FAILED_NO_EFFECT" : @"COMMAND_CUSTODY_UNCONFIRMED") retain];
                }
                if (!cleared) _prePinOutcomeUncertain=YES;
            }
        } @finally { [lifetime release]; }
        @throw;
    } @finally { (void)pthread_setcancelstate(admissionCancel,NULL); }
    if (admissionCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    /* GCC 4.0: return only after leaving @synchronized. */
    if (staleQueued)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_QUEUE_TOKEN_INVALID", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY, @"The queued command is no longer admitted.");
    if (busy)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_RUNNER_BUSY", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY, @"A command is already running for this workspace.");
    if (custodyUnavailable)
        return PCRefusalHost(@"COMMAND_POLICY",@"COMMAND_CUSTODY_UNAVAILABLE",@"COMMAND_OWNER_SETTLEMENT",[NSDictionary dictionary],@"Command execution could not establish its owner custody.");

    NSString *cwd=nil;
    NSDictionary *initialAuditRecord=nil, *initialCandidate=nil;
    NSMutableDictionary *notLaunched=nil;
    BOOL ownerFinished=NO;
    BOOL launcherInvoked=NO, launcherReturned=NO;
    BOOL processFactsEstablished=NO, processKnown=NO, observerFailed=NO;
    PCCommandHistoryClaimPin *claimPin=nil; NSString *pinIdentifier=nil; BOOL pinAcknowledged=NO, localPinOwned=NO;
    int workCancelOriginal=PTHREAD_CANCEL_DISABLE; BOOL workCancelHeld=NO;
    @try {
    NSString *requestedCwd = ([currentDirectory length] > 0 ? currentDirectory : _workspaceRoot);
    cwd = [[[[requestedCwd stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath] copy];

    if (applyPolicy) {
        PCCommandPolicy *policy = [[[PCCommandPolicy alloc] initWithWorkspaceRoot:_workspaceRoot] autorelease];
        NSDictionary *decision = [policy decisionForExecutable:executable arguments:(arguments != nil ? arguments : [NSArray array]) currentDirectory:cwd];
        if (![[decision objectForKey:@"allowed"] boolValue]) {
            [cwd release]; cwd=nil;
            @synchronized(self) { [_settlementState release]; _settlementState=[@"SETTLED" copy]; }
            ownerFinished=YES;
            /* G5C16 R3 (site-class :122 PROPAGATED): the policy decision is itself the declared refusal (PCCommandPolicy
             * builds it with the declaration constructor); it is re-emitted with its declaration unchanged, keyed
             * policy_code as before, and the decision-only keys dropped. */
            NSMutableDictionary *refused = [NSMutableDictionary dictionaryWithDictionary:decision];
            [refused removeObjectForKey:@"allowed"];
            [refused removeObjectForKey:@"message"];
            [refused setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
            if ([decision objectForKey:@"code"] != nil) [refused setObject:[decision objectForKey:@"code"] forKey:@"policy_code"];
            return refused;
        }
    }

    /* CommandHistory is the authoritative namespace. Reserve the identifier
       before constructing the pre-launch audit record or its log paths. */
    NSString *historyRoot = [PCCommandHistoryStore historyRoot];
    NSString *identifier = nil;
    BOOL mintCustodyOK=YES;
    int mintCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&mintCancel)!=0) {
        @synchronized(self) { _prePinOutcomeUncertain=YES; }
        return PCRefusalHost(@"COMMAND_POLICY",@"COMMAND_IDENTITY_SCOPE_UNAVAILABLE",@"COMMAND_OWNER_SETTLEMENT",[NSDictionary dictionary],@"Command identity reservation could not be entered safely.");
    }
    @try {
        identifier=PCIdentityMintAtRoot(@"COMMAND",historyRoot);
        if (identifier!=nil) { @synchronized(self) { [_settlementIdentifier release]; _settlementIdentifier=[identifier retain]; } }
        mintCustodyOK=PCCommandCustodySet(self,identifier,nil,identifier==nil);
        if (!mintCustodyOK) {
            @synchronized(self) { _prePinOutcomeUncertain=YES; }
        }
    } @catch (id exception) { @synchronized(self) { _prePinOutcomeUncertain=YES; } (void)PCCommandCustodySet(self,nil,nil,YES); @throw; }
      @finally { (void)pthread_setcancelstate(mintCancel,NULL); }
    if (mintCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    if (!mintCustodyOK) {
        @synchronized(self) { [_settlementState release]; _settlementState=[@"UNKNOWN" copy]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_IDENTITY_CUSTODY_UNCONFIRMED" copy]; }
        ownerFinished=YES;
        return PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_IDENTITY_CUSTODY_UNCONFIRMED",@"COMMAND_OWNER_SETTLEMENT",
            (identifier!=nil ? [NSDictionary dictionaryWithObject:identifier forKey:@"command_identifier"] : [NSDictionary dictionary]),
            PC_MUT_UNKNOWN,nil,@"The command identity outcome could not be retained safely.");
    }
    if (identifier == nil) {
        [cwd release]; cwd=nil;
        /* Incomplete operations (20 Dec 2026): nothing was launched; the failed reservation is the recorded outcome and does
         * not hold the runner (a later command reserves a new identifier). */
        @synchronized(self) { [_settlementState release]; _settlementState=[@"RELEASED_INCOMPLETE" copy]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_IDENTITY_RESERVATION_FAILED" copy]; }
        ownerFinished=YES;
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY",
            @"COMMAND_IDENTITY_RESERVATION_FAILED", @"COMMAND_IDENTIFIER_RESERVED",
            [NSDictionary dictionaryWithObjectsAndKeys:@"PRE_LAUNCH_IDENTITY", @"stage", nil],
            PC_MUT_UNKNOWN, nil,
            @"Command execution was refused before launch because its durable audit identifier could not be reserved."),
            [NSDictionary dictionaryWithObjectsAndKeys:@"run_command", @"action",
                [NSNumber numberWithBool:NO], @"launched",
                [NSNumber numberWithBool:NO], @"command_history_persisted", nil]);
    }
    {
        int oldCancel, restoreStatus=0; BOOL adopted=NO;
        PCCommandPinHandoff handoff={self,&claimPin,&localPinOwned,&ownerFinished,&threadCustody};
        if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)==0) {
            pthread_cleanup_push(PCCommandCancelPinHandoff,&handoff);
            @try {
                claimPin=[PCCommandHistoryStore newClaimPinForIdentifier:identifier missing:NULL];
                localPinOwned=(claimPin!=nil);
                if (claimPin!=nil && _unconfirmedClaimPins!=nil) {
                    @synchronized(self) { _activeClaimPin=[claimPin retain]; }
                    if (PCCommandCustodySet(self,identifier,claimPin,NO)) adopted=YES;
                    else { @synchronized(self) { [_activeClaimPin release]; _activeClaimPin=nil; } }
                }
            } @catch (id exception) { PCCommandCancelPinHandoff(&handoff); @throw; }
              @finally { restoreStatus=pthread_setcancelstate(oldCancel,NULL); }
            if (restoreStatus!=0) { PCCommandCancelPinHandoff(&handoff); adopted=NO; }
            if (oldCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
            if (adopted) {
                if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&workCancelOriginal)==0) workCancelHeld=YES;
                else { PCCommandCancelPinHandoff(&handoff); adopted=NO; }
            }
            pthread_cleanup_pop(0);
            if (localPinOwned) { [claimPin release]; localPinOwned=NO; }
            if (!adopted) claimPin=nil;
        }
    }
    if (claimPin==nil || _unconfirmedClaimPins==nil) {
        @synchronized(self) { [_settlementState release]; _settlementState=[@"SETTLED" copy]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_CLAIM_PIN_UNAVAILABLE" copy]; }
        ownerFinished=YES;
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_CLAIM_PIN_UNAVAILABLE",@"COMMAND_IDENTIFIER_RESERVED",
            [NSDictionary dictionaryWithObject:@"PRE_LAUNCH_IDENTITY" forKey:@"stage"],PC_MUT_DECLARED,[NSArray arrayWithObject:identifier],
            @"Command execution was refused before launch because its audit claim could not be held."),
            [NSDictionary dictionaryWithObjectsAndKeys:@"run_command",@"action",[NSNumber numberWithBool:NO],@"launched",
                [NSNumber numberWithBool:NO],@"command_history_persisted",nil]);
    }
    pinIdentifier=[identifier retain];
    if (pinIdentifier==nil) {
        BOOL custodyCleared=(!threadCustody || PCCommandCustodyClear(self,claimPin));
        if (custodyCleared) { threadCustody=NO; @synchronized(self) { [_activeClaimPin release]; _activeClaimPin=nil; } }
        else [self commandThreadExitedWithPin:claimPin];
        claimPin=nil;
        @synchronized(self) { if (custodyCleared) { [_settlementState release]; _settlementState=[@"SETTLED" copy]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_CLAIM_PIN_CUSTODY_UNAVAILABLE" copy]; } }
        ownerFinished=YES;
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_CLAIM_PIN_CUSTODY_UNAVAILABLE",@"COMMAND_IDENTIFIER_RESERVED",
            [NSDictionary dictionaryWithObject:@"PRE_LAUNCH_IDENTITY" forKey:@"stage"],PC_MUT_DECLARED,[NSArray arrayWithObject:identifier],
            @"Command execution was refused before launch because its audit claim custody could not be retained."),
            [NSDictionary dictionaryWithObjectsAndKeys:@"run_command",@"action",[NSNumber numberWithBool:NO],@"launched",
                [NSNumber numberWithBool:NO],@"command_history_persisted",nil]);
    }
    NSString *logRoot = [PCCommandHistoryStore logRoot];
    NSString *stdoutPath = [logRoot stringByAppendingPathComponent:[identifier stringByAppendingString:@".stdout.log"]];
    NSString *stderrPath = [logRoot stringByAppendingPathComponent:[identifier stringByAppendingString:@".stderr.log"]];
    NSString *combinedPath = [logRoot stringByAppendingPathComponent:[identifier stringByAppendingString:@".combined.log"]];

    NSDate *started = [NSDate date];
    NSMutableArray *redactedArguments = [NSMutableArray array];
    NSEnumerator *argumentEnumerator = [(arguments != nil ? arguments : [NSArray array]) objectEnumerator];
    id argumentValue = nil;
    while ((argumentValue = [argumentEnumerator nextObject]) != nil) {
        NSString *argumentText = ([argumentValue isKindOfClass:[NSString class]] ? (NSString *)argumentValue : [argumentValue description]);
        [redactedArguments addObject:[PCCommandRecord redactedString:argumentText]];
    }

    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        identifier, @"command_identifier", _workspaceRoot, @"workspace_root", cwd, @"working_directory",
        (origin != nil ? origin : @"unknown"), @"origin",
        [PCCommandRecord redactedString:(displayText != nil ? displayText : executable)], @"command",
        [PCCommandRecord redactedString:executable], @"executable", redactedArguments, @"arguments",
        started, @"started_at", @"RUNNING", @"state", nil];
    [record setObject:[NSNumber numberWithInt:1] forKey:@"claim_pin_version"];
    if ([_taskIdentifier length] > 0) [record setObject:_taskIdentifier forKey:@"task_identifier"];
    if (([origin isEqual:@"agent-test"] || [origin isEqual:@"agent"]) && [callContext isKindOfClass:[NSDictionary class]] &&
        [[callContext objectForKey:@"call_id"] isKindOfClass:[NSString class]] &&
        [[callContext objectForKey:@"turn"] isKindOfClass:[NSNumber class]] &&
        [[callContext objectForKey:@"journal_hash"] isKindOfClass:[NSString class]] && [[callContext objectForKey:@"journal_hash"] length]==64U &&
        [[callContext objectForKey:@"lineage_id"] isKindOfClass:[NSString class]] && [[callContext objectForKey:@"lineage_id"] length]>0U) {
        [record setObject:[callContext objectForKey:@"call_id"] forKey:@"test_origin_call_id"];
        [record setObject:[callContext objectForKey:@"turn"] forKey:@"test_origin_turn"];
        [record setObject:[callContext objectForKey:@"journal_hash"] forKey:@"test_origin_arguments_sha256"];
        [record setObject:[callContext objectForKey:@"lineage_id"] forKey:@"test_origin_lineage_id"];
    }
    [record setObject:stdoutPath forKey:@"stdout_log_path"];
    [record setObject:stderrPath forKey:@"stderr_log_path"];
    [record setObject:combinedPath forKey:@"combined_log_path"];
    [record setObject:PCProcessIncarnationToken() forKey:@"owner_process_incarnation"];

    /* DURABLE_PRE_LAUNCH_AUDIT: the command's RUNNING audit record
     * is committed before anything executes (the rule launch_product already
     * applies).  If it cannot be committed, the command is not run, so a
     * crash can never leave an execution without a durable trace. */
    initialAuditRecord=[record copy];
    /* Retain a no-launch transition before a writer can throw.  It is removed
     * on successful publication before control can reach the launcher. */
    notLaunched=[NSMutableDictionary dictionaryWithDictionary:initialAuditRecord];
    [notLaunched setObject:@"LAUNCH_FAILED" forKey:@"state"];
    [notLaunched setObject:@"LAUNCH_FAILED" forKey:@"execution_effective_status"];
    [notLaunched setObject:[NSNumber numberWithBool:NO] forKey:@"launched"];
    [notLaunched setObject:[NSNumber numberWithBool:NO] forKey:@"execution_clean"];
    [notLaunched setObject:[NSNumber numberWithBool:YES] forKey:@"command_history_persisted"];
    initialCandidate=[NSDictionary dictionaryWithObjectsAndKeys:initialAuditRecord,@"predecessor",[[notLaunched copy] autorelease],@"candidate",nil];
    @synchronized(self) { [_unconfirmedInitialAudits setObject:initialCandidate forKey:identifier]; }
    NSError *initialHistoryError = nil;
    BOOL initialHistoryPersisted=[PCCommandHistoryStore persistRecord:record error:&initialHistoryError];
    if (initialHistoryPersisted) { @synchronized(self) { [_unconfirmedInitialAudits removeObjectForKey:identifier]; } }
    if (!initialHistoryPersisted) {
        [cwd release]; cwd=nil;
        /* PD-2 exception: the failing fact is Pantheon's own command history store, not the child process or the user's
         * file system, so this site is HOST (COMMAND_HOST_OPERATION_FAILED stays HOST, 2). */
        NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"INITIAL_COMMAND_AUDIT_RECORD", @"stage", identifier, @"command_identifier", nil];
        NSMutableDictionary *extras = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"run_command", @"action", [NSNumber numberWithBool:NO], @"launched",
            [NSNumber numberWithBool:NO], @"command_history_persisted", nil];
        if ([initialHistoryError localizedDescription] != nil) {
            [facts setObject:[initialHistoryError localizedDescription] forKey:@"persistence_error"];
            [extras setObject:[initialHistoryError localizedDescription] forKey:@"command_history_persistence_error"];
        }
        @synchronized(self) { [_settlementState release]; _settlementState=[@"UNKNOWN" copy]; [_settlementDetail release]; _settlementDetail=[@"INITIAL_COMMAND_AUDIT_UNCONFIRMED" copy]; }
        ownerFinished=YES;
        /* G5C16 S5/S6: a failed durable write may have committed the record before failing (rename done, directory sync failed): UNKNOWN. */
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY", @"COMMAND_HOST_OPERATION_FAILED",
            @"COMMAND_AUDIT_RECORD_DURABLE", facts, PC_MUT_UNKNOWN, nil,
            @"The command was not started because its initial durable audit record could not be committed."), extras);
    }
    [self publishStart:record];

    PCProcessLauncher *launcher = [[[PCProcessLauncher alloc] init] autorelease];
    BOOL cancelBeforeLaunch = NO;
    @synchronized(self) {
        [_activeLauncher release];
        _activeLauncher = [launcher retain];
        cancelBeforeLaunch = _cancelRequested;
    }
    if (cancelBeforeLaunch) [launcher cancel];

    if (workCancelHeld) {
        if (pthread_setcancelstate(workCancelOriginal,NULL)!=0)
            return PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_LAUNCH_SCOPE_UNAVAILABLE",@"COMMAND_OWNER_SETTLEMENT",
                [NSDictionary dictionaryWithObject:identifier forKey:@"command_identifier"],PC_MUT_UNKNOWN,nil,
                @"The command could not enter its launch scope safely.");
        workCancelHeld=NO;
        if (workCancelOriginal==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    }
    launcherInvoked=YES;
    NSDictionary *processResult = [launcher runExecutable:executable
                                                 arguments:(arguments != nil ? arguments : [NSArray array])
                                          currentDirectory:cwd
                                             stdoutLogPath:stdoutPath
                                             stderrLogPath:stderrPath
                                           combinedLogPath:combinedPath
                                                   options:[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES]
                                                                                        forKey:@"command_observer_exception_settlement"]];
    launcherReturned=YES;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&workCancelOriginal)!=0)
        return PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_FINALIZATION_UNAVAILABLE",@"COMMAND_OWNER_SETTLEMENT",
            [NSDictionary dictionaryWithObject:identifier forKey:@"command_identifier"],PC_MUT_UNKNOWN,nil,
            @"The command outcome could not be safely finalized.");
    workCancelHeld=YES;

    NSDate *ended = [NSDate date];
    BOOL cancelled = [[processResult objectForKey:@"cancelled"] boolValue];
    int status = [[processResult objectForKey:@"exit_status"] intValue];
    NSString *launchError = [processResult objectForKey:@"launch_error"];
    /* LAUNCH_TRUTH / TERMINATION_TRUTH: carry the launcher's
     * truth instead of rebuilding an outcome from exit_status alone. */
    BOOL launched = [[processResult objectForKey:@"launched"] boolValue];
    BOOL processMaterial=(launched || ([[processResult objectForKey:@"pid"] intValue]>1 &&
        ![[processResult objectForKey:@"exec_failed"] boolValue]));
    BOOL waitStatusLost = [[processResult objectForKey:@"wait_status_lost"] boolValue];

    @synchronized(self) {
        if (_cancelRequested) cancelled = YES;
        if (_activeLauncher == launcher && (!processMaterial ||
            (!waitStatusLost && ![[processResult objectForKey:@"termination_failed"] boolValue] &&
             [[processResult objectForKey:@"process_tree_terminated"] boolValue]))) { [_activeLauncher release]; _activeLauncher = nil; }
        _cancelRequested = NO;
        [_settlementState release]; _settlementState=[@"SETTLING" copy];
    }

    NSString *stdoutError=nil, *stderrError=nil;
    BOOL agentPreview = ([origin isEqual:@"agent"] || [origin isEqual:@"agent-test"]);
    BOOL stdoutLimited = NO, stderrLimited = NO;
    NSData *stdoutData = (agentPreview ? PCCommandAgentPrefix(stdoutPath, &stdoutLimited, &stdoutError) : [self tailDataAtPath:stdoutPath maximumBytes:PCCommandMaximumPresentedBytes error:&stdoutError]);
    NSData *stderrData = (agentPreview ? PCCommandAgentPrefix(stderrPath, &stderrLimited, &stderrError) : [self tailDataAtPath:stderrPath maximumBytes:PCCommandMaximumPresentedBytes error:&stderrError]);
    BOOL stdoutTruncated = (stdoutLimited || (stdoutData != nil && [[processResult objectForKey:@"stdout_bytes"] unsignedLongLongValue] > [stdoutData length]));
    BOOL stderrTruncated = (stderrLimited || (stderrData != nil && [[processResult objectForKey:@"stderr_bytes"] unsignedLongLongValue] > [stderrData length]));
    NSString *stdoutText = (stdoutData != nil ? [PCCommandRecord redactedString:[self decodeData:stdoutData]] : @"<stdout presentation unavailable>");
    NSString *stderrText = (stderrData != nil ? [PCCommandRecord redactedString:[self decodeData:stderrData]] : @"<stderr presentation unavailable>");
    if (agentPreview && stdoutData != nil && stdoutTruncated) stdoutText = [@"[Beginning of output; redacted preview truncated]\n" stringByAppendingString:stdoutText];
    if (agentPreview && stderrData != nil && stderrTruncated) stderrText = [@"[Beginning of output; redacted preview truncated]\n" stringByAppendingString:stderrText];
    [record setObject:[NSNumber numberWithBool:(stdoutData != nil)] forKey:@"stdout_presentation_available"];
    [record setObject:[NSNumber numberWithBool:(stderrData != nil)] forKey:@"stderr_presentation_available"];
    if (stdoutData != nil) [record setObject:[NSNumber numberWithUnsignedLong:[stdoutData length]] forKey:@"stdout_presented_bytes"];
    if (stderrData != nil) [record setObject:[NSNumber numberWithUnsignedLong:[stderrData length]] forKey:@"stderr_presented_bytes"];
    if (stdoutError != nil) [record setObject:stdoutError forKey:@"stdout_presentation_error"];
    if (stderrError != nil) [record setObject:stderrError forKey:@"stderr_presentation_error"];
    if ([launchError length] > 0)
        stderrText = [NSString stringWithFormat:@"%@\n%@", launchError, stderrText];

    [record setObject:ended forKey:@"ended_at"];
    [record setObject:[NSNumber numberWithDouble:[ended timeIntervalSinceDate:started]] forKey:@"duration_seconds"];
    [record setObject:[NSNumber numberWithInt:status] forKey:@"exit_status"];
    [record setObject:stdoutPath forKey:@"stdout_log_path"];
    [record setObject:stderrPath forKey:@"stderr_log_path"];
    [record setObject:combinedPath forKey:@"combined_log_path"];
    [record setObject:[NSNumber numberWithBool:cancelled] forKey:@"cancelled"];
    [record setObject:[NSNumber numberWithBool:launched] forKey:@"launched"];
    [record setObject:[NSNumber numberWithBool:waitStatusLost] forKey:@"wait_status_lost"];
    NSArray *truthKeys = [NSArray arrayWithObjects:@"pid", @"signal", @"exec_failed", @"exec_errno",
        @"exec_failure_stage", @"wait_status_error", @"process_group_residual", @"process_tree_terminated",
        @"pipes_abandoned_after_leader_exit", @"timed_out", @"output_limit_exceeded", @"termination_failed",
        @"resource_limit_setup_failed", @"pipe_holder_outside_process_group", @"observer_exception", nil];   /* Rev5 (Haiku F6-009): the launcher's bound facts are part of the record */
    NSEnumerator *truthEnumerator = [truthKeys objectEnumerator];
    NSString *truthKey = nil;
    while ((truthKey = [truthEnumerator nextObject]) != nil) {
        id value = [processResult objectForKey:truthKey];
        if (value != nil) [record setObject:value forKey:truthKey];
    }
    if (launchError != nil) [record setObject:launchError forKey:@"launch_error"];
    NSString *finalState = nil;
    if ([[processResult objectForKey:@"observer_exception"] boolValue] || waitStatusLost ||
        (processMaterial && ![[processResult objectForKey:@"process_tree_terminated"] boolValue])) finalState = @"OUTCOME_UNKNOWN";
    else if ([[processResult objectForKey:@"termination_failed"] boolValue]) finalState = @"OUTCOME_UNKNOWN";   /* a Stop the child survived is not CANCELLED: the process may still be alive (`cancelled` stays true) */
    else if (cancelled) finalState = @"CANCELLED";
    else if (!launched || launchError != nil) finalState = @"LAUNCH_FAILED";
    else if (waitStatusLost) finalState = @"OUTCOME_UNKNOWN";
    /* Rev5 (Haiku F6-009): a host-bounded stop is its own outcome; a child that exits 0 after SIGTERM is not PASSED. */
    else if ([[processResult objectForKey:@"timed_out"] boolValue]) finalState = @"TIMED_OUT";
    else if ([[processResult objectForKey:@"output_limit_exceeded"] boolValue]) finalState = @"OUTPUT_LIMIT_EXCEEDED";
    else finalState = (status == 0 ? @"PASSED" : @"FAILED");
    [record setObject:finalState forKey:@"state"];
    if (stdoutData != nil || stdoutLimited) [record setObject:[NSNumber numberWithBool:stdoutTruncated] forKey:@"stdout_presentation_truncated"];
    if (stderrData != nil || stderrLimited) [record setObject:[NSNumber numberWithBool:stderrTruncated] forKey:@"stderr_presentation_truncated"];

    id stdoutCompleteValue = [processResult objectForKey:@"stdout_log_complete"];
    id stderrCompleteValue = [processResult objectForKey:@"stderr_log_complete"];
    id combinedCompleteValue = [processResult objectForKey:@"combined_log_complete"];
    BOOL stdoutLogComplete = ([stdoutCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)stdoutCompleteValue boolValue]);
    BOOL stderrLogComplete = ([stderrCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)stderrCompleteValue boolValue]);
    BOOL combinedLogComplete = ([combinedCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)combinedCompleteValue boolValue]);
    BOOL completeRawLogsRetained =
        (stdoutLogComplete && stderrLogComplete && combinedLogComplete);

    [record setObject:[NSNumber numberWithBool:stdoutLogComplete] forKey:@"stdout_log_complete"];
    [record setObject:[NSNumber numberWithBool:stderrLogComplete] forKey:@"stderr_log_complete"];
    [record setObject:[NSNumber numberWithBool:combinedLogComplete] forKey:@"combined_log_complete"];
    [record setObject:[NSNumber numberWithBool:completeRawLogsRetained] forKey:@"complete_raw_logs_retained"];
    NSString *effective = nil;
    {   /* RC585 Rev5 R3 (REV5-PROC-01): one unambiguous status beside the legacy `state` (PASSED = leader exit 0 only, unchanged for
         * compatibility).  execution_effective_status separates leader outcome, process-tree completion and evidence capture. */
        BOOL residual = [[processResult objectForKey:@"process_group_residual"] boolValue];
        BOOL abandoned = [[processResult objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue];
        id treeFact = [processResult objectForKey:@"process_tree_terminated"];
        /* B6-005: a pipe holder outside the group (setsid) is not a finished tree, so the launcher's tree fact is used. */
        BOOL treeTerminated = ([treeFact isKindOfClass:[NSNumber class]] ? [(NSNumber *)treeFact boolValue] : !residual);
        BOOL captureWhole = (completeRawLogsRetained && !abandoned);
        if ([finalState isEqualToString:@"PASSED"] || [finalState isEqualToString:@"FAILED"]) {
            NSString *lead = ([finalState isEqualToString:@"PASSED"] ? @"LEADER_EXITED_ZERO" : @"LEADER_FAILED");
            if ([[processResult objectForKey:@"signal"] intValue] != 0) effective = @"LEADER_SIGNALLED";   /* same precedence as Binary Lab */
            else if (residual) effective = [lead stringByAppendingString:@"_WITH_RESIDUAL_PROCESSES"];
            else if (!captureWhole) effective = [lead stringByAppendingString:@"_CAPTURE_INCOMPLETE"];
            else effective = ([finalState isEqualToString:@"PASSED"] ? @"COMPLETED_CLEAN" : @"COMPLETED_NONZERO");
        } else effective = finalState;
        [record setObject:effective forKey:@"execution_effective_status"];
        [record setObject:[NSNumber numberWithBool:treeTerminated] forKey:@"process_tree_complete"];
        [record setObject:[NSNumber numberWithBool:captureWhole] forKey:@"evidence_capture_complete"];
        [record setObject:[NSNumber numberWithBool:[effective isEqualToString:@"COMPLETED_CLEAN"]] forKey:@"execution_clean"];
    }
    [record setObject:[NSNumber numberWithBool:YES] forKey:@"command_history_persisted"];
    processKnown=(!processMaterial || (!waitStatusLost && ![[processResult objectForKey:@"termination_failed"] boolValue] &&
        [[processResult objectForKey:@"process_tree_terminated"] isKindOfClass:[NSNumber class]] && [[processResult objectForKey:@"process_tree_terminated"] boolValue]));
    observerFailed=[[processResult objectForKey:@"observer_exception"] boolValue];
    processFactsEstablished=YES;

    /* Retain the exact owner candidate before publication: a write may throw
     * or report failure after rename. Later commands must not erase it. */
    NSDictionary *auditCandidate=[NSDictionary dictionaryWithObjectsAndKeys:
        initialAuditRecord, @"predecessor", [[record copy] autorelease], @"candidate", nil];
    @synchronized(self) { [_unconfirmedFinalAudits setObject:auditCandidate forKey:identifier]; }
    NSError *historyError = nil;
    BOOL historyPersisted = [PCCommandHistoryStore persistRecord:record error:&historyError];
    if (historyPersisted && ![PCCommandHistoryStore claimPin:claimPin validForIdentifier:identifier]) historyPersisted=NO;
    if (historyPersisted) { @synchronized(self) { [_unconfirmedFinalAudits removeObjectForKey:identifier]; } }
    if (!historyPersisted) {
        [record setObject:[NSNumber numberWithBool:NO] forKey:@"command_history_persisted"];
        if ([historyError localizedDescription] != nil)
            [record setObject:[historyError localizedDescription]
                       forKey:@"command_history_persistence_error"];
    }
    [record setObject:[NSNumber numberWithBool:(completeRawLogsRetained && historyPersisted)]
               forKey:@"evidence_retention_complete"];
    if (historyPersisted && ([origin isEqual:@"agent-test"] || [origin isEqual:@"agent"]) && [record objectForKey:@"test_origin_lineage_id"]!=nil) {
        NSDictionary *witness=[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"command_identifier",
            [record objectForKey:@"test_origin_call_id"],@"call_id",[record objectForKey:@"test_origin_turn"],@"turn",
            [record objectForKey:@"test_origin_arguments_sha256"],@"journal_hash",[record objectForKey:@"test_origin_lineage_id"],@"lineage_id",nil];
        @synchronized(self) { [_testExecutionWitness release]; _testExecutionWitness=[witness copy]; }
    }

    BOOL settled=(historyPersisted && processKnown && !observerFailed);
    @synchronized(self) {
        if (!processKnown || [[processResult objectForKey:@"observer_exception"] boolValue]) {
            [_unresolvedCommandOutcomes setObject:[[record copy] autorelease] forKey:identifier];
            if (_activeLauncher!=nil) @synchronized([PCCommandRunner class]) {
                if (PCCommandMaterialOwners==nil) PCCommandMaterialOwners=[[NSMutableDictionary alloc] init];
                [PCCommandMaterialOwners setObject:self forKey:identifier];
            }
        }
        [_settlementState release]; _settlementState=[(settled ? @"SETTLED" : @"UNKNOWN") copy];
        NSString *detail=nil;
        if (!processKnown && !historyPersisted) detail=@"COMMAND_PROCESS_AND_FINAL_AUDIT_UNPROVEN";
        else if (!processKnown) detail=@"COMMAND_PROCESS_SETTLEMENT_UNPROVEN";
        else if (!historyPersisted) detail=@"COMMAND_FINAL_AUDIT_UNCONFIRMED";
        else if ([[processResult objectForKey:@"observer_exception"] boolValue]) detail=@"COMMAND_CAPTURE_OBSERVER_FAILED";
        [_settlementDetail release]; _settlementDetail=[detail copy];
    }
    pinAcknowledged=settled;
    ownerFinished=YES;
    [cwd release]; cwd=nil;
    [self publishFinish:record];

    /* RC585 Rev5 (Haiku K2 / B6-002, F2-003; REV5-PROC-01): `ok` is the outcome, not the launch.  It is true only for a run that
     * completed clean (leader exit 0, process tree finished, both logs whole, not cancelled).  `launched` keeps the old fact for the
     * callers that need it.  Before this, exit 3, a Stop, a residual process or a lost log all read ok=1, and the task audit and the
     * compaction memory then recorded the run as SUCCESS. */
    NSMutableDictionary *returnValue = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:(launchError == nil && launched && !cancelled && [effective isEqualToString:@"COMPLETED_CLEAN"])], @"ok",
        [NSNumber numberWithBool:(launchError == nil && launched)], @"launched",
        (effective != nil ? effective : @"NOT_LAUNCHED"), @"execution_effective_status",
        @"run_command", @"action",
        [NSNumber numberWithBool:cancelled], @"cancelled",
        [NSDictionary dictionaryWithDictionary:record], @"result", stdoutText, @"stdout", stderrText, @"stderr",
        [NSNumber numberWithInt:status], @"status",
        [NSNumber numberWithBool:historyPersisted], @"command_history_persisted",
        [NSNumber numberWithBool:completeRawLogsRetained], @"complete_raw_logs_retained",
        [NSNumber numberWithBool:(completeRawLogsRetained && historyPersisted)], @"evidence_retention_complete",
        nil];
    NSArray *presentationKeys=[NSArray arrayWithObjects:@"stdout_presentation_available", @"stderr_presentation_available", @"stdout_presentation_error", @"stderr_presentation_error", @"stdout_presented_bytes", @"stderr_presented_bytes", @"stdout_presentation_truncated", @"stderr_presentation_truncated", nil];
    for (NSString *key in presentationKeys) {
        id value=[record objectForKey:key];
        if (value != nil) [returnValue setObject:value forKey:key];
    }
    if (!historyPersisted && [historyError localizedDescription] != nil)
        [returnValue setObject:[historyError localizedDescription]
                       forKey:@"evidence_retention_error"];
    if (!historyPersisted) {
        /* The final write can fail after committing; neither its durability nor
         * the effects of the launched command can be inferred from that error. */
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY", @"COMMAND_HOST_OPERATION_FAILED",
            @"COMMAND_AUDIT_RECORD_DURABLE", [NSDictionary dictionaryWithObjectsAndKeys:
                @"FINAL_COMMAND_AUDIT_RECORD", @"stage", identifier, @"command_identifier", nil],
            PC_MUT_UNKNOWN, nil, @"The command's final durable audit record could not be confirmed."), returnValue);
    }
    if ([origin isEqual:@"agent"] && processMaterial && !processKnown) {
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_PROCESS_SETTLEMENT_UNCONFIRMED",
            @"COMMAND_PROCESS_SETTLED",[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"command_identifier",
                [NSNumber numberWithBool:waitStatusLost],@"wait_status_lost",
                [NSNumber numberWithBool:[[processResult objectForKey:@"termination_failed"] boolValue]],@"termination_failed",
                ([processResult objectForKey:@"process_tree_terminated"] ?: [NSNull null]),@"process_tree_terminated",
                /* Step 1 (20-12): the launcher facts that decide whether late settlement can ever succeed, so the diagnostic shows
                 * why the command stays held (a residual group, capture pipes abandoned after the leader exited, incomplete logs). */
                ([processResult objectForKey:@"process_group_residual"] ?: [NSNull null]),@"process_group_residual",
                ([processResult objectForKey:@"pipes_abandoned_after_leader_exit"] ?: [NSNull null]),@"pipes_abandoned_after_leader_exit",
                ([processResult objectForKey:@"stdout_log_complete"] ?: [NSNull null]),@"stdout_log_complete",
                ([processResult objectForKey:@"stderr_log_complete"] ?: [NSNull null]),@"stderr_log_complete",
                ([processResult objectForKey:@"combined_log_complete"] ?: [NSNull null]),@"combined_log_complete",nil],
            PC_MUT_UNKNOWN,nil,@"The launched command's process settlement could not be established."),returnValue);
    }
    if ([origin isEqual:@"agent"] && launched && processKnown && !completeRawLogsRetained &&
        ![[processResult objectForKey:@"timed_out"] boolValue] && ![[processResult objectForKey:@"output_limit_exceeded"] boolValue]) {
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_OUTPUT_CAPTURE_INCOMPLETE",
            @"COMMAND_OUTPUT_CAPTURE_COMPLETE",[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"command_identifier",
                [NSNumber numberWithBool:stdoutLogComplete],@"stdout_log_complete",[NSNumber numberWithBool:stderrLogComplete],@"stderr_log_complete",
                [NSNumber numberWithBool:combinedLogComplete],@"combined_log_complete",nil],
            PC_MUT_UNKNOWN,nil,@"The launched command's output could not be completely captured."),returnValue);
    }
    if ([origin isEqual:@"agent"] && cancelled && launched && launchError==nil && settled && completeRawLogsRetained &&
        ![[processResult objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue] &&
        ![[processResult objectForKey:@"timed_out"] boolValue] && ![[processResult objectForKey:@"output_limit_exceeded"] boolValue] &&
        ![[processResult objectForKey:@"resource_limit_setup_failed"] boolValue]) {
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(PCRefusalDeclared(@"TASK_AUTHORITY",@"USER_PAUSE_REQUESTED",PC_PROV_ENVIRONMENT,
            PC_DISP_CAPABILITY_ADMISSIBILITY,[NSArray arrayWithObject:identifier],@"The user stopped the running command."),returnValue);
    }
    if (cancelled && !launched) {
        /* LT (B6-015): the user's Stop arrived before the process started.  Not a launch failure of the environment: the same
         * TASK_AUTHORITY / USER_PAUSE_REQUESTED declaration the build and test paths use for a cancellation (registry refusing set "*"). */
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(
            PCRefusalDeclared(@"TASK_AUTHORITY", @"USER_PAUSE_REQUESTED", PC_PROV_ENVIRONMENT, PC_DISP_CAPABILITY_ADMISSIBILITY,
                              [NSArray arrayWithObject:identifier],
                              @"USER_PAUSE_REQUESTED: the user's Stop arrived before the command started; it was not started."),
            returnValue);
    }
    if (launchError != nil || !launched) {
        /* PD-2: the child process could not be launched (ENVIRONMENT, 3).  A.3: the command's audit record was
         * committed before the launch and finalised after it: DECLARED with that record. */
        [returnValue removeObjectForKey:@"ok"];
        return PCRefusalWithExtras(
            PCRefusalDeclared(@"COMMAND_POLICY", @"COMMAND_LAUNCH_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC,
                              [NSArray arrayWithObject:identifier],
                              (launchError != nil ? launchError : @"The command could not be launched.")),
            returnValue);
    }
    return returnValue;
    } @finally {
      int finalCancelState;
      BOOL cancellationDisabled=(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&finalCancelState)==0);
      PCCommandRunner *lifetime=[self retain];
      @try {
        if (claimPin==nil && threadCustody) {
            if (PCCommandCustodyClear(self,nil)) threadCustody=NO;
            else { @synchronized(self) { _prePinOutcomeUncertain=YES; [_settlementState release]; _settlementState=[@"UNKNOWN" retain]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_CUSTODY_UNCONFIRMED" retain]; } }
        }
        if (claimPin!=nil) {
            BOOL transferred=pinAcknowledged;
            @try {
                if (!pinAcknowledged && pinIdentifier!=nil) {
                    @synchronized(self) { [_unconfirmedClaimPins setObject:claimPin forKey:pinIdentifier]; }
                    transferred=YES;
                }
            } @catch (id exception) {
                @synchronized(self) { [_settlementState release]; _settlementState=[@"UNKNOWN" copy]; [_settlementDetail release]; _settlementDetail=[@"COMMAND_CLAIM_CUSTODY_UNCONFIRMED" copy]; }
            } @finally {
                if (threadCustody && !PCCommandCustodyClear(self,claimPin)) {
                    transferred=NO; [self commandThreadExitedWithPin:claimPin];
                } else threadCustody=NO;
                if (transferred) { @synchronized(self) { if (_activeClaimPin==claimPin) { [_activeClaimPin release]; _activeClaimPin=nil; } } }
            }
        }
        [pinIdentifier release];
        [cwd release];
        [initialAuditRecord release];
        @synchronized(self) {
            if (!ownerFinished) {
                [_settlementState release]; _settlementState=[@"UNKNOWN" copy];
                [_settlementDetail release]; _settlementDetail=[(!launcherInvoked ? @"COMMAND_PRELAUNCH_EXCEPTION" : (launcherReturned ? @"COMMAND_FINALIZATION_EXCEPTION" : @"COMMAND_LAUNCHER_EXCEPTION")) copy];
                if (launcherInvoked && (!launcherReturned || !processFactsEstablished || !processKnown || observerFailed) && _settlementIdentifier!=nil) {
                    [_unresolvedCommandOutcomes setObject:[NSDictionary dictionaryWithObject:_settlementDetail forKey:@"detail"] forKey:_settlementIdentifier];
                    if (_activeLauncher!=nil) @synchronized([PCCommandRunner class]) {
                        if (PCCommandMaterialOwners==nil) PCCommandMaterialOwners=[[NSMutableDictionary alloc] init];
                        [PCCommandMaterialOwners setObject:self forKey:_settlementIdentifier];
                    }
                }
            }
            if (_activeLauncher==nil || ![_activeLauncher isRunning]) _runReserved=NO;
        }
      } @finally {
          [lifetime release];
          if (cancellationDisabled) { (void)pthread_setcancelstate(finalCancelState,NULL); if (finalCancelState==PTHREAD_CANCEL_ENABLE) pthread_testcancel(); }
          if (workCancelHeld) { (void)pthread_setcancelstate(workCancelOriginal,NULL); if (workCancelOriginal==PTHREAD_CANCEL_ENABLE) pthread_testcancel(); }
      }
    }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return nil;
}

- (NSDictionary *)runAgentExecutable:(NSString *)executable arguments:(NSArray *)arguments currentDirectory:(NSString *)currentDirectory
{
    return [self runAgentExecutable:executable arguments:arguments currentDirectory:currentDirectory callContext:nil];
}

- (NSDictionary *)runAgentExecutable:(NSString *)executable arguments:(NSArray *)arguments currentDirectory:(NSString *)currentDirectory callContext:(NSDictionary *)callContext
{
    if (_ownerPID!=(long)getpid()) return nil;
    NSMutableArray *parts = [NSMutableArray arrayWithObject:(executable != nil ? executable : @"")];
    if (arguments != nil) [parts addObjectsFromArray:arguments];
    return [self runExecutable:executable arguments:arguments currentDirectory:currentDirectory origin:@"agent" displayText:[parts componentsJoinedByString:@" "] applyPolicy:YES callContext:callContext];
}

- (NSDictionary *)runContainedAgentExecutable:(NSString *)executable arguments:(NSArray *)arguments
                             currentDirectory:(NSString *)currentDirectory displayText:(NSString *)displayText
                                  callContext:(NSDictionary *)callContext
{
    if (_ownerPID!=(long)getpid()) return nil;
    return [self runExecutable:executable arguments:arguments currentDirectory:currentDirectory origin:@"agent"
                   displayText:(displayText != nil ? displayText : executable) applyPolicy:NO callContext:callContext];
}

- (NSDictionary *)runProjectTestExecutable:(NSString *)executable arguments:(NSArray *)arguments currentDirectory:(NSString *)currentDirectory
{
    if (_ownerPID!=(long)getpid()) return nil;
    return [self runProjectTestExecutable:executable arguments:arguments currentDirectory:currentDirectory callContext:nil];
}
- (NSDictionary *)runProjectTestExecutable:(NSString *)executable arguments:(NSArray *)arguments currentDirectory:(NSString *)currentDirectory callContext:(NSDictionary *)callContext
{
    if (_ownerPID!=(long)getpid()) return nil;
    NSMutableArray *parts = [NSMutableArray arrayWithObject:(executable != nil ? executable : @"")];
    if (arguments != nil) [parts addObjectsFromArray:arguments];
    return [self runExecutable:executable arguments:arguments currentDirectory:currentDirectory origin:@"agent-test" displayText:[parts componentsJoinedByString:@" "] applyPolicy:NO callContext:callContext];
}

- (void)runHumanShellCommand:(NSString *)command currentDirectory:(NSString *)currentDirectory
{
    if (_ownerPID!=(long)getpid()) return;
    if ([command length] == 0) return;
    NSObject *token=[[[NSObject alloc] init] autorelease];
    NSCondition *enqueueCondition=[[[NSCondition alloc] init] autorelease];
    NSMutableDictionary *context=[NSMutableDictionary dictionaryWithObjectsAndKeys:command, @"command", (currentDirectory != nil ? currentDirectory : _workspaceRoot), @"cwd", token, @"queue_token", enqueueCondition, @"enqueue_condition", nil];
    BOOL admitted=NO, reserved=NO;
    @synchronized(self) {
        (void)[self isRunning];
        if (!_runReserved && _activeLauncher==nil && _activeClaimPin==nil && !_prePinOutcomeUncertain) { _runReserved=YES; reserved=YES; }
    }
    if (reserved) {
        BOOL reconciled=NO;
        @try { [self reconcileRetainedAudits]; reconciled=YES; }
        @finally {
            @synchronized(self) {
                _runReserved=NO;
                if (reconciled && [self ownerCustodySettled]) {
                    _runReserved=YES; _cancelRequested=_cancelLatched;
                    [_queuedHumanToken release]; _queuedHumanToken=[token retain];
                    [_settlementState release]; _settlementState=[@"QUEUED_OR_RESERVED" copy];
                    [_settlementIdentifier release]; _settlementIdentifier=nil;
                    [_settlementDetail release]; _settlementDetail=nil;
                    admitted=YES;
                }
            }
        }
    }
    if (!admitted) return;
    @try {
        [NSThread detachNewThreadSelector:@selector(humanCommandThread:) toTarget:self withObject:context];
        [enqueueCondition lock]; [context setObject:@"CONFIRMED" forKey:@"enqueue_state"]; [enqueueCondition broadcast]; [enqueueCondition unlock];
    }
    @catch (NSException *exception) {
        @synchronized(self) {
            if (_queuedHumanToken==token) {
                [_queuedHumanToken release]; _queuedHumanToken=nil; _runReserved=NO;
                [_settlementState release]; _settlementState=[@"SETTLED" copy];
            }
        }
        [enqueueCondition lock]; [context setObject:@"REJECTED" forKey:@"enqueue_state"]; [enqueueCondition broadcast]; [enqueueCondition unlock];
        @throw;
    }
}

- (void)humanCommandThread:(NSDictionary *)context
{
    BOOL confirmed, owned=NO;
    if (_ownerPID!=(long)getpid()) return;
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSCondition *enqueueCondition=[context objectForKey:@"enqueue_condition"];
    [enqueueCondition lock];
    while ([context objectForKey:@"enqueue_state"]==nil) [enqueueCondition wait];
    confirmed=[[context objectForKey:@"enqueue_state"] isEqual:@"CONFIRMED"];
    [enqueueCondition unlock];
    @synchronized(self) { owned=(_queuedHumanToken!=nil && _queuedHumanToken==[context objectForKey:@"queue_token"]); }
    if (!confirmed) { [pool drain]; return; }
    [[[NSThread currentThread] threadDictionary] setObject:[context objectForKey:@"queue_token"] forKey:@"PCCommandRunnerQueuedHumanToken"];
    NSDictionary *outcome=nil;
    @try {
        outcome=[self runExecutable:@"/bin/sh" arguments:[NSArray arrayWithObjects:@"-lc", [context objectForKey:@"command"], nil]
           currentDirectory:[context objectForKey:@"cwd"] origin:@"human" displayText:[context objectForKey:@"command"] applyPolicy:NO callContext:nil];
    } @finally {
        [[[NSThread currentThread] threadDictionary] removeObjectForKey:@"PCCommandRunnerQueuedHumanToken"];
    }
    /* Only the confirmed queued owner's own prelaunch refusal is presented.
     * Busy and invalid-token results belong to another admission. */
    {
        id code=[outcome objectForKey:@"code"], launched=[outcome objectForKey:@"launched"];
        if (owned && [outcome objectForKey:@"result"]==nil && [code isKindOfClass:[NSString class]] &&
            ![code isEqual:@"COMMAND_RUNNER_BUSY"] && ![code isEqual:@"COMMAND_QUEUE_TOKEN_INVALID"] &&
            !([launched isKindOfClass:[NSNumber class]] && [launched boolValue])) {
            NSString *shown=[PCCommandRecord redactedString:[context objectForKey:@"command"]];
            id why=[outcome objectForKey:@"message"];
            NSMutableDictionary *finish;
            if (![why isKindOfClass:[NSString class]] || [why length]==0U) why=[outcome objectForKey:@"error"];
            if (![why isKindOfClass:[NSString class]] || [why length]==0U) why=code;
            finish=[NSMutableDictionary dictionaryWithObjectsAndKeys:(shown!=nil ? shown : @""),@"command",@"human",@"origin",@"NOT_STARTED",@"state",why,@"not_started_message",code,@"code",nil];
            for (NSString *key in [NSArray arrayWithObjects:@"launched",@"command_history_persisted",@"command_history_persistence_error",@"evidence_retention_complete",nil])
                if ([outcome objectForKey:key]!=nil) [finish setObject:[outcome objectForKey:key] forKey:key];
            [self publishFinish:finish];
        }
    }
    [pool drain];
}

- (void)publishStart:(NSDictionary *)record { [self performSelectorOnMainThread:@selector(notifyStartOnMainThread:) withObject:record waitUntilDone:NO]; }
- (void)publishFinish:(NSDictionary *)record { [self performSelectorOnMainThread:@selector(notifyFinishOnMainThread:) withObject:record waitUntilDone:NO]; }
- (void)notifyStartOnMainThread:(NSDictionary *)record { if (_delegate != nil && [_delegate respondsToSelector:@selector(commandRunnerDidStart:record:)]) [_delegate commandRunnerDidStart:self record:record]; }
- (void)notifyFinishOnMainThread:(NSDictionary *)record { if (_delegate != nil && [_delegate respondsToSelector:@selector(commandRunnerDidFinish:record:)]) [_delegate commandRunnerDidFinish:self record:record]; }

- (void)dealloc
{
    [self cancel];
    [_workspaceRoot release];
    [_taskIdentifier release];
    [_testExecutionWitness release];
    [_unconfirmedFinalAudits release];
    [_unconfirmedInitialAudits release];
    [_unresolvedCommandOutcomes release];
    [_unconfirmedClaimPins release];
    [_activeClaimPin release];
    [_queuedHumanToken release];
    [_settlementState release];
    [_settlementIdentifier release];
    [_settlementDetail release];
    [_activeLauncher release];
    [super dealloc];
}

@end
