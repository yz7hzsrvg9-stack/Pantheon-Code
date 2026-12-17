/*
 * PCLineageOwner.m — . See PCLineageOwner.h.
 * Manual retain/release; Mac OS X 10.5 SDK; GCC 4.x.
 */
#import "PCLineageOwner.h"
#import "PCTransactionAdapter.h"
#import "PCIdentityBridge.h"
#include <sys/stat.h>
#import "PCRefusalProvenance.h"
#import "../JSON/PCJSON.h"
#import "PCLineageOrchestration.h"
#include "../BinaryLab/PCConclusionConditions.h"
#include "PCLineageCore.h"
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

static PCLineageOwnerStatus PCLineageOwnerStatusFromCore(pc_ln_status status)
{
    switch (status) {
    case PC_LN_OK: return PCLineageOwnerOK;
    case PC_LN_HELD: return PCLineageOwnerHeld;
    case PC_LN_UNSUPPORTED_VOLUME: return PCLineageOwnerUnsupportedVolume;
    case PC_LN_SCHEMA_REJECTED: return PCLineageOwnerSchemaRejected;
    case PC_LN_STALE_EPOCH: return PCLineageOwnerStaleEpoch;
    case PC_LN_NOT_HELD: return PCLineageOwnerStaleEpoch;
    case PC_LN_LOCK_ORDER: return PCLineageOwnerLockOrder;
    case PC_LN_NOT_FOUND: return PCLineageOwnerNotFound;
    default: return PCLineageOwnerFailed;
    }
}

static void PCLineageOwnerSetReason(NSString **reason, NSString *text,
                                    pc_ln_status status)
{
    if (reason == NULL) return;
    *reason = [NSString stringWithFormat:@"%@ (%s)", text,
        pc_ln_status_name(status)];
}

@interface PCLineageOwner (LeasePairPrivate)
- (PCLineageOwnerStatus)acquireWorkspaceLeaseUnderOwner:(NSString **)reason;
- (PCLineageOwnerStatus)acquireLineageUnderOwner:(NSString *)lineageIdentifier reason:(NSString **)reason;
- (PCLineageOwnerStatus)createLineageUnderOwner:(NSDictionary *)intent identifier:(NSString **)identifier reason:(NSString **)reason;
- (PCLineageOwnerStatus)beginSegmentUnderOwner:(NSString **)reason;
- (BOOL)discardUnstartedLineageUnderOwner:(NSString **)reason;
- (BOOL)retireCreatedUnacquiredLineageUnderOwner:(NSString **)reason;
- (void)finishLeaseReleaseAttempt:(BOOL)complete designated:(BOOL)designated;
- (void)markTeardownUncertain;
@end

typedef struct {
    PCLineageOwner *owner;
    pc_ln_lease *lineage;
    pc_ln_release_ticket *ticket;
    int designated, complete, cleaned;
} PCLineageOwnerReleaseCleanup;

typedef struct {
    PCLineageOwner *owner;
    PCTransactionAdapter *adapter;
    pc_ln_lease *lineage;
    pc_ln_release_ticket *ticket;
    pc_ln_operation_token *operation;
    int designated, started, callbackFinished, complete, cleaned;
} PCLineageOwnerTeardownCleanup;

static void PCLineageOwnerFinishTeardown(void *opaque)
{
    PCLineageOwnerTeardownCleanup *cleanup=(PCLineageOwnerTeardownCleanup *)opaque;
    if (cleanup==NULL || cleanup->cleaned) return;
    cleanup->cleaned=1;
    if (cleanup->started && !cleanup->callbackFinished) {
        [cleanup->owner markTeardownUncertain];
        if (cleanup->operation->guard!=NULL) (void)[cleanup->adapter abandonLeaseOperation:cleanup->operation reason:NULL];
    } else if (!cleanup->started && cleanup->operation->guard!=NULL) {
        if (![cleanup->adapter endLeaseOperation:cleanup->operation reason:NULL]) [cleanup->owner markTeardownUncertain];
    }
    if (cleanup->ticket->guard!=NULL) (void)pc_ln_lease_cancel_release(cleanup->lineage,cleanup->ticket);
    [cleanup->owner finishLeaseReleaseAttempt:cleanup->complete designated:cleanup->designated];
    [cleanup->adapter release];
    [cleanup->owner release];
}

static void PCLineageOwnerFinishReleaseAttempt(void *opaque)
{
    PCLineageOwnerReleaseCleanup *cleanup=(PCLineageOwnerReleaseCleanup *)opaque;
    if (cleanup==NULL || cleanup->cleaned) return;
    cleanup->cleaned=1;
    if (cleanup->ticket!=NULL && cleanup->ticket->guard!=NULL)
        (void)pc_ln_lease_cancel_release(cleanup->lineage,cleanup->ticket);
    [cleanup->owner finishLeaseReleaseAttempt:cleanup->complete designated:cleanup->designated];
    [cleanup->owner release];
}

@implementation PCLineageOwner

- (id)initWithHistoryRoot:(NSString *)historyRoot
{
    self = [super init];
    if (self == nil) return nil;
    if (![historyRoot isKindOfClass:[NSString class]] ||
        [historyRoot length] == 0U ||
        [historyRoot length] >= (NSUInteger)PC_LN_PATH_MAX) {
        [self release];
        return nil;
    }
    _historyRoot = [historyRoot copy];
    _workspaceLease = calloc(1, sizeof(pc_ln_lease));
    _lineageLease = calloc(1, sizeof(pc_ln_lease));
    if (_workspaceLease == NULL || _lineageLease == NULL) {
        [self release];
        return nil;
    }
    pc_ln_lease_init((pc_ln_lease *)_workspaceLease);
    pc_ln_lease_init((pc_ln_lease *)_lineageLease);
    return self;
}

- (void)dealloc
{
    [self releaseLeases];
    if (_workspaceLease != NULL) free(_workspaceLease);
    if (_lineageLease != NULL) free(_lineageLease);
    [_historyRoot release];
    [_lineageIdentifier release];
    [_segmentIdentifier release];
    [_predecessorSegmentIdentifier release];
    [_teardownCustody release];
    [_teardownAdapter release];
    [_createdUnacquiredLineageIdentifier release];
    [super dealloc];
}

- (NSString *)historyRoot { return _historyRoot; }

- (PCLineageOwnerStatus)acquireWorkspaceLease:(NSString **)reason
{
    PCLineageOwnerStatus result;
    @synchronized(self) {
        if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=PCLineageOwnerHeld; }
        else result=[self acquireWorkspaceLeaseUnderOwner:reason];
    }
    return result;
}

- (PCLineageOwnerStatus)acquireWorkspaceLeaseUnderOwner:(NSString **)reason
{
    pc_ln_status st;
    if ([self holdsWorkspaceLease]) return PCLineageOwnerOK;
    /* Do not reinitialize a stale or inherited lease object: it still owns
     * a descriptor which must be released explicitly by this owner. */
    if (_workspaceLease!=NULL && ((pc_ln_lease *)_workspaceLease)->fd>=0) {
        PCLineageOwnerSetReason(reason,@"The existing workspace lease is no longer current; release it before retrying",PC_LN_STALE_EPOCH);
        return PCLineageOwnerStaleEpoch;
    }
    st = pc_ln_workspace_lease_acquire([_historyRoot fileSystemRepresentation],
                                       (pc_ln_lease *)_workspaceLease);
    if (st == PC_LN_HELD)
        PCLineageOwnerSetReason(reason,
            @"Another Pantheon Code session is executing in this workspace. Its current state is shown; no new execution was started", st);
    else if (st == PC_LN_UNSUPPORTED_VOLUME)
        PCLineageOwnerSetReason(reason,
            @"This workspace's history is on a volume that does not honour flock(2) locking, so Pantheon Code cannot guarantee a single executor and refuses to execute here", st);
    else if (st != PC_LN_OK)
        PCLineageOwnerSetReason(reason,
            @"Pantheon Code could not open the workspace execution lease; nothing was executed", st);
    return PCLineageOwnerStatusFromCore(st);
}



- (BOOL)holdsWorkspaceLease
{
    return (_workspaceLease != NULL && pc_ln_fence_check((pc_ln_lease *)_workspaceLease)==PC_LN_OK);
}

- (BOOL)hasLeaseDescriptors
{
    BOOL present;
    @synchronized(self) {
        present=(_workspaceLease!=NULL && ((pc_ln_lease *)_workspaceLease)->fd>=0) ||
                (_lineageLease!=NULL && ((pc_ln_lease *)_lineageLease)->fd>=0);
    }
    return present;
}

- (unsigned long long)workspaceEpoch
{
    return [self holdsWorkspaceLease] ? ((pc_ln_lease *)_workspaceLease)->epoch : 0ULL;
}

- (NSString *)workspaceLockPath
{
    if (![self holdsWorkspaceLease]) return nil;
    return [[NSFileManager defaultManager]
        stringWithFileSystemRepresentation:((pc_ln_lease *)_workspaceLease)->lock_path
                                    length:strlen(((pc_ln_lease *)_workspaceLease)->lock_path)];
}

+ (BOOL)initialIntentScopeChangesValid:(NSDictionary *)intent reason:(NSString **)reason
{
    id changes = [intent objectForKey:@"authorised_scope_changes"];
    id deliverables=[intent objectForKey:@"user_required_deliverables"];
    if ([deliverables isKindOfClass:[NSArray class]] && [deliverables count]>(NSUInteger)PC_CC_MAX_ADMITTED_ITEMS) {
        if (reason!=NULL) *reason=@"The commission may contain at most 2048 required deliverables. Reduce the list before starting.";
        return NO;
    }
    if (changes != nil && (![changes isKindOfClass:[NSArray class]] || [changes count] != 0U)) {
        if (reason != NULL) *reason = @"The initial commission cannot contain scope amendments; use the user scope-change action after start.";
        return NO;
    }
    return YES;
}

- (PCLineageOwnerStatus)createLineageWithIntent:(NSDictionary *)intent
                                     identifier:(NSString **)lineageIdentifier
                                         reason:(NSString **)reason
{
    PCLineageOwnerStatus result;
    @synchronized(self) {
        if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=PCLineageOwnerHeld; }
        else result=[self createLineageUnderOwner:intent identifier:lineageIdentifier reason:reason];
    }
    return result;
}

- (PCLineageOwnerStatus)createLineageUnderOwner:(NSDictionary *)intent
                                     identifier:(NSString **)lineageIdentifier
                                         reason:(NSString **)reason
{
    NSString *identifier;
    NSString *serialized;
    const char *bytes;
    pc_ln_status st;

    if (![intent isKindOfClass:[NSDictionary class]]) {
        if (reason != NULL) *reason = @"No accepted S1 intent contract was supplied; no lineage was created.";
        return PCLineageOwnerFailed;
    }
    if (![[self class] initialIntentScopeChangesValid:intent reason:reason]) return PCLineageOwnerFailed;
    serialized = [PCJSON stringify:intent];
    bytes = [serialized UTF8String];
    if (bytes == NULL || strlen(bytes) == 0U) {
        if (reason != NULL) *reason = @"The accepted S1 intent contract could not be serialized; no lineage was created.";
        return PCLineageOwnerFailed;
    }
    identifier = PCIdentityMintAtRoot(@"LINEAGE", _historyRoot);
    if (identifier == nil) {
        if (reason != NULL) *reason = @"Could not durably reserve a lineage identifier; no lineage was created.";
        return PCLineageOwnerFailed;
    }
    st = pc_ln_lineage_create((pc_ln_lease *)_workspaceLease,
                              [identifier UTF8String], bytes, strlen(bytes));
    if (st == PC_LN_IO_PUBLISHED) {
        /* J-02: the lineage directory was published (the rename completed) but its directory flush failed.  The bind still fails
         * closed, but the lineage EXISTS: it is remembered so retireCreatedUnacquiredLineage: withdraws it, never an unowned orphan. */
        [_createdUnacquiredLineageIdentifier release];
        _createdUnacquiredLineageIdentifier = [identifier copy];
        PCLineageOwnerSetReason(reason, @"Pantheon Code published the task lineage, but durability is unconfirmed and retirement is pending", st);
        return PCLineageOwnerFailed;
    }
    if (st != PC_LN_OK) {
        PCLineageOwnerSetReason(reason, @"Pantheon Code could not create the task lineage", st);
        return PCLineageOwnerStatusFromCore(st);
    }
    [_createdUnacquiredLineageIdentifier release];
    _createdUnacquiredLineageIdentifier = [identifier copy];      /* G5C4: retireable until its lease is acquired */
    if (lineageIdentifier != NULL) *lineageIdentifier = identifier;
    return PCLineageOwnerOK;
}

- (PCLineageOwnerStatus)acquireLineage:(NSString *)lineageIdentifier
                                reason:(NSString **)reason
{
    PCLineageOwnerStatus result;
    @synchronized(self) {
        if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=PCLineageOwnerHeld; }
        else result=[self acquireLineageUnderOwner:lineageIdentifier reason:reason];
    }
    return result;
}

- (PCLineageOwnerStatus)acquireLineageUnderOwner:(NSString *)lineageIdentifier
                                           reason:(NSString **)reason
{
    pc_ln_status st;
    if ([self holdsLineageLease]) {
        if ([_lineageIdentifier isEqualToString:lineageIdentifier]) {
            BOOL damaged=NO;
            NSDictionary *intent=[self latestIntentForLineage:lineageIdentifier revision:NULL damaged:&damaged];
            if (!damaged && [intent isKindOfClass:[NSDictionary class]]) return PCLineageOwnerOK;
            if (reason!=NULL) *reason=@"The latest coherent S1 revision could not be confirmed; its scope is unavailable.";
            return PCLineageOwnerFailed;
        }
        if (reason != NULL) *reason = @"This session already owns a different lineage.";
        return PCLineageOwnerFailed;
    }
    if (_lineageLease!=NULL && ((pc_ln_lease *)_lineageLease)->fd>=0) {
        PCLineageOwnerSetReason(reason,@"The existing lineage lease is no longer current; release it before retrying",PC_LN_STALE_EPOCH);
        return PCLineageOwnerStaleEpoch;
    }
    if (![lineageIdentifier isKindOfClass:[NSString class]] ||
        !pc_ln_identifier_valid([lineageIdentifier UTF8String])) {
        if (reason != NULL) *reason = @"The lineage identifier is not a canonical host identifier.";
        return PCLineageOwnerFailed;
    }
    st = pc_ln_lineage_lease_acquire((pc_ln_lease *)_workspaceLease,
                                     [lineageIdentifier UTF8String],
                                     (pc_ln_lease *)_lineageLease);
    if (st != PC_LN_OK) {
        if (st == PC_LN_HELD)
            PCLineageOwnerSetReason(reason, @"This lineage is already being executed; its current state is shown and no new segment was started", st);
        else if (st == PC_LN_SCHEMA_REJECTED)
            PCLineageOwnerSetReason(reason, @"This lineage's store does not have the canonical schema and cannot be continued; nothing was changed", st);
        else if (st == PC_LN_NOT_FOUND)
            PCLineageOwnerSetReason(reason, @"The lineage does not exist in this workspace history", st);
        else
            PCLineageOwnerSetReason(reason, @"Pantheon Code could not acquire the lineage execution lease", st);
        return PCLineageOwnerStatusFromCore(st);
    }
    [_lineageIdentifier release];
    _lineageIdentifier = [lineageIdentifier copy];
    if ([_createdUnacquiredLineageIdentifier isEqualToString:lineageIdentifier]) {
        [_createdUnacquiredLineageIdentifier release];            /* G5C4: acquired -- discardUnstartedLineage: owns it now */
        _createdUnacquiredLineageIdentifier = nil;
    }
    {
        BOOL damaged=NO; unsigned long revision=0UL;
        NSDictionary *intent=[self latestIntentForLineage:lineageIdentifier revision:&revision damaged:&damaged];
        if (damaged || ![intent isKindOfClass:[NSDictionary class]]) {
            if (reason!=NULL) *reason=@"The latest coherent S1 revision could not be confirmed; its scope is unavailable.";
            return PCLineageOwnerFailed;
        }
    }
    return PCLineageOwnerOK;
}

- (PCLineageOwnerStatus)beginSegment:(NSString **)reason
{
    PCLineageOwnerStatus result;
    @synchronized(self) {
        if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=PCLineageOwnerHeld; }
        else result=[self beginSegmentUnderOwner:reason];
    }
    return result;
}

- (PCLineageOwnerStatus)beginSegmentUnderOwner:(NSString **)reason
{
    char predecessor[PC_LN_ID_MAX + 1];
    NSString *segment = PCIdentityMintAtRoot(@"SEGMENT", _historyRoot);
    pc_ln_status st;
    if (segment == nil) {
        if (reason != NULL) *reason = @"Could not durably reserve an execution segment identifier; no segment was started.";
        return PCLineageOwnerFailed;
    }
    st = pc_ln_segment_begin((pc_ln_lease *)_lineageLease,
                                          [segment UTF8String],
                                          predecessor, sizeof(predecessor));
    if (st != PC_LN_OK) {
        PCLineageOwnerSetReason(reason, @"Pantheon Code could not start a new execution segment", st);
        return PCLineageOwnerStatusFromCore(st);
    }
    [_segmentIdentifier release];
    _segmentIdentifier = [segment copy];
    [_predecessorSegmentIdentifier release];
    _predecessorSegmentIdentifier = (predecessor[0] != '\0'
        ? [[NSString alloc] initWithUTF8String:predecessor] : nil);
    _segmentKind = (predecessor[0] != '\0' ? PCLineageSegmentContinuation : PCLineageSegmentFirst);
    return PCLineageOwnerOK;
}

- (NSString *)lineageIdentifier { return _lineageIdentifier; }
- (NSString *)segmentIdentifier { return _segmentIdentifier; }
- (NSString *)predecessorSegmentIdentifier { return _predecessorSegmentIdentifier; }
- (PCLineageSegmentKind)segmentKind
{
    if (_segmentKind == PCLineageSegmentNone)
        return (_segmentIdentifier == nil && _predecessorSegmentIdentifier == nil ? PCLineageSegmentNone : PCLineageSegmentInvalid);
    if (![self holdsLineageLease] || [_lineageIdentifier length] == 0U || [_segmentIdentifier length] == 0U)
        return PCLineageSegmentInvalid;
    if (_segmentKind == PCLineageSegmentFirst && _predecessorSegmentIdentifier == nil)
        return PCLineageSegmentFirst;
    if (_segmentKind == PCLineageSegmentContinuation && [_predecessorSegmentIdentifier length] > 0U)
        return PCLineageSegmentContinuation;
    return PCLineageSegmentInvalid;
}

- (BOOL)holdsLineageLease
{
    return (_lineageLease != NULL && pc_ln_fence_check((pc_ln_lease *)_lineageLease)==PC_LN_OK);
}

- (const void *)lineageLeaseHandle
{
    return [self holdsLineageLease] ? (const void *)_lineageLease : NULL;
}

- (const void *)lineageLeaseHandleForTransactionAdmission
{
    return _leasePairClosing ? NULL : [self lineageLeaseHandle];
}

- (BOOL)discardUnstartedLineage:(NSString **)reason
{
    BOOL result;
    @synchronized(self) {
        if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=NO; }
        else result=[self discardUnstartedLineageUnderOwner:reason];
    }
    return result;
}

- (BOOL)discardUnstartedLineageUnderOwner:(NSString **)reason
{
    pc_lo_status status;
    if (![self holdsWorkspaceLease] || ![self holdsLineageLease]) {
        if (reason != NULL) *reason = @"The unstarted lineage cannot be discarded: both execution leases are not held.";
        return NO;
    }
    status = pc_lo_discard_unstarted((const pc_ln_lease *)_workspaceLease, (const pc_ln_lease *)_lineageLease);
    if (status == PC_LO_OK) return YES;
    if (reason != NULL)
        *reason = [NSString stringWithFormat:@"The unstarted lineage was not discarded (%s).", pc_lo_status_name(status)];
    return NO;
}

- (BOOL)retireCreatedUnacquiredLineage:(NSString **)reason
{
    BOOL result;
    @synchronized(self) {
        if (_createdUnacquiredLineageIdentifier==nil) result=YES;
        else if (_leasePairClosing) { if (reason!=NULL) *reason=@"Lease release is in progress or requires retry."; result=NO; }
        else result=[self retireCreatedUnacquiredLineageUnderOwner:reason];
    }
    return result;
}

- (BOOL)retireCreatedUnacquiredLineageUnderOwner:(NSString **)reason
{
    pc_lo_status status;
    if (_createdUnacquiredLineageIdentifier == nil) return YES;
    if ([self holdsLineageLease]) {
        if (reason != NULL) *reason = @"A lineage lease is held; an acquired lineage is discarded through discardUnstartedLineage:.";
        return NO;
    }
    if (![self holdsWorkspaceLease]) {
        if (reason != NULL) *reason = @"The created lineage cannot be retired: the workspace lease it was created under is not held.";
        return NO;
    }
    status = pc_lo_retire_unacquired((const pc_ln_lease *)_workspaceLease, [_createdUnacquiredLineageIdentifier UTF8String]);
    if (status != PC_LO_OK && status != PC_LO_NOT_FOUND) {
        if (reason != NULL)
            *reason = [NSString stringWithFormat:@"The created, never-acquired lineage was not retired (%s).", pc_lo_status_name(status)];
        return NO;
    }
    [_createdUnacquiredLineageIdentifier release];
    _createdUnacquiredLineageIdentifier = nil;
    if (reason!=NULL) *reason=(status==PC_LO_OK ? @"The unacquired lineage was withdrawn." : @"The unacquired lineage was already absent.");
    return YES;
}

- (PCLineageOwnerStatus)commitTurn:(unsigned int)turn reason:(NSString **)reason
{
    pc_ln_status st;
    if (![self holdsLineageLease] || _segmentIdentifier == nil) {
        if (reason != NULL) *reason = @"TURN_COMMITTED refused: this session does not own a lineage segment.";
        return PCLineageOwnerStaleEpoch;
    }
    st = pc_ln_turn_commit((pc_ln_lease *)_lineageLease,
                           [_segmentIdentifier UTF8String],
                           (unsigned long)turn);
    if (st == PC_LN_IO_PUBLISHED) {
        /* J-01: the cursor record is visible (the lineage reads turn N) but the directory flush failed, so it is not proven durable.
         * Still a failure, but it is never reported as "refused"/"not committed". */
        PCLineageOwnerSetReason(reason, [NSString stringWithFormat:
            @"TURN_COMMITTED for turn %u was published and is visible, but the directory flush that makes it durable failed; the lineage cursor reads turn %u and it is not proven durable",
            turn, turn], st);
        return PCLineageOwnerFailed;
    }
    if (st != PC_LN_OK) {
        PCLineageOwnerSetReason(reason, @"TURN_COMMITTED refused by the lineage store", st);
        return PCLineageOwnerStatusFromCore(st);
    }
    return PCLineageOwnerOK;
}

- (BOOL)readCursorOrBornForLineage:(NSString *)lineageIdentifier
                              turn:(unsigned int *)turn
                           segment:(NSString **)segmentIdentifier
                              born:(BOOL *)born
{
    pc_ln_cursor cursor;
    pc_ln_status st;
    if (born != NULL) *born = NO;
    if (turn != NULL) *turn = 0U;
    if (segmentIdentifier != NULL) *segmentIdentifier = nil;
    if (![lineageIdentifier isKindOfClass:[NSString class]]) return NO;
    st = pc_ln_cursor_read([_historyRoot fileSystemRepresentation], [lineageIdentifier UTF8String], &cursor);
    if (st == PC_LN_NOT_FOUND) {                 /* born: the cursor is created with the lineage; nothing is committed yet */
        if (born != NULL) *born = YES;
        return YES;
    }
    if (st != PC_LN_OK) return NO;
    if (cursor.turn > 0xFFFFFFFFUL) return NO;
    if (turn != NULL) *turn = (unsigned int)cursor.turn;
    if (segmentIdentifier != NULL) *segmentIdentifier = [NSString stringWithUTF8String:cursor.segment_id];
    return YES;
}



/* G5C9 CD-3: the latest COHERENT S1 revision.  *damaged = YES when the intent store exists but cannot be read exactly
 * (unreadable, truncated or misnamed revision, malformed contract): never an older revision and never "no intent". */
- (NSDictionary *)latestIntentForLineage:(NSString *)lineageIdentifier
                                revision:(unsigned long *)revision
                                 damaged:(BOOL *)damaged
{
    size_t length = 0;
    unsigned long rev = 0;
    char *buffer;
    NSString *text;
    id parsed;
    pc_ln_status st;
    const char *root = [_historyRoot fileSystemRepresentation];
    if (damaged != NULL) *damaged = NO;
    if (![lineageIdentifier isKindOfClass:[NSString class]]) return nil;
    st = pc_ln_intent_read_latest(root, [lineageIdentifier UTF8String], NULL, 0, &length, &rev);
    if (st == PC_LN_NOT_FOUND) return nil;                          /* no such lineage */
    if ((st != PC_LN_OK && st != PC_LN_INVALID_ARGUMENT) || length == 0U) { if (damaged != NULL) *damaged = YES; return nil; }
    buffer = (char *)malloc(length + 1U);
    if (buffer == NULL) { if (damaged != NULL) *damaged = YES; return nil; }
    if (pc_ln_intent_read_latest(root, [lineageIdentifier UTF8String],
                                 buffer, length, &length, &rev) != PC_LN_OK) {
        free(buffer);
        if (damaged != NULL) *damaged = YES;
        return nil;
    }
    if ([_lineageIdentifier isEqualToString:lineageIdentifier]) {
        size_t verifiedLength=0U; char *verified;
        if (![self holdsLineageLease]) { free(buffer); if(damaged)*damaged=YES; return nil; }
        if (pc_ln_intent_mark_coherent((pc_ln_lease *)_lineageLease,rev)!=PC_LN_OK) { free(buffer); if(damaged)*damaged=YES; return nil; }
        verified=(char *)malloc(length+1U);
        if (verified==NULL || pc_ln_intent_read_revision(root,[lineageIdentifier UTF8String],rev,verified,length,&verifiedLength)!=PC_LN_OK || verifiedLength!=length || memcmp(buffer,verified,length)!=0) {
            free(verified); free(buffer); if(damaged)*damaged=YES; return nil;
        }
        free(verified);
        if (![self holdsLineageLease] || ![_lineageIdentifier isEqualToString:lineageIdentifier]) { free(buffer); if(damaged)*damaged=YES; return nil; }
    }
    text = [[[NSString alloc] initWithBytes:buffer length:length encoding:NSUTF8StringEncoding] autorelease];
    free(buffer);
    parsed = (text != nil ? [PCJSON parseJSONString:text error:NULL] : nil);
    if (![parsed isKindOfClass:[NSDictionary class]]) { if (damaged != NULL) *damaged = YES; return nil; }
    if (revision != NULL) *revision = rev;
    return parsed;
}

/* Historical reads never fall back to the latest revision. */
- (NSDictionary *)intentForLineage:(NSString *)lineageIdentifier revision:(unsigned long)revision
{
    size_t length=0U;
    char *buffer;
    NSString *text;
    id parsed;
    pc_ln_status st;
    if (![lineageIdentifier isKindOfClass:[NSString class]] || revision==0UL) return nil;
    st=pc_ln_intent_read_revision([_historyRoot fileSystemRepresentation],[lineageIdentifier UTF8String],revision,NULL,0U,&length);
    if ((st!=PC_LN_OK && st!=PC_LN_INVALID_ARGUMENT) || length==0U) return nil;
    buffer=(char *)malloc(length+1U);
    if (buffer==NULL) return nil;
    if (pc_ln_intent_read_revision([_historyRoot fileSystemRepresentation],[lineageIdentifier UTF8String],revision,buffer,length,&length)!=PC_LN_OK) { free(buffer); return nil; }
    buffer[length]='\0';
    text=[NSString stringWithUTF8String:buffer]; free(buffer);
    parsed=(text!=nil ? [PCJSON parseJSONString:text error:NULL] : nil);
    return ([parsed isKindOfClass:[NSDictionary class]] ? parsed : nil);
}

/* Gate 2 J (UNVERIFIED Objective-C): see the header.  The decision (what counts as an authenticated amendment) is
 * pc_cc_scope_change_fact in PCConclusionConditions.c (executed on Linux); this method only reads the owner's latest COHERENT intent. */
- (NSDictionary *)authorisedScopeChangesForLineage:(NSString *)lineageIdentifier
{
    unsigned long rev = 0UL;
    BOOL damaged = NO;
    NSDictionary *intent = [self latestIntentForLineage:lineageIdentifier revision:&rev damaged:&damaged];
    NSMutableArray *entries = [NSMutableArray array];
    id raw;
    if (![self holdsLineageLease] || ![_lineageIdentifier isEqualToString:lineageIdentifier] || damaged || ![intent isKindOfClass:[NSDictionary class]])
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"readable", [NSNumber numberWithUnsignedLong:0UL], @"revision", entries, @"entries", nil];
    raw = [intent objectForKey:@"authorised_scope_changes"];
    if ([raw isKindOfClass:[NSArray class]]) {
        NSUInteger i;
        for (i = 0U; i < [raw count]; i++) {
            id item = [raw objectAtIndex:i];
            id did, change, ref;
            BOOL refPresent, dispositionOK;
            if (![item isKindOfClass:[NSDictionary class]]) continue;
            did = [item objectForKey:@"deliverable_id"]; change = [item objectForKey:@"change"]; ref = [item objectForKey:@"user_authority_ref"];
            if (![did isKindOfClass:[NSString class]] || [did length] == 0U) continue;
            refPresent = ([ref isKindOfClass:[NSString class]] && [[ref stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] > 0U);
            dispositionOK = ([change isKindOfClass:[NSString class]] &&
                ([change isEqualToString:@"EXCLUDED"] || [change isEqualToString:@"REDUCED"] || [change isEqualToString:@"REPLACED"]));
            [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:did, @"deliverable_id",
                [NSNumber numberWithBool:refPresent], @"authority_ref_present", [NSNumber numberWithBool:dispositionOK], @"disposition_ok",
                ([change isKindOfClass:[NSString class]] ? change : @""), @"change",
                ([ref isKindOfClass:[NSString class]] ? ref : @""), @"authority_ref", nil]];
        }
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"readable", [NSNumber numberWithUnsignedLong:rev], @"revision", entries, @"entries", nil];
}

- (BOOL)reviseIntent:(NSDictionary *)intent revision:(unsigned long *)revision reason:(NSString **)reason
{
    NSString *serialized;
    const char *bytes;
    pc_ln_status st;
    if (![self holdsLineageLease] || ![intent isKindOfClass:[NSDictionary class]]) {
        if (reason != NULL) *reason = @"The S1 revision needs the held lineage lease and a contract.";
        return NO;
    }
    id deliverables=[intent objectForKey:@"user_required_deliverables"];
    if ([deliverables isKindOfClass:[NSArray class]] && [deliverables count]>(NSUInteger)PC_CC_MAX_ADMITTED_ITEMS) {
        BOOL damaged=NO; unsigned long currentRevision=0UL;
        NSDictionary *current=[self latestIntentForLineage:_lineageIdentifier revision:&currentRevision damaged:&damaged];
        if (damaged || ![current isKindOfClass:[NSDictionary class]] || ![[current objectForKey:@"user_required_deliverables"] isEqual:deliverables]) {
            if (reason!=NULL) *reason=@"A revised commission may contain at most 2048 required deliverables. Reduce the changed list before saving.";
            return NO;
        }
    }
    serialized = [PCJSON stringify:intent];
    bytes = [serialized UTF8String];
    if (bytes == NULL || strlen(bytes) == 0U) {
        if (reason != NULL) *reason = @"The revised S1 contract could not be serialized.";
        return NO;
    }
    st = pc_ln_intent_revise((pc_ln_lease *)_lineageLease, bytes, strlen(bytes), revision);
    if (st != PC_LN_OK) {
        PCLineageOwnerSetReason(reason, @"The S1 revision could not be committed", st);
        return NO;
    }
    return YES;
}

- (BOOL)discardAbandonedPendingIntent:(NSString **)reason
{
    pc_ln_status st = pc_ln_intent_discard_pending((pc_ln_lease *)_lineageLease);
    if (st != PC_LN_OK) { PCLineageOwnerSetReason(reason, @"An abandoned S1 revision could not be discarded", st); return NO; }
    return YES;
}

- (unsigned long)pendingIntentRevision
{
    unsigned long pending = 0UL;
    if (_historyRoot == nil || _lineageIdentifier == nil) return 0UL;
    if (pc_ln_intent_pending([_historyRoot fileSystemRepresentation], [_lineageIdentifier UTF8String], &pending) != PC_LN_OK) return 0UL;
    return pending;
}

- (BOOL)markPendingIntentCoherent:(NSString **)reason
{
    unsigned long pending = 0UL;
    pc_ln_status st;
    if (![self holdsLineageLease]) {
        if (reason != NULL) *reason = @"The S1 revision cannot be made COHERENT without the lineage lease.";
        return NO;
    }
    st = pc_ln_intent_pending([_historyRoot fileSystemRepresentation], [_lineageIdentifier UTF8String], &pending);
    if (st != PC_LN_OK) { PCLineageOwnerSetReason(reason, @"The S1 revision state could not be read", st); return NO; }
    if (pending == 0UL) return YES;
    st = pc_ln_intent_mark_coherent((pc_ln_lease *)_lineageLease, pending);
    if (st==PC_LN_IO_PUBLISHED) {
        st=pc_ln_intent_mark_coherent((pc_ln_lease *)_lineageLease,pending);
        if (st!=PC_LN_OK) { if(reason)*reason=[NSString stringWithFormat:@"S1 revision %lu was published; durability is not yet confirmed and scope is not yet available.",pending]; return NO; }
    }
    if (st != PC_LN_OK) { PCLineageOwnerSetReason(reason, @"The S1 revision could not be made COHERENT", st); return NO; }
    return YES;
}

- (PCLineageOwnerStatus)releaseLeasesChecked:(BOOL *)released reason:(NSString **)reason
{
    pc_ln_lease *lineage=(pc_ln_lease *)_lineageLease, *workspace=(pc_ln_lease *)_workspaceLease;
    pc_ln_release_ticket ticket; pc_ln_status st=PC_LN_OK, prior=PC_LN_OK;
    int lineageReleased=1, workspaceReleased=1;
    BOOL hasLineage=NO, designated=NO;
    int oldCancel;
    PCLineageOwnerReleaseCleanup cleanup;
    memset(&ticket,0,sizeof(ticket));
    memset(&cleanup,0,sizeof(cleanup));
    cleanup.owner=self; cleanup.lineage=lineage; cleanup.ticket=&ticket;
    if (released!=NULL) *released=NO;
    [self retain];
    pthread_cleanup_push(PCLineageOwnerFinishReleaseAttempt,&cleanup);
    @try {
        @synchronized(self) {
            if (_leaseReleaseInProgress || _teardownCustody!=nil || _createdUnacquiredLineageIdentifier!=nil) { st=PC_LN_HELD; lineageReleased=0; workspaceReleased=0; }
            else { _leasePairClosing=YES; _leaseReleaseInProgress=YES; designated=YES; cleanup.designated=1; hasLineage=(lineage!=NULL && lineage->fd>=0); }
        }
        if (designated && hasLineage) {
            lineageReleased=0;
            st=pc_ln_lease_prepare_release(lineage,&ticket);
            if (st==PC_LN_OK) {
                (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel);
                @synchronized(self) { st=pc_ln_lease_finish_release(lineage,&ticket,&lineageReleased); }
                (void)pthread_setcancelstate(oldCancel,NULL);
                if (!lineageReleased) (void)pc_ln_lease_cancel_release(lineage,&ticket);
            }
        }
        if (designated && lineageReleased) {
            prior=st;
            (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel);
            @synchronized(self) {
                if (workspace!=NULL && workspace->fd>=0) {
                    workspaceReleased=0;
                    st=pc_ln_lease_release_checked(workspace,&workspaceReleased);
                }
                if (workspaceReleased) {
                    [_createdUnacquiredLineageIdentifier release]; _createdUnacquiredLineageIdentifier=nil;
                }
            }
            (void)pthread_setcancelstate(oldCancel,NULL);
            if (prior!=PC_LN_OK) st=prior;
        } else workspaceReleased=0;
        if (released!=NULL) *released=(lineageReleased && workspaceReleased);
        cleanup.complete=(lineageReleased && workspaceReleased);
        if (st!=PC_LN_OK) PCLineageOwnerSetReason(reason,@"The lineage/workspace lease release did not complete cleanly",st);
    } @finally {
        PCLineageOwnerFinishReleaseAttempt(&cleanup);
    }
    pthread_cleanup_pop(0);
    return PCLineageOwnerStatusFromCore(st);
}

- (void)finishLeaseReleaseAttempt:(BOOL)complete designated:(BOOL)designated
{
    if (designated) @synchronized(self) {
        _leaseReleaseInProgress=NO;
        if (complete) _leasePairClosing=NO;
    }
}

- (void)markTeardownUncertain
{
    @synchronized(self) { _teardownPhase=3; }
}

- (PCLineageOwnerStatus)releaseLeasesWithAdapter:(PCTransactionAdapter *)adapter target:(id<PCLineageTeardownTarget>)target released:(BOOL *)released reason:(NSString **)reason
{
    pc_ln_lease *lineage=(pc_ln_lease *)_lineageLease, *workspace=(pc_ln_lease *)_workspaceLease;
    pc_ln_release_ticket ticket; pc_ln_operation_token operation;
    PCLineageOwnerTeardownCleanup cleanup;
    pc_ln_status st=PC_LN_OK, prior=PC_LN_OK;
    BOOL runCallback=NO, ok=NO, lineageAlreadyReleased=NO;
    int lineageReleased=0, workspaceReleased=0, oldCancel;
    id oldCustody=nil; PCTransactionAdapter *oldAdapter=nil;
    if (released!=NULL) *released=NO;
    if (adapter==nil || target==nil || lineage==NULL || workspace==NULL) return PCLineageOwnerFailed;
    memset(&ticket,0,sizeof(ticket)); memset(&operation,0,sizeof(operation)); memset(&cleanup,0,sizeof(cleanup));
    cleanup.owner=[self retain]; cleanup.adapter=[adapter retain]; cleanup.lineage=lineage;
    cleanup.ticket=&ticket; cleanup.operation=&operation;
    pthread_cleanup_push(PCLineageOwnerFinishTeardown,&cleanup);
    @try {
        @synchronized(self) {
            if (_leaseReleaseInProgress) st=PC_LN_HELD;
            else if (_teardownPhase==3 || (_teardownCustody!=nil && (_teardownCustody!=target || _teardownAdapter!=adapter))) st=PC_LN_OPERATION_UNCERTAIN;
            else if (_teardownCustody==nil && ![adapter closeLeaseAdmissionForOwner:self]) st=PC_LN_NOT_HELD;
            else {
                _leasePairClosing=YES; _leaseReleaseInProgress=YES; cleanup.designated=1;
                if (_teardownCustody==nil) { _teardownCustody=[target retain]; _teardownAdapter=[adapter retain]; }
                runCallback=(_teardownPhase!=2);
                lineageAlreadyReleased=_teardownLineageReleased;
            }
        }
        if (cleanup.designated && !lineageAlreadyReleased) st=pc_ln_lease_prepare_release(lineage,&ticket);
        if (st==PC_LN_OK && cleanup.designated && runCallback) {
            ok=[adapter beginLeaseTeardown:&ticket token:&operation reason:reason];
            if (!ok) st=PC_LN_OPERATION_UNCERTAIN;
            else {
                @synchronized(self) { _teardownPhase=1; cleanup.started=1; }
                @try { ok=[target performQuiescedLineageTeardownWithOperation:&operation reason:reason]; }
                @catch (id exception) { ok=NO; }
                if (!ok) { st=PC_LN_OPERATION_UNCERTAIN; [self markTeardownUncertain]; (void)[adapter abandonLeaseOperation:&operation reason:NULL]; }
                else if (![adapter endLeaseOperation:&operation reason:reason]) { st=PC_LN_OPERATION_UNCERTAIN; [self markTeardownUncertain]; }
                else { @synchronized(self) { _teardownPhase=2; cleanup.callbackFinished=1; } }
            }
        } else if (!runCallback) cleanup.callbackFinished=1;
        if (st==PC_LN_OK && cleanup.designated && !lineageAlreadyReleased && ![adapter closeChecked:reason]) st=PC_LN_OPERATION_UNCERTAIN;
        if (st==PC_LN_OK && cleanup.designated && !lineageAlreadyReleased) {
            (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel);
            @synchronized(self) {
                st=pc_ln_lease_finish_release(lineage,&ticket,&lineageReleased);
                if (lineageReleased) _teardownLineageReleased=YES;
            }
            (void)pthread_setcancelstate(oldCancel,NULL);
        } else if (lineageAlreadyReleased) lineageReleased=1;
        if (lineageReleased) {
                prior=st;
                (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel);
                @synchronized(self) {
                    st=pc_ln_lease_release_checked(workspace,&workspaceReleased);
                    if (workspaceReleased) { oldCustody=_teardownCustody; _teardownCustody=nil; oldAdapter=_teardownAdapter; _teardownAdapter=nil; _teardownPhase=0; _teardownLineageReleased=NO; cleanup.complete=1; }
                }
                @try { [oldCustody release]; oldCustody=nil; [oldAdapter release]; oldAdapter=nil; }
                @finally { (void)pthread_setcancelstate(oldCancel,NULL); }
                if (prior!=PC_LN_OK) st=prior;
        }
        cleanup.complete=(lineageReleased && workspaceReleased);
        if (released!=NULL) *released=cleanup.complete;
        if (st!=PC_LN_OK && reason!=NULL && *reason==nil)
            PCLineageOwnerSetReason(reason,@"The lineage teardown did not complete cleanly",st);
        [oldCustody release];
    } @finally { PCLineageOwnerFinishTeardown(&cleanup); }
    pthread_cleanup_pop(0);
    return PCLineageOwnerStatusFromCore(st);
}

- (void)releaseLeases
{
    BOOL guarded=NO;
    /* Synchronise release with the scientific reconstruction publication
     * critical section; the owner remains the only lease authority. */
    @synchronized(self) {
        if (!_leasePairClosing && _createdUnacquiredLineageIdentifier==nil) {
            guarded=(_lineageLease!=NULL && ((pc_ln_lease *)_lineageLease)->operation_guard!=NULL);
            if (!guarded) {
                if (_lineageLease != NULL) pc_ln_lease_release((pc_ln_lease *)_lineageLease);
                if (_workspaceLease != NULL) pc_ln_lease_release((pc_ln_lease *)_workspaceLease);
                [_createdUnacquiredLineageIdentifier release]; _createdUnacquiredLineageIdentifier = nil;
            }
        }
        /* Keep the last segment identity after releasing its lease.  It lets
           -segmentKind distinguish lost authority (INVALID) from a session
           that never began a segment (NONE); a later acquire/begin replaces
           these fields with the new authoritative identity. */
    }
    if (guarded) { BOOL released=NO; (void)[self releaseLeasesChecked:&released reason:NULL]; }
}

+ (BOOL)epoch:(unsigned long long)epoch isCurrentForLockPath:(NSString *)lockPath
{
    if (![lockPath isKindOfClass:[NSString class]] || [lockPath length] == 0U)
        return NO;
    return pc_ln_fence_check_path([lockPath fileSystemRepresentation], epoch) == PC_LN_OK;
}

+ (NSString *)descriptionForStatus:(PCLineageOwnerStatus)status
{
    switch (status) {
    case PCLineageOwnerOK: return @"OK";
    case PCLineageOwnerHeld: return @"HELD";
    case PCLineageOwnerUnsupportedVolume: return @"UNSUPPORTED_VOLUME";
    case PCLineageOwnerSchemaRejected: return @"SCHEMA_REJECTED";
    case PCLineageOwnerStaleEpoch: return @"STALE_EPOCH";
    case PCLineageOwnerLockOrder: return @"LOCK_ORDER";
    case PCLineageOwnerNotFound: return @"NOT_FOUND";
    case PCLineageOwnerFailed: return @"FAILED";
    }
    return @"UNKNOWN";
}

@end
