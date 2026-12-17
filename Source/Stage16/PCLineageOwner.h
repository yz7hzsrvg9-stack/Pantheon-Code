/*
 * PCLineageOwner.h — .
 *
 * The single Objective-C owner of lineage identity, execution leases,
 * execution epochs, S1 intent revisions and the canonical TURN_COMMITTED
 * recovery cursor (Contract 04 §2, §2.1, §4.1a; RC1 PC-01/02/03/10).
 * All mechanics live in PCLineageCore.c; this class only adapts it.
 *
 * Host/session mechanics only: nothing here is model-visible, and nothing
 * here arbitrates execution state (Contract 05 / ) or owns host
 * transactions (Contract 02 / ).
 *
 * Lock order is structural: -acquireLineage: refuses unless the workspace
 * lease is held by this owner. -releaseLeases releases both together.
 */
#import <Foundation/Foundation.h>

@class PCTransactionAdapter;
@protocol PCLineageTeardownTarget <NSObject>
- (BOOL)performQuiescedLineageTeardownWithOperation:(const void *)token reason:(NSString **)reason;
@end
typedef enum {
    PCLineageSegmentNone = 0,
    PCLineageSegmentFirst = 1,
    PCLineageSegmentContinuation = 2,
    PCLineageSegmentInvalid = 3
} PCLineageSegmentKind;

typedef enum {
    PCLineageOwnerOK = 0,
    PCLineageOwnerHeld,              /* live owner; return state, no execution */
    PCLineageOwnerUnsupportedVolume, /* flock not honoured; fail closed */
    PCLineageOwnerSchemaRejected,    /* non-canonical store; no mutation */
    PCLineageOwnerStaleEpoch,        /* fenced write rejected */
    PCLineageOwnerLockOrder,
    PCLineageOwnerNotFound,
    PCLineageOwnerFailed
} PCLineageOwnerStatus;

@interface PCLineageOwner : NSObject
{
    NSString *_historyRoot;
    void *_workspaceLease;           /* pc_ln_lease * */
    void *_lineageLease;             /* pc_ln_lease * */
    NSString *_lineageIdentifier;
    NSString *_segmentIdentifier;
    NSString *_predecessorSegmentIdentifier;
    PCLineageSegmentKind _segmentKind;
    BOOL _leasePairClosing;
    BOOL _leaseReleaseInProgress;
    id<PCLineageTeardownTarget> _teardownCustody;
    PCTransactionAdapter *_teardownAdapter;
    int _teardownPhase; /* 0 not started, 1 started, 2 complete, 3 uncertain */
    BOOL _teardownLineageReleased;
    NSString *_createdUnacquiredLineageIdentifier;   /* G5C4: created under this workspace lease, lineage lease never acquired */
}

- (id)initWithHistoryRoot:(NSString *)historyRoot;
- (NSString *)historyRoot;

/* Workspace execution lease: acquired after binding/preflight acceptance. */
- (PCLineageOwnerStatus)acquireWorkspaceLease:(NSString **)reason;
/* G5C16 SP3 (owner decision 10 Oct, item 1, L1): the same acquisition, plus what THIS attempt durably did, computed per attempt
 * (never from shared state).  *mutation is a pc_refusal_mutation value: an already-held lease advances nothing (NONE, no record);
 * success advanced the epoch (DECLARED, *epochRecord = @"workspace_epoch:<n>"); HELD is NONE and UNSUPPORTED_VOLUME is NONE only
 * when Stage16/ already existed (otherwise the attempt may have created it: UNKNOWN); every other failure is UNKNOWN, because the
 * epoch sidecar may have been renamed before a later step (directory fsync) failed. */
- (BOOL)holdsWorkspaceLease;
- (BOOL)hasLeaseDescriptors;
- (unsigned long long)workspaceEpoch;
- (NSString *)workspaceLockPath;

/* After accepted preflight only. Creates lineage + S1 revision 1. */
/* Preflight the initial commission before acquiring or writing owner state. */
+ (BOOL)initialIntentScopeChangesValid:(NSDictionary *)intent reason:(NSString **)reason;
- (PCLineageOwnerStatus)createLineageWithIntent:(NSDictionary *)intent
                                     identifier:(NSString **)lineageIdentifier
                                         reason:(NSString **)reason;
/* Lineage lease (requires the workspace lease), then a new segment. */
- (PCLineageOwnerStatus)acquireLineage:(NSString *)lineageIdentifier
                                reason:(NSString **)reason;
- (PCLineageOwnerStatus)beginSegment:(NSString **)reason;

- (NSString *)lineageIdentifier;
- (NSString *)segmentIdentifier;
- (NSString *)predecessorSegmentIdentifier;
/* The exact segment-begin result; never classify a missing predecessor independently. */
- (PCLineageSegmentKind)segmentKind;
- (BOOL)holdsLineageLease;
/* the held lineage lease (pc_ln_lease *) for owner stores
 * that fence their writes with the lineage epoch; NULL when not held. */
- (const void *)lineageLeaseHandle;
/* Caller holds this owner's monitor through transaction attachment and open. */
- (const void *)lineageLeaseHandleForTransactionAdmission;
/* C05 X37b: removes the held lineage when it was created for a task that never started (no turn commit, no execution
 * state). Both leases must be held. NO with *reason set when the lineage ran (it is never discarded) or on an I/O
 * failure; nothing is changed in that case. */
- (BOOL)discardUnstartedLineage:(NSString **)reason;
/* G5C4: the same rule for the lineage THIS owner created under its held workspace lease whose lineage lease was then never
 * acquired (acquireLineage: failed).  Only that one identifier is eligible; it is forgotten when its lease is acquired or
 * when the leases are released.  YES when nothing (or nothing any more) needs retiring; NO with *reason set when it could
 * not be retired (it ran, it is held, or I/O) -- nothing is changed in that case. */
- (BOOL)retireCreatedUnacquiredLineage:(NSString **)reason;

/* Canonical TURN_COMMITTED, fenced by the lineage epoch. */
- (PCLineageOwnerStatus)commitTurn:(unsigned int)turn reason:(NSString **)reason;

/* Rev6.1: read the canonical cursor; a BORN lineage (nothing committed yet: pc_ln_cursor_read returns PC_LN_NOT_FOUND by contract, G5C9 CD-1)
 * is readable with turn 0 and no segment.  NO only when the cursor cannot be read (a missing cursor of an existing lineage is SCHEMA_REJECTED, any I/O or
 * parse failure): the base is then genuinely unknown.  *born is YES for the born case. */
- (BOOL)readCursorOrBornForLineage:(NSString *)lineageIdentifier
                              turn:(unsigned int *)turn
                           segment:(NSString **)segmentIdentifier
                              born:(BOOL *)born;

/* Read-only recovery segment of any lineage in this history root (pc_ln_recovery_segment); nil = none. */

/* Read-only latest S1 intent revision of a lineage. */
/* G5C9 CD-3: as above; *damaged = YES when the S1 store exists but cannot be read exactly (never an older revision). */
- (NSDictionary *)latestIntentForLineage:(NSString *)lineageIdentifier
                                revision:(unsigned long *)revision
                                 damaged:(BOOL *)damaged;
/* Exact historical COHERENT revision, or nil when it cannot be established. */
- (NSDictionary *)intentForLineage:(NSString *)lineageIdentifier revision:(unsigned long)revision;

/* Gate 2 J (UNVERIFIED Objective-C): the authenticated user-authorised scope amendments the lineage owner retains, for Charter A6 condition 1
 * ("authenticated user-authorised scope change").  Read-only.  Returns {readable: NSNumber BOOL, revision: unsigned long, entries: NSArray of
 * {deliverable_id, authority_ref_present: BOOL, disposition_ok: BOOL}}.  readable == NO when the lineage or its latest COHERENT intent cannot be
 * read exactly (damaged / missing): the caller must treat that as UNAVAILABLE, never as "no amendment".  An amendment is carried by a COHERENT
 * revision > 1 whose intent holds `authorised_scope_changes`: [{deliverable_id, change: EXCLUDED|REDUCED|REPLACED, user_authority_ref}], a
 * cumulative list (every revision is immutable and retained).  Only host code holding the lineage lease can commit a revision (-reviseIntent:);
 * no model-facing capability writes one, so a model statement can never mint an entry.  NOTE: the WRITER of such revisions (the user's scope
 * revision flow) is not in this tree; until it writes `authorised_scope_changes` every readable lineage reports no entries. */
- (NSDictionary *)authorisedScopeChangesForLineage:(NSString *)lineageIdentifier;

/* S1 revisions (C04 5.4; C13 D-03). Requires the held lineage lease. -reviseIntent: commits revision n+1 as
 * PENDING_OWNER_TRANSITIONS; -markPendingIntentCoherent: makes the pending revision COHERENT (a no-op YES when none is
 * pending). -latestIntentForLineage: returns only the latest COHERENT revision. */
- (BOOL)reviseIntent:(NSDictionary *)intent revision:(unsigned long *)revision reason:(NSString **)reason;
/* Discards a PENDING revision abandoned before its owner transitions began (C04 5.4: before step 5 the previous coherent
 * scope stands). */
- (BOOL)discardAbandonedPendingIntent:(NSString **)reason;
- (BOOL)markPendingIntentCoherent:(NSString **)reason;
/* S19-05: the PENDING S1 revision number, 0 when none (or unreadable). */
- (unsigned long)pendingIntentRevision;

/* Releases the lineage lease, then the workspace lease. Idempotent. */
- (void)releaseLeases;
/* Checked paired release drains an attached foreign operation outside the
 * owner monitor. HELD/uncertain leaves workspace custody in place; the caller
 * must retain this owner and retry or surface that unresolved state. */
- (PCLineageOwnerStatus)releaseLeasesChecked:(BOOL *)released reason:(NSString **)reason;
- (PCLineageOwnerStatus)releaseLeasesWithAdapter:(PCTransactionAdapter *)adapter target:(id<PCLineageTeardownTarget>)target released:(BOOL *)released reason:(NSString **)reason;

/* store-side fence used by the Change Ledger. */
+ (BOOL)epoch:(unsigned long long)epoch
isCurrentForLockPath:(NSString *)lockPath;

+ (NSString *)descriptionForStatus:(PCLineageOwnerStatus)status;
@end
