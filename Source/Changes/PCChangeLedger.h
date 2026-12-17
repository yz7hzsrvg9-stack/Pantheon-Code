#import <Cocoa/Cocoa.h>

/* G5C16 B-17 / B-18 (provenance Part B): the ledger's own path predicates, exported so the executor's revert_file
 * precheck applies exactly these functions (not copies).
 * PCLedgerRelativePathLexicallySafe: NO for a non-string, empty or absolute path, or any ".", ".." or empty component.
 * PCLedgerResolvedWorkspacePath: the symlink-resolved absolute path of root/relative, or nil when it is not lexically
 * safe or resolves outside root (root as the ledger holds it: standardized, symlinks resolved). */
BOOL PCLedgerRelativePathLexicallySafe(id value);
NSString *PCLedgerResolvedWorkspacePath(NSString *workspaceRoot, NSString *relativePath);
BOOL PCLedgerRelativePathResolvesInsideWorkspace(NSString *workspaceRoot, NSString *relativePath);

/* G5C17 (R04): the observer of a new task's binding.  beginTaskWithName calls -changeLedger:willPublishNewTask:error: after the
 * task manifest and active-edit journal are durable and before the task is published.  NO refuses edit authority.  A refusal
 * error may set binding_proven_unbound only when the task is demonstrably not named; otherwise the task is preserved.  Assign, not retain: the owner clears it before releasing the ledger. */
@protocol PCChangeLedgerTaskBindingDelegate
- (BOOL)changeLedger:(id)ledger willPublishNewTask:(NSString *)taskIdentifier error:(NSError **)error;
/* RC584 WO-03 (FAM-3): the durable records the binding wrote DURING that willPublish call, as exact absolute paths (nil/empty when it wrote
 * none, e.g. S12 already named the task).  The ledger attests them with the three records of its own task creation, so a refusal that
 * follows a task creation declares every write the same call made.  Called once, immediately after a YES from willPublishNewTask. */
- (NSArray *)changeLedger:(id)ledger bindingMutationRecordsForTask:(NSString *)taskIdentifier;
@end

@interface PCChangeLedger : NSObject
{
    NSString *_workspaceRoot;
    NSString *_workspaceIdentifier;
    NSString *_currentTaskPath;
    NSString *_currentTaskIdentifier;
    NSMutableArray *_activeEditIdentifiers;
    /* workspace execution-lease fence. Every
     * mutation must carry the current workspace-lease epoch. */
    NSString *_executionFenceLockPath;
    unsigned long long _executionFenceEpoch;
    /* mutation provenance. Recorded with each retained edit; never
     * consulted for any decision. nil when the writer holds the workspace
     * lease only (a user-initiated revert). */
    NSString *_executionFenceLineageIdentifier;
    NSString *_executionFenceSegmentIdentifier;
    id _taskBindingDelegate;
    NSArray *_taskBindingRecords;   /* RC584 WO-03: the binding delegate's own writes for the task this ledger created */
}

@property (readonly, copy) NSString *workspaceRoot;
@property (readonly, copy) NSString *currentTaskPath;
@property (readonly, copy) NSString *currentTaskIdentifier;
- (void)setTaskBindingDelegate:(id)delegate;

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;

/*
 * The one workspace-lease fence. A writer
 * installs the lock path and the workspace execution epoch it holds; every
 * mutating method below rejects (error code 124, before any change) unless
 * that epoch is still current for the lock path.  A rejection is the fence working;
 * it is not an execution-lifecycle outcome.
 */
- (void)setExecutionFenceLockPath:(NSString *)lockPath
                            epoch:(unsigned long long)epoch
                lineageIdentifier:(NSString *)lineageIdentifier
                segmentIdentifier:(NSString *)segmentIdentifier;
- (void)clearExecutionFence;
/* The single stale-epoch gate. NO with error code 124 when the installed
 * epoch is absent or no longer current. Mutates nothing. */
- (BOOL)requireCurrentExecutionEpoch:(NSError **)error;

/* Exact durable owner-write paths emitted by successful task creation.
 * The caller may declare these records only for a newly created task in
 * its current call; unrelated writes remain subject to journal checking. */
- (NSArray *)taskCreationMutationRecords;

- (BOOL)beginTaskWithName:(NSString *)name error:(NSError **)error;

/*
 * task identity/recovery. Supplying an identifier lets the agent
 * lifecycle and retain ledger refer to the same durable task.
 */
- (BOOL)beginTaskWithName:(NSString *)name
               identifier:(NSString *)identifier
                    error:(NSError **)error;

- (BOOL)loadTaskWithIdentifier:(NSString *)identifier
                         error:(NSError **)error;
/* Explicit fenced recovery admission; ordinary load remains read-only. */
- (BOOL)loadTaskForRecoveryWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (BOOL)loadTaskForRecoveryWithIdentifier:(NSString *)identifier mutationRecords:(NSMutableArray *)effects error:(NSError **)error;

/* ordinary load is read-only. Interrupted revert recovery is
 * an explicit mutation and therefore requires the current workspace epoch.
 * it FAILS CLOSED. NO is returned (error domain PantheonCode.ChangeLedger, code 126,
 * change_ledger_truth_state REVERT_INTENT_UNRECOVERABLE, unrecoverable_operations = [...]) while any
 * interrupted revert cannot be rolled back safely; the evidence is left untouched and the call is
 * idempotent. Every revert method below runs this first. */
- (BOOL)recoverInterruptedRevertOperationsForCurrentTask:(NSError **)error;

/* Revalidate cached task path/identifier plus durable manifest and active-edit
 * journal before any caller treats the loaded task as continuing mutation authority. */
- (BOOL)revalidateCurrentTaskAuthority:(NSError **)error;

/* read-only retained-change presentation. */
- (NSString *)mostRecentTaskIdentifier;
/* G5C9 CD-9: nil with an error when the task store is damaged (never an older task in its place). */
- (NSString *)mostRecentTaskIdentifierWithError:(NSError **)error;
- (NSArray *)currentTaskEditSummaries;
/* Completed edit metadata for every task in this workspace incarnation (read-only).
 * Used to prove a file postcondition that a predecessor segment established. */
/* IR1 T-04: read-only, non-authority projection of the current task's edits (list_task_changes). */
- (NSDictionary *)taskChangesProjectionIncludingDiffs:(BOOL)includeDiffs;

/*
 * qualification correction: durable Changes history.
 * Returns every retained task for the active workspace without changing
 * the ledger's currently loaded task. Each item contains:
 *   manifest, edits, checkpoints, taskIdentifier, isLatestTask.
 */
- (NSArray *)workspaceChangeHistories;
- (NSArray *)workspaceChangeHistoriesWithFailure:(NSString **)failure;

/* Source checkpoints captured after successful Builds; not proof of compiler inputs. */
- (NSArray *)currentTaskCheckpointSummaries;
/* Read-only exact Build checkpoint lookup; nil without error means none was retained. */
- (NSString *)confirmedCheckpointForBuildIdentifier:(NSString *)buildIdentifier mutationRecords:(NSMutableArray *)records summaryConfirmed:(BOOL *)summaryConfirmed error:(NSError **)error;
- (NSString *)createCheckpointForSuccessfulBuildResult:(NSDictionary *)buildResult
                                               created:(BOOL *)created
                                                 error:(NSError **)error;
- (BOOL)revertToCheckpointWithIdentifier:(NSString *)checkpointIdentifier
                                   error:(NSError **)error;

/* Task-start retention. The first snapshot of a path wins for task rollback. */
- (BOOL)snapshotFileAtPath:(NSString *)path error:(NSError **)error;

/*
 * Retention that also records the transaction's intended result
 * SHA-256.  Until recordEditIdentifier: lands, the retained original and the
 * intended result are the only workspace states the pending edit can explain;
 * every revert/rollback of a pending edit is bound to exactly those two.
 */
- (NSString *)retainFileForEditAtPath:(NSString *)path
                         originalHash:(NSString *)originalHash
                   intendedResultHash:(NSString *)intendedResultHash
                                error:(NSError **)error;

/*
 * Withdraw the most recent retained edit when the workspace is proven
 * to still hold its retained original (the transaction never applied).  The
 * workspace is not touched.
 */
- (BOOL)abandonUnappliedEditIdentifier:(NSString *)editIdentifier
                                 error:(NSError **)error;
/* Audit DEV-01/DEV-04: withdraw the most recent retained edit that the still-running transaction proves it never wrote (it refused
 * before its rename), whatever the file now holds: someone else's save is theirs and is left exactly as it is. */
- (BOOL)abandonNeverWrittenEditIdentifier:(NSString *)editIdentifier
                                    error:(NSError **)error;

/*
 * F02 PENDING_EDIT_RECONCILIATION: the Change Ledger is the durable
 * authority for every agent source edit, so it alone decides what an edit
 * that retained its original but never recorded an outcome (process death or
 * a failed transaction) did to the workspace.  For each such pending edit the
 * observed state of its path (the next active edit's recorded original, or
 * the file itself) is compared with the two states the edit explains:
 *   intended result -> INTENDED_BYTES_LANDED: the outcome is recorded;
 *   retained original -> ORIGINAL_BYTES_REMAIN: the edit is withdrawn;
 *   anything else -> UNEXPLAINED: nothing is changed and the call fails with
 *   change_ledger_truth_state PENDING_EDIT_DIVERGENT.
 * Idempotent: a reconciled edit is no longer pending.  Requires the current
 * workspace execution epoch.  On success returns
 * {landed: [editIdentifier...], withdrawn: [editIdentifier...]}.
 */
- (NSDictionary *)reconcilePendingEdits:(NSError **)error;

- (BOOL)recordEditIdentifier:(NSString *)editIdentifier
                        path:(NSString *)path
                originalHash:(NSString *)originalHash
                  resultHash:(NSString *)resultHash
                        diff:(NSString *)diff
                       error:(NSError **)error;

/* Confirmed in-call mutation records, including partial recovery effects. */
- (BOOL)revertToCheckpointWithIdentifier:(NSString *)identifier mutationRecords:(NSMutableArray *)effects error:(NSError **)error;
- (BOOL)revertLastEditWithMutationRecords:(NSMutableArray *)effects error:(NSError **)error;
- (BOOL)revertFileAtRelativePath:(NSString *)path mutationRecords:(NSMutableArray *)effects error:(NSError **)error;
- (BOOL)revertCurrentTaskWithMutationRecords:(NSMutableArray *)effects error:(NSError **)error;
- (BOOL)revertLastEdit:(NSError **)error;
- (BOOL)revertFileAtRelativePath:(NSString *)relativePath error:(NSError **)error;
- (BOOL)revertCurrentTask:(NSError **)error;

- (NSString *)relativePathForWorkspaceFile:(NSString *)path;

@end
