/*
 * PCTransactionAdapter.h — Objective-C boundary for the canonical Contract 02 engine.
 *
 * The Objective-C boundary of the single Contract 02 engine
 * (PCTransactionCore). It flattens a model call into declared (dotted)
 * field paths with canonical values, invokes the engine, and renders the
 * canonical result envelope (C02 §3) as a dictionary. It owns no
 * transaction semantics of its own.
 *
 * One adapter exists per bound lineage; it opens the engine on the lineage
 * lease held by PCLineageOwner (every journal/ledger write is fenced by the
 * lineage epoch) and must be closed before that lease is released.
 * Manual retain/release; Mac OS X 10.5 SDK.
 */
#import <Foundation/Foundation.h>

@class PCLineageOwner;


@interface PCTransactionAdapter : NSObject
{
    void *_engine;                    /* pc_tx_engine * */
    void *_leaseOperationGuard;       /* attached to the retained lineage owner */
    BOOL _leaseClosing;
    id _executorBindingOwner, _intentBindingOwner;
    PCLineageOwner *_owner;
    NSDictionary *_lastKernelResult;
    BOOL _armedRecoveryComplete;          /* C14-11: the boundary's recovery prerequisite has been met */
    NSMutableArray *_hostDiagnostics;     /* G5C16 D2: REGISTRY_GAP records not yet drained by the Session */
    NSDictionary *_lastBoundaryDefect;    /* G5C16 R11: {code, record} of the last boundary operation's C02 host invariant */
    NSDictionary *_numericIssues;         /* transient decoded key/index facts for this call */
    NSDictionary *_callContext;           /* G5C16 D2: the Session's per-call context (turn, call_id, ...) */
}

- (id)initWithLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason;

/* pc_tx_engine * for scientific owners registering capabilities,
 * and providers. NULL after -close. */
- (void *)engine;

/* Verify a retained completed-negative test against its exact command owner;
 * the caller must separately prove the fenced result receipt. */
+ (BOOL)verifyRetainedCompletedNegativeTest:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                   lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash;
+ (BOOL)verifyRetainedCompletedNegativeCommand:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                       lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash;
+ (BOOL)verifyRetainedCompletedTestTargetBuild:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                      lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash;

/* The one canonical call. Always returns a complete §3 envelope. */
- (NSDictionary *)invokeCapability:(NSString *)capability
                         arguments:(NSDictionary *)arguments;

/* The one canonical boundary for a model-facing capability that its specialist owner executes directly (provenance A.4.1 as
 * amended by amend-contract §1.4, amend-provenance §3.3, §7.4 and amend-final M3.4).  `result` is the specialist's own result;
 * the return value is that result completed with the Contract 02 envelope fields.  The refusal is classified by the EMITTER's
 * declaration (provenance, disposition, mutation, mutation_records, invariant, host_facts, emitter); the registry only
 * verifies (REFUSAL_CLASS_CONTRADICTION on a mismatch).  A refusal whose code the registry does not cover for this capability
 * continues as a typed CAPABILITY_ADMISSIBILITY_DENIAL only when the D2 predicate S1-S4 holds (a REGISTRY_GAP record is queued
 * for -drainHostDiagnostics); otherwise it is HOST_INCONSISTENCY with REFUSAL_NOT_MODEL_ATTRIBUTED / REFUSAL_PROVENANCE_MISSING /
 * REFUSAL_ADMISSION_UNCERTAIN / REFUSAL_MUTATION_UNCERTAIN (+ sub_reason) / REFUSAL_REGISTRY_COVERAGE / REFUSAL_CLASS_CONTRADICTION,
 * whose host_facts carry the REGISTRY_GAP record plus failing_fact.  A name with no authority row: the gateway's own
 * CAPABILITY_NOT_ADVERTISED / TOOL_EXPLICITLY_PROHIBITED_BY_USER refusal crosses as `$UNKNOWN_CAPABILITY` (disposition 6); any
 * other row-less result is HOST CAPABILITY_ROW_MISSING_FOR_ADMITTED_CALL.  A result that is not a dictionary is HOST KERNEL_FAILURE_WITHOUT_CODE
 * (invariant CAPABILITY_RESULT_IS_DICTIONARY; a capability that is not a string crosses as the row-less name).  An APPLIED transaction capability (crossing token) is
 * returned unchanged.
 * `context` (may be nil; every key optional, absent = the fail-closed value):
 *   journal_seq_before   NSNumber unsigned long: pc_mj_last_seq() immediately before dispatch      (S3(d))
 *   journal_seq_after    NSNumber unsigned long: pc_mj_last_seq() after dispatch, before retention   (S3(d))
 *   journal_depth_after  NSNumber unsigned int: pc_mj_depth() after dispatch                       (S3(d))
 *   turn                 NSNumber: the C05 decision ordinal of the call                             (REGISTRY_GAP record)
 *   call_id              NSString: the provider call id                                             (REGISTRY_GAP record)
 *   source_tree_fingerprint  NSString: PC_SOURCE_TREE_FINGERPRINT (PCSourceTreeFingerprint.h)          (REGISTRY_GAP record) */
- (NSDictionary *)envelopeForDirectCapability:(NSString *)capability
                                    arguments:(NSDictionary *)arguments
                                       result:(NSDictionary *)result
                                      context:(NSDictionary *)context;
/* G5C16 D2 (provenance A.4.4): the REGISTRY_GAP records produced since the last drain, oldest first, and clears them.  Each:
 * {kind:"REGISTRY_GAP", gap, code, capability, emitter, provenance, emitter_disposition, route:"DIRECT"|"STEP",
 *  transaction_id, step, turn, call_id, argument_fingerprint (SHA-256 hex of canonicalStringForValue(arguments)),
 *  registry_row ({disposition, advertised, refusing_csv} or {}), host_cache_writes, source_tree_fingerprint,
 *  first_seen_turn (= turn), occurrence_count (= 1)}.
 * The Session appends them to hostDiagnostics[] (task.plist, export), deduplicating by (code, capability, gap) within the
 * lineage: a repeat increments occurrence_count and keeps first_seen_turn.  Never pauses the run. */
- (NSArray *)drainHostDiagnostics;
/* Queue a REGISTRY_GAP record produced by the journaled route (the intent layer); same shape. */
- (void)noteHostDiagnostic:(NSDictionary *)record;
/* G5C16 D2: the Session sets the per-call context before dispatching each model call (keys as `context` above: turn, call_id,
 * source_tree_fingerprint; the journal bracket keys are read only from the crossing's own context).  The journaled route's
 * REGISTRY_GAP records take turn / call_id from it.  nil clears it. */
- (void)setNumericIssues:(NSDictionary *)issues;
- (void)setCurrentCallContext:(NSDictionary *)context;
- (NSDictionary *)currentCallContext;
/* G5C16 D2 (provenance A.4.4): the ONE S1-S4 evaluation and REGISTRY_GAP record, shared with the journaled route.
 * `verdict` is a pc_rr_verdict; `journal` the call's mutation_journal dictionary (keys of PCMutationJournalDictionary) or the
 * step io summary; haveBracket NO = the journal cannot be proven this call's (fails S3(d)).  Returns nil when S1-S4 hold,
 * otherwise the HOST_DEFECT code (*subReason the S3 sub_reason, "" otherwise). */
+ (NSString *)registryGapHostDefectForResult:(NSDictionary *)result code:(NSString *)code capability:(NSString *)capability
                                     verdict:(int)verdict admitted:(BOOL)admitted journal:(NSDictionary *)journal
                                 haveBracket:(BOOL)haveBracket before:(unsigned long)before after:(unsigned long)after
                                  depthAfter:(unsigned long)depthAfter subReason:(NSString **)subReason;
+ (NSMutableDictionary *)registryGapRecordForResult:(NSDictionary *)result code:(NSString *)code capability:(NSString *)capability
                                                gap:(NSString *)gap route:(NSString *)route transaction:(NSString *)transactionID
                                               step:(int)step arguments:(NSDictionary *)arguments journal:(NSDictionary *)journal
                                            context:(NSDictionary *)context;

/* G5C16 R5 (mechanisms §1.4 item 4): installs the turn offer in the C02 engine (pc_tx_set_offer).  `absence` holds one byte per
 * canonical capability (PCCanonicalCapabilityAuthorityCount(), index order of PCCanonicalCapabilityAuthorityNameAt): 0 = offered
 * and admissible, else a pc_tx_absence reason.  MUST be called after every engine open (this adapter's init) and whenever the
 * turn offer changes; without it every guard-refusal opening is HOST_INCONSISTENCY OFFER_NOT_INSTALLED.
 * Returns 1 installed, 0 refused (bad length/reason; the previous offer stays), -1 a durable C02 write failed. */
- (int)setOfferRevision:(unsigned long)revision absence:(NSData *)absence;
- (BOOL)offerInstalled;
- (unsigned long)offerRevision;
/* The installed offer's absence reason for one capability (pc_tx_absence: 0 = offered); -1 = no offer installed or no
 * authority row (the VERIFIED_BUILD provider, amend-final M1.2 row 0, reads absence[build_project] / absence[apply_patch]). */
- (int)offerAbsenceForCapability:(NSString *)capability;

/* G5C16 R6 (mechanisms §2.2.2): registers every canonical record not already registered (journaled ones are skipped) as a
 * DIRECT C02 capability for typed admission: fields and presentation derived mechanically by
 * +[PCCapabilityRegistry fieldSpecsForCanonicalRecord:count:] / +fieldPresentationForCanonicalRecord:count:.  Called once per
 * engine open by the Session.  NO (with *reason) = a host invariant: the engine open must fail closed. */
- (BOOL)registerDirectCapabilitiesFromCanonicalRecords:(NSArray *)records reason:(NSString **)reason;
/* G5C16 R6 (mechanisms §2.2.3-§2.2.5): typed admission of a DIRECT capability's raw model arguments before dispatch
 * (pc_tx_admit_direct, one input builder shared with -invokeCapability:arguments:).  nil = admitted (dispatch; the slot is
 * consumed by the next -envelopeForDirectCapability:... for the same capability).  Otherwise the complete envelope to return at
 * once as the tool result (MALFORMED with deficiencies and the INPUT_CORRECTION event and a crossing token; or
 * HOST_INCONSISTENCY / RESOURCE_BOUND); nothing may be dispatched. */
- (NSDictionary *)admitDirectArguments:(NSDictionary *)arguments forCapability:(NSString *)capability;

/* Every boundary API returns NO when the lineage's Contract 02 state did
 * not become durable (or recovery found divergent/unrecoverable work); the
 * caller must fail closed. `reason` is human-readable only. */
/* C02 §7.4: before every model turn. */
- (BOOL)reconcileBeforeModelTurn:(NSString **)reason;
/* C02 §5.1: one completed model decision (abandonment clock E). */
- (BOOL)modelDecisionCompletedForTurn:(unsigned long)turn reason:(NSString **)reason;
- (BOOL)pendingModelDecisionTurn:(unsigned long *)turn;
/* C02 §7.4/§8 and C04 §4 step 2 (C14-11): the one canonical boundary operation.  It first ensures its prerequisite,
 * ARMED-step recovery (origin INTERNAL; adopt exact commits, refuse divergent/unrecoverable work), then reconciles
 * the obligation scopes.  Recovery is internal to this operation: there is no separately callable recovery route.
 * NO (with *reason) when recovery failed or the reconciliation did not become durable. */
- (BOOL)reconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason;
/* G5C16 R11: {code, record} of the last boundary operation (reconcileBeforeModelTurn:, modelDecisionCompletedForTurn:reason:,
 * reconcileScopesAtBoundary:reason:) whose envelope carried a C02 host invariant record (env defect_facts, "key=value\n" with
 * lifecycle_key=C02:<CODE>, invariant, sub_reason, context), e.g. OBLIGATION_OWNER_MISSING (pc_tx_model_decision_completed -2);
 * nil when the last one carried none. */
- (NSDictionary *)lastBoundaryDefect;
/* Does not run owner steps. The caller must first bind this recovered
 * transaction to the exact interrupted call and validate its owner receipt. */
- (NSDictionary *)finishRecoveredAppliedTransaction:(NSString *)transaction reason:(NSString **)reason;
/* Returns the original failed outcome after exact owner proof and retirement;
 * it never runs an owner step or takes the successful recovery fallback. */
- (NSDictionary *)finishCompletedRefusalTransaction:(NSString *)transaction reason:(NSString **)reason;
/* Early scientific-owner binding must not mistake a completed failed receipt
 * for an unattributed effect. Uses the same core finisher; never runs owners. */
- (BOOL)retireCompletedRefusalsBeforeOwnerBinding:(NSString **)reason;
/* Only the gateway holding this exact ordinary operation may continue its
 * already-admitted recovered call. */
- (NSDictionary *)continueRecoveredReconciliation:(NSString *)transaction expectedCall:(NSDictionary *)expected operation:(const void *)token reason:(NSString **)reason;
- (NSDictionary *)recoveredRevisionForTransaction:(NSString *)transaction expectedCall:(NSDictionary *)expected;
/* Kernel result of the step that just refused; attached to the envelope
 * as `kernel_result` so no prose needs to be parsed. Step callbacks only. */
- (void)setLastKernelResult:(NSDictionary *)kernelResult;

- (void)close;
/* NO retains engine, guard and owner custody for a later checked retry.
 * Direct users must detach registered binding owners before closing and must
 * retain an externally reachable owner until checked close succeeds. */
- (BOOL)closeChecked:(NSString **)reason;
/* token points to a pc_ln_operation_token; successful begin retains this
 * adapter until a successful end. An abandoned operation remains quarantined. */
- (BOOL)beginLeaseOperation:(void *)token reason:(NSString **)reason;
- (BOOL)closeLeaseAdmissionForOwner:(PCLineageOwner *)owner;
/* ticket points to this thread's drained pc_ln_release_ticket. */
- (BOOL)beginLeaseTeardown:(const void *)ticket token:(void *)token reason:(NSString **)reason;
- (BOOL)endLeaseOperation:(void *)token reason:(NSString **)reason;
/* Abandon keeps this adapter and its owner in quarantine. */
- (BOOL)abandonLeaseOperation:(void *)token reason:(NSString **)reason;
- (BOOL)restrictLeaseOperationToPublication:(const void *)token;
- (BOOL)isCurrentLeaseTeardown;
- (BOOL)validateLeaseOperation:(const void *)token allowTeardown:(BOOL)allowTeardown;
- (BOOL)reserveExecutorBindingOwner:(id)owner operation:(const void *)token;
- (BOOL)clearExecutorBindingOwner:(id)owner operation:(const void *)token;
- (BOOL)reserveIntentBindingOwner:(id)owner operation:(const void *)token;
- (BOOL)clearIntentBindingOwner:(id)owner operation:(const void *)token;

/* Canonical, key-sorted JSON used for identity and amendment comparison. */
+ (NSString *)canonicalStringForValue:(id)value;
+ (NSString *)sha256ForString:(NSString *)value;
+ (BOOL)revisionOrigin:(NSDictionary *)origin matchesCanonicalArguments:(NSString *)canonical;
+ (BOOL)revisionPreparation:(NSDictionary *)prepared matchesResolvedArguments:(NSDictionary *)arguments originalArguments:(NSDictionary *)original;
/* RC584 WO-01B: is `value` the sentinel `kind` (a pc_tx_sentinel; `integer` for PC_TX_SENTINEL_INTEGER)?  The ONE answer, taken from C02
 * (pc_tx_presented_value_is_sentinel): both the adapter's sentinel stripper and the gateway's schema resolver ask here, so a value the
 * engine admits as the sentinel (a whitespace-only string for the empty-string sentinel) is resolved to "absent" for the owner too. */
+ (BOOL)value:(id)value isDeclaredSentinel:(int)kind integer:(long)integer;
/* malloc'd canonical JSON for engine step blobs / results. */
+ (char *)newBlobForValue:(id)value;
+ (id)valueFromBlob:(const char *)blob;
/* Rebuilds the call arguments retained by a journaled transaction
 * (pc_tx_txn *) from its top-level field values. */
+ (NSDictionary *)argumentsOfTransaction:(const void *)transaction;
/* G5C16 PD-11 (mechanisms §2.3 "the executor maps the sentinel to absent in its one place", amend-contract §2.4): the same
 * arguments as an owner reads them -- every value equal to the sentinel its path declares in `capability`'s presentation
 * (pc_tx_capability *) is absent, at every listed path ("a", "a.b", "a[].b").  C02 already records top-level sentinels as
 * absent (pc_tx_value_is_sentinel); this also removes nested ones from their parent objects.  capability NULL = as above. */
+ (NSDictionary *)argumentsOfTransaction:(const void *)transaction capability:(const void *)capability;
/* Parsed result blob of one step of a journaled transaction. */
+ (id)resultOfTransaction:(const void *)transaction step:(int)step;
/* C14-02: the one rule for presenting an owner's own result beside a C02 envelope (direct and journaled alike):
 * on APPLIED the owner keeps its payload/status keys and the envelope keeps dependencies, scientific_commit and the
 * outcome class; on refusal the owner's facts and prose are carried unread beside the envelope. */
+ (NSDictionary *)userTestPublicationDisclosure:(NSDictionary *)envelope;
+ (NSDictionary *)envelope:(NSDictionary *)rendered mergedWithOwnerResult:(NSDictionary *)result;
/* C14-02: copies an owner's structured dependency declaration into a step's io (pc_tx_step_io *). */
+ (BOOL)copyOwnerDependenciesFromResult:(NSDictionary *)result toStepIO:(void *)io failure:(NSString **)failure;
@end

/* RC584 WO-03 (FAM-3): the mutation-integrity check itself (A.4.3, amend-provenance §7.4), exported unchanged so the qualification suite can
 * prove it still fires.  YES = the journal of THIS call contradicts the refusal's declared mutation.  A declared absolute path is matched
 * exactly (never as a prefix); any other declared record id is matched as a path component. */
BOOL PCTXPathNamesRecord(NSString *path, NSString *recordName);   /* Rev5 closure W1-25-005 (host-tested) */
BOOL PCTXMutationContradicted(NSDictionary *result, NSDictionary *journal, BOOL thisCall, NSArray **unlisted);

/* RC584 WO-14a (F-014a): the identity form of a canonical target.  A target below PC_TX_TEXT bytes is returned as it is; a longer one is
 * "<printable prefix of at most 160 bytes, cut at a composed-character boundary>#sha256:<digest of the whole value>".  Exported for the unit test. */
NSString *PCTXBoundedTargetIdentity(NSString *target);
