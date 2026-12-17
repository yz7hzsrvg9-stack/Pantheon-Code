#import <Cocoa/Cocoa.h>

/* G5C16 amend-provenance §5.2 presence discriminator: whether a cited record's file exists, independently of whether it
 * validates.  ABSENT: not a safe identifier, or lstat fails ENOENT/ENOTDIR.  PRESENT: lstat succeeds.  UNREADABLE: lstat
 * fails with any other errno.  Asked only after the validated lookup returned nil. */
typedef enum {
    PCEEvidencePresenceAbsent = 1,
    PCEEvidencePresencePresent = 2,
    PCEEvidencePresenceUnreadable = 3
} PCEEvidencePresence;

@interface PCEpistemicLedger : NSObject
{
    NSString *_storageRoot;
    NSString *_investigationIdentifier;
    NSString *_taskIdentifier;
    NSDictionary *_freshnessEpochs;   /* C13 D-01: Binary Lab owner freshness epochs stamped on new evidence */
    BOOL _authorityHealthy;
    BOOL _recordSameStatusProjection;   /* audit LEDGER-W2-01: set only by the hypothesis projector */

    /* performance-only projection cache. CurrentEvidenceState.plist is
       still the authority-bearing derived validity projection. The cached
       decoded dictionary may be reused only while its on-disk identity is
       unchanged; every write invalidates it immediately. */
    NSDictionary *_currentEvidenceStateReadCache;
    NSDictionary *_currentEvidenceStateReadCacheIdentity;

    /* support-collapse journals found by the most recent replay that
       are committed but not receipted; consumed at the authority boundary. */
    /* G5C16 S5/S6 (owner decision 9 Oct, Ledger): the owner recovery writes made by the most recent -ensureAuthorityReady (the
       authority-mark roll-forward and the support-collapse journal completion): the identifiers of what it committed, and whether
       any of those writes failed or is otherwise unproven.  Read by the mutators' outer methods to declare their refusals. */
    NSMutableArray *_authorityRecoveryRecords;
    BOOL _authorityRecoveryUncertain;

    /* AUTHORITY_READ_SCOPE (operation-scoped, never persistent).
       _authorityMutationGeneration advances on EVERY ledger write attempt.
       While a read scope is open on its owning thread, immutable evidence
       validation summaries and default-budget derived-authority assessments
       are reused only while both the mutation generation and the
       CurrentEvidenceState.plist file identity equal the values captured when
       the memo was keyed.  Closing the outermost scope releases everything. */
    unsigned long _authorityMutationGeneration;
    unsigned int _authorityReadScopeDepth;
    NSThread *_authorityReadScopeThread;
    unsigned long _authorityReadScopeGeneration;
    id _authorityReadScopeProjectionIdentity;   /* RC581 B: NSData of the lstat pcec_file_identity of CurrentEvidenceState.plist */
    NSMutableDictionary *_authorityReadScopeRecordSummaries;
    NSMutableDictionary *_authorityReadScopeAssessments;
    /* RC579.10 efficiency Phase B: FULL validated evidence records reused inside the same open read scope.  Keyed, invalidated
       and released exactly like _authorityReadScopeRecordSummaries (same generation, same CurrentEvidenceState identity, owning
       thread only, released at the outermost endAuthorityReadScope and by every noteAuthorityMutation).  Positive results only;
       never stored or served while an authority-read failure is latched.  Bounded by a non-evicting budget counted in
       record-file bytes (an internal memory limit of one read scope, not an investigative budget). */
    NSMutableDictionary *_authorityReadScopeValidatedRecords;
    unsigned long long _authorityReadScopeValidatedBytes;

    /* PROJECTION_PROVENANCE.  File identity of the
       CurrentEvidenceState.plist this instance last wrote (or last proved equal
       to a replay of append-only history).  Any other identity is foreign and
       must be re-proved against history before it can grant read authority. */
    NSDictionary *_currentEvidenceStateProvenIdentity;
    /* Bounded, disposable presentation of owner-verified invalidations. Never authority. */
    NSDictionary *_scientificCorrectionCue;
    NSDictionary *_scientificCorrectionWitnesses;
    NSData *_scientificCorrectionDirectoryIdentity;
    NSNumber *_scientificCorrectionTransitionMark;
    NSDictionary *_scientificCorrectionPending;
    /* Contract 01 J11: record identifiers of durable scientific state this
       ledger committed since the owner last drained them. */
    NSMutableArray *_declaredScientificCommits;
    NSMutableArray *_declaredDerivedPaths;
    NSString *_ownerMutationTransaction;
    NSString *_ownerMutationLineage;
    NSString *_ownerMutationCapability;
    NSString *_authorityReadFailure;   /* IR1 D-04 */
    NSString *_authorityReadFailurePath;   /* G5C16: the path named by the latched failure (host_facts.path of rule L1) */

    /* G5C12 N-1: IMMUTABLE_EVIDENCE_PROOF_REUSE (instance-scoped, never persistent).
       identifier -> {record identity, object path, object identity, authority summary} for evidence
       records whose full proof (schema, investigation binding, object SHA-256/size) completed with both
       files settled before the proof began.  Reused by history replay only while both identities are
       unchanged and no authority-read failure is latched (PCECImmutableProofReusable).  Born empty with
       the instance (Ledger open = full proof), emptied whenever an authority-read failure latches. */
    NSMutableDictionary *_immutableEvidenceProofs;
    unsigned long _immutableEvidenceProofsCompleted;
    unsigned long _immutableEvidenceProofsReused;
}

- (id)initWithStorageRoot:(NSString *)storageRoot
  investigationIdentifier:(NSString *)investigationIdentifier
            taskIdentifier:(NSString *)taskIdentifier;

/* Contract 01 J11: the record identifiers of evidence admissions and
   append-only state/evidence transitions this ledger has committed since the
   last drain.  Declared by the ledger at its own durable write; never
   inferred by a consumer. */
- (NSArray *)drainDeclaredScientificCommits;
/* The manager binds this only while a journaled owner mutation is executing. */
- (void)setOwnerMutationTransaction:(NSString *)transaction lineage:(NSString *)lineage capability:(NSString *)capability;
/* G5C16 RD-14 (amend-final M3.3 item 2a): for -[PCBinaryLabManager abandonScientificCommitScope].  Drains the declared
   commits (returned; [] when none) and resets the authority-read-failure latch.  No receipt, no revalidation, no write. */
- (NSArray *)abandonDeclaredScientificCommits;
/* G5C16 A.3: the declared commits since the last drain, without draining them. */
- (NSArray *)declaredScientificCommitsSnapshot;
- (NSArray *)declaredDerivedPathsSnapshot;

/* The ledger never trusts supplied hash prose: when
   retainedPath exists, Pantheon recalculates bytes/hash/size itself. */
- (NSDictionary *)recordEvidenceWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                                   sha256:(NSString *)sha256
                             retainedPath:(NSString *)retainedPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage;

/* Evidence-object entry point with optional subject-artifact binding. */
- (NSDictionary *)recordEvidenceWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                             retainedPath:(NSString *)retainedPath
                              subjectPath:(NSString *)subjectPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage;



- (NSDictionary *)createStateItemWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage;

- (NSDictionary *)transitionStateItem:(NSString *)stateItemIdentifier
                             toStatus:(NSString *)status
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences
                              creator:(NSString *)creator
                  successorIdentifier:(NSString *)successorIdentifier
                                error:(NSString **)errorMessage;

/* Create an immutable STATE without granting it current transition authority. */
- (NSDictionary *)createUnpublishedStateItemWithClaim:(NSString *)claim category:(NSString *)category status:(NSString *)status confidence:(NSString *)confidence evidenceReferences:(NSArray *)evidenceReferences dependencyStateItemIdentifiers:(NSArray *)dependencies claimMetadata:(NSDictionary *)metadata creator:(NSString *)creator reason:(NSString *)reason error:(NSString **)errorMessage;
- (NSDictionary *)publishInitialTransitionForStateItem:(NSString *)identifier status:(NSString *)status evidenceReferences:(NSArray *)references creator:(NSString *)creator reason:(NSString *)reason error:(NSString **)errorMessage;
- (int)stateItemPublication:(NSString *)identifier;
/* Reconstruct and validate authority without writing caches or repairing records. */
- (NSDictionary *)readOnlyTransitionAuthoritySnapshot;

- (NSDictionary *)invalidateEvidenceIdentifier:(NSString *)evidenceIdentifier
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                                         error:(NSString **)errorMessage;

/* Retained owner facts, bounded for request presentation; nil means unavailable. */
- (NSDictionary *)scientificCorrectionContinuityCue;

- (NSDictionary *)workingStateWithTokenBudget:(unsigned int)tokenBudget
                   relevantStateItemIdentifiers:(NSArray *)relevantStateItemIdentifiers;

- (NSDictionary *)checkPathwayForStateItemIdentifiers:(NSArray *)stateItemIdentifiers
                                       proposedAction:(NSString *)proposedAction
                              reconsiderationRationale:(NSString *)reconsiderationRationale;

- (NSDictionary *)ledgerItemForIdentifier:(NSString *)identifier;
- (NSDictionary *)stateItemForIdentifier:(NSString *)stateItemIdentifier;
/* G5C7: the derived current status of one state item (nil when absent). */
- (NSString *)currentStatusForStateItemIdentifier:(NSString *)stateItemIdentifier;
/* Component audit C01-01: the reason recorded with the transition that produced the item's current state (nil if unavailable). */
- (NSString *)currentTransitionReasonForStateItemIdentifier:(NSString *)stateItemIdentifier;
- (NSDictionary *)evidenceForIdentifier:(NSString *)evidenceIdentifier;
/* Owner classification and scope for an authenticated evidence kind. */
- (NSDictionary *)citationScopeForEvidenceKind:(NSString *)kind;
/* Informational provenance warning for a validated retained evidence record;
 * this does not invalidate the record or decide a scientific claim. */
+ (NSDictionary *)loaderDiagnosticAttributionWarningForToolResult:(NSDictionary *)envelope;
- (NSDictionary *)loaderDiagnosticAttributionWarningForEvidenceRecord:(NSDictionary *)record;
+ (NSDictionary *)derivativeScopeAdvisoryForQualificationDetails:(NSDictionary *)details;
- (NSDictionary *)derivativeScopeAdvisoryForEvidenceRecord:(NSDictionary *)record;
- (NSArray *)derivativeScopeAdvisoriesForBasisRecord:(NSDictionary *)record;
/* Returns warnings for the concrete premises of a Verification Basis, or nil
 * when those retained premises cannot be read. */
- (NSArray *)loaderDiagnosticAttributionWarningsForBasisRecord:(NSDictionary *)record;
/* 1 in the proven evidence-state projection or reserved in this ledger, 0 in neither, -1 authority unavailable. A reservation is not proof of commit. */
- (int)evidenceIdentifierIssuanceState:(NSString *)evidenceIdentifier;
- (BOOL)isEvidenceIdentifierCurrentlyValid:(NSString *)evidenceIdentifier;
/* Audit INV-01: the evidence's current status in the derived projection (VALID or INVALIDATED), nil when absent or unreadable.
 * Lets a consumer tell an invalidated record (exclude it) from an unavailable projection (do not decide). */
- (NSString *)currentEvidenceStatusForIdentifier:(NSString *)evidenceIdentifier;
/* Audit LEDGER-W2-01: while set, a transition to the item's current status that changes its evidence references or successor
 * is written (not reported unchanged), so a projected revision's facts reach the ledger.  Only the hypothesis projector sets it. */
- (void)setRecordsSameStatusProjectionChanges:(BOOL)records;
- (BOOL)evidenceIdentifierPassesCurrentIntegrity:(NSString *)evidenceIdentifier;
/* RC585 Rev5 (Haiku B4-002): the existing integrity check with its failure code, so a consumer can tell the ledger's own host faults
 * (EVIDENCE_INTEGRITY_FAILED for a corrupt record, EVIDENCE_STATE_UNAVAILABLE, SUBJECT_BINDING_MALFORMED -- the classes
 * verificationIntegrityFaultForReferences: treats as HOST) from a citation the model can correct.  Declaration only; unchanged. */
- (BOOL)evidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode;
/* 1: coherent retained calibration binding, 0: malformed/contradictory,
 * -1: evidence unavailable.  This checks the recorded policy's own digest,
 * not its currency or an assertion of scientific calibration. */
- (int)historicalInstrumentCalibrationBindingIntegrityForEvidenceIdentifier:(NSString *)evidenceIdentifier;
/* RC584 WO-03 (FAM-3): what committing the evidence item `evidenceIdentifier` durably wrote, in the vocabulary of a declared refusal's
 * mutation_records: the identifier itself (a path component of its Evidence and EvidenceObjects files) and the EXACT absolute paths of the
 * two ledger files every evidence commit also updates (the authority high-water mark and the evidence-state projection).  Nothing else. */
- (NSArray *)mutationRecordsForEvidenceIdentifier:(NSString *)evidenceIdentifier;

/* Deterministic verification preflight used by higher-level transactions.
   Returns YES only when every referenced evidence object is current,
   integrity-valid and explicitly verification-eligible. */
- (BOOL)evidenceReferencesSupportVerification:(NSArray *)evidenceReferences;
/* closures O1 step 1 / amend-provenance §5.3: the one implementation (the BOOL selector above calls it).  On NO, *failureCode
   is exactly one of EVIDENCE_REFERENCES_EMPTY, EVIDENCE_RECORD_UNRESOLVED_AFTER_PRECHECK, EVIDENCE_NOT_VERIFICATION_ELIGIBLE,
   EVIDENCE_INTEGRITY_FAILED, EVIDENCE_INVALIDATED, EVIDENCE_STATE_UNAVAILABLE, SUBJECT_BINDING_MALFORMED,
   SUBJECT_HASH_MISMATCH, EVIDENCE_DERIVED_AUTHORITY_NOT_CURRENT, EVIDENCE_INSTRUMENT_CALIBRATION_STALE, and
   *failingIdentifier the failing reference (nil for EVIDENCE_REFERENCES_EMPTY). */
- (BOOL)evidenceReferencesSupportVerification:(NSArray *)evidenceReferences
                            failingIdentifier:(NSString **)failingIdentifier
                                  failureCode:(NSString **)failureCode;
/* G5C16 amend-provenance §5.2 / §5.4 / §5.5: presence of a cited evidence record or state item (see PCEEvidencePresence).
   *path receives the record path, *lstatErrno 0 or the lstat errno; either may be NULL. */
- (PCEEvidencePresence)evidenceRecordPresenceForIdentifier:(NSString *)identifier;
/* YES only for an operating-system read failure; missing or malformed is not assumed unreadable. */
- (BOOL)evidenceRecordTemporarilyUnreadableForIdentifier:(NSString *)identifier;
- (PCEEvidencePresence)evidenceRecordPresenceForIdentifier:(NSString *)identifier path:(NSString **)path lstatErrno:(int *)lstatErrno;
- (PCEEvidencePresence)stateItemRecordPresenceForIdentifier:(NSString *)identifier path:(NSString **)path lstatErrno:(int *)lstatErrno;

/* DERIVED_AUTHORITY_CURRENTNESS.  One shared currentness rule for
   derived authority.  YES only when the evidence is currently VALID and every
   premise it was derived from (Verification Basis concrete evidence,
   EXPERIMENT prior evidence, experimental-tool qualification evidence,
   negative-claim coverage/concrete/candidate evidence) is itself transitively
   current.  isEvidenceIdentifierCurrentlyValid: keeps its per-record meaning;
   terminal-authority consumers use this rule so that invalidating a premise
   withdraws everything derived from it. */
- (BOOL)evidenceIdentifierHasCurrentDerivedAuthority:(NSString *)evidenceIdentifier;
/* The identifier itself plus its transitive derived-authority premises
   (bounded, cycle-safe, validity-independent).  Used where a consumer must
   see premises reached through a cited Verification Basis. */
- (NSArray *)derivedAuthorityPremiseClosureForEvidenceIdentifier:(NSString *)evidenceIdentifier;
/* DERIVED_AUTHORITY_TRAVERSAL_POLICY.  Diagnosable form of the
   shared rule.  premiseBudget is the maximum number of DISTINCT evidence
   objects examined (0 = the documented default policy budget).  No depth
   limit applies.  Exceeding the budget fails closed (status
   PREMISE_BUDGET_EXCEEDED).  Result keys: policy, premiseBudget, current,
   status (CURRENT, NOT_VALID, PREMISE_NOT_CURRENT, MALFORMED_PREMISES,
   PREMISE_CYCLE, PREMISE_BUDGET_EXCEEDED, UNKNOWN_EVIDENCE,
   PROJECTION_UNAVAILABLE), failingEvidenceIdentifier, visitedPremiseObjects.
   derivedAuthorityPremiseClosureForEvidenceIdentifier: returns nil (never a
   truncated list) when the same budget is exceeded. */
- (NSDictionary *)derivedAuthorityAssessmentForEvidenceIdentifier:(NSString *)evidenceIdentifier
                                                    premiseBudget:(unsigned int)premiseBudget;

/* instrument-calibration authority.  Scientific Binary Lab TOOL_RESULT
   evidence created under the calibration registry carries a machine-owned
   policy fingerprint. */
- (NSDictionary *)instrumentCalibrationStateForEvidenceIdentifier:(NSString *)evidenceIdentifier;
- (BOOL)evidenceReferences:(NSArray *)evidenceReferences
    haveCurrentInstrumentCalibrationInStatuses:(NSArray *)allowedStatuses;

- (NSDictionary *)instrumentCalibrationRequalificationSummaryWithLimit:(unsigned int)limit;

/*  Directory-shaped retained artifacts use a
   canonical, bounded tree identity rather than being forced through the
   regular-file hash primitive.  The returned dictionary contains
   manifestVersion, sha256, entryCount and regularFileBytes. */
+ (NSDictionary *)treeManifestIdentityForDirectoryAtPath:(NSString *)directoryPath error:(NSString **)errorMessage;
- (NSDictionary *)treeManifestIdentityForDirectoryAtPath:(NSString *)directoryPath
                                                   error:(NSString **)errorMessage;

/* Return integrity-valid evidence identifiers whose kind is in the supplied
   allowlist.  G5C16 provenance O-5: returns nil (and latches -authorityReadFailure) when the CurrentEvidenceState
   snapshot cannot be read; a caller must treat nil as a host fault, never as "no evidence". */
- (NSArray *)evidenceIdentifiersForKinds:(NSArray *)kinds;
/* 1: at least one retained USER_TEST names request, 0: none, -1: unreadable. Includes invalidated evidence. */
- (int)historicalUserTestEvidenceForRequest:(NSString *)requestIdentifier;
- (int)historicalTargetAbsenceReceiptForKey:(NSString *)key identifier:(NSString **)identifier;

/* AUTHORITY_READ_SCOPE.  Bracket ONE synchronous derivation
   (status/frontier/closure/working-state).  Scopes nest; only the outermost
   end releases the memo.  Every begin MUST be paired with an end on the same
   thread (use @try/@finally).  Any ledger write inside the scope invalidates
   the memo mechanically; a changed CurrentEvidenceState.plist identity does
   too.  Other threads never observe the memo.  No behaviour changes when no
   scope is open. */
- (void)beginAuthorityReadScope;
- (void)endAuthorityReadScope;
/* IR1 D-04 AUTHORITY_READ_FAILURE latch.  A present-but-unreadable authority record (or a present-but-unlistable record
   directory) is never treated as absent: the first such read latches its reason here.  While latched, no authority record is
   written, authority derivations return BINARY_LAB_HOST_OPERATION_FAILED (an existing HOST_INTERNAL code: host incident,
   PAUSED HOST_DEFECT, Resume re-tests), and the Binary Lab owner converts the enclosing capability result to the same code.
   Absent (ENOENT) or empty directories remain valid empty history.  The owner resets the latch at the start of every
   scientific commit scope, so each capability call re-tests from disk.  No lifecycle state is added. */
- (void)resetAuthorityReadFailure;
- (NSString *)authorityReadFailure;
- (BOOL)authorityReadFailureIsTemporaryEvidenceRead;

/* C13 D-01: owner freshness epochs (channel -> epoch) recorded on every evidence object created after this call. */
- (void)setFreshnessEpochs:(NSDictionary *)epochs;
@end

/* EVIDENCE-OWNER READ SERVICE: "this retained GAP currently carries resolution authority".
 * MOVED unchanged from the former orchestrator header (now PCEpistemicRecordStore.h) (Charter "What is removed": the withdrawn-resolution-evidence rule is evidence integrity
 * and is moved, not deleted; blueprint S5).  GAP_RESOLUTION_AUTHORITY_CURRENTNESS is a pure function of the retained gap and this ledger:
 *   the gap carries its resolution record (status RESOLVED with its typed resolution_basis)
 *   AND every resolution_basis.evidence_refs item has current derived authority (-evidenceIdentifierHasCurrentDerivedAuthority:).
 * A nil ledger fails closed.  PCEpistemicGapHasResolutionRecord is the record predicate only; it is never read as "current".
 * PCEpistemicGapHasNoncanonicalTerminalRecord identifies a gap whose terminal status lacks its typed record: such a record is not
 * canonical and is rejected, never requalified.  PCEpistemicGapResolutionUncited: a resolution that cites no evidence carries no
 * evidence authority, so it is never "current" and, having had none, can never be "withdrawn".  These predicates only read; they
 * refuse nothing and are information for the model and for A6 (a claimed result contradicted by retained facts). */
BOOL PCEpistemicGapHasResolutionRecord(NSDictionary *gap);
BOOL PCEpistemicGapHasNoncanonicalTerminalRecord(NSDictionary *gap);
BOOL PCEpistemicGapResolutionUncited(NSDictionary *gap);
BOOL PCEpistemicGapResolutionAuthorityCurrent(NSDictionary *gap, PCEpistemicLedger *ledger);

/* RC579.4 diagnostics only (never read for authority): process-wide per-turn cost slots, filled by the owners' hot paths and
 * taken once per turn by the Session's host-timing line. */
enum { PC_HP_BL_FILE_READ = 0, PC_HP_EPI_FILE_READ, PC_HP_SCI_PROJECTION, PC_HP_COMMIT_PREPARE, PC_HP_COMMIT_LINEAGE,
       PC_HP_COMMIT_LIVENESS_DONE, PC_HP_COMMIT_RESOURCE, PC_HP_COMMIT_MIRROR, PC_HP_WORKING_STATE, PC_HP_ARB_STOPPED, PC_HP_ARB_SNAPSHOT, PC_HP_INTAKE,
       PC_HP_L_VALIDATE, PC_HP_L_INTEGRITY, PC_HP_L_KINDS, PC_HP_L_VERIFIED, PC_HP_L_DERIVED, PC_HP_L_SUBJECT_HASH,
       /* RC579.10 efficiency diagnostics (own qualification boundary; emitted on separate "host cost (eff)" lines so the RC579.4
        * lines stay byte-comparable).  PC_HP_L_VALIDATE now counts COLD full validations only; scope-memo hits are E_MEMO_HIT. */
       PC_HP_E_RECORD_READ, PC_HP_E_RECORD_PARSE, PC_HP_E_OBJECT_HASH, PC_HP_E_MEMO_HIT, PC_HP_E_SCOPED_CALL, PC_HP_E_UNSCOPED_CALL,
       PC_HP_E_MEMO_INVALIDATE, PC_HP_E_MEMO_DECLINED, PC_HP_E_MEMO_PEAK, PC_HP_E_PROOF_HIT, PC_HP_E_PROOF_MISS, PC_HP_E_LATCH,
       /* Conductor (S6) diagnostics: a provider round trip (count, seconds, bytes exchanged) and a process-memory gauge (count++, bytes =
        * running maximum of resident bytes; use PCHostPerfMax).  Information for the model and the operator; never read for authority. */
       PC_HP_PROVIDER_TIMING, PC_HP_PROCESS_MEMORY,
       PC_HP_SLOT_COUNT };
#define PC_HP_LEGACY_SLOT_COUNT (PC_HP_L_SUBJECT_HASH + 1)
#ifdef __cplusplus
extern "C" {
#endif
void PCHostPerfAdd(int slot, double seconds, unsigned long long bytes);
/* RC579.10: a gauge slot (count++, bytes = running maximum) for peak values such as the scope memo's cached bytes. */
void PCHostPerfMax(int slot, unsigned long long bytes);
#ifdef __cplusplus
}
#endif
