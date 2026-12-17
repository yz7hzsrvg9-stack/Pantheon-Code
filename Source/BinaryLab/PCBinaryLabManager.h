#import <Cocoa/Cocoa.h>
#import "../Stage16/PCLineageOwner.h"

extern NSDictionary *PCBinaryLabCurrentEvidenceRequestPresentation(NSDictionary *payload);
extern NSDictionary *PCBinaryLabCurrentAcquisitionPlanPresentation(NSDictionary *payload);
extern NSDictionary *PCBinaryLabCurrentAcquisitionEnvelopePresentation(NSDictionary *envelope);

@class PCEpistemicLedger;
@class PCEpistemicRecordStore;

/* Opaque owner-produced Local-Material determination; consumers read it, only the Manager creates or commits one. */

/* Rev6.5 I1 (David 31 Oct): host-owned bookkeeping for acquisition evidence items -- the one canonical implementation, used by the
 * intent layer and by the plan derivation.  For each actionable item (REQUIRED_NOW, HIGH_PROBABILITY_NEXT, CHEAP_OPPORTUNISTIC, no
 * carry_forward_contract_id) whose workspace_relative_path is the "" sentinel or absent, the path is derived from the model's evidence_type,
 * target_path and collection_phase (pc_acq_derive_item_workspace_path); paths the model stated itself are reserved first, so a derived path
 * never collides with one of hers.  For a read-only evidence type whose acquisition_action is "" or absent, the host's narrative is
 * supplied.  the model's stated values are never changed.  An item whose path cannot be derived (no closed evidence_type, unsafe target_path)
 * is returned unchanged (no field of it is derived), so the existing A1 checks report it.  Each derivation is appended to normalizations (may be nil) as
 * WORKSPACE_PATH_DERIVED / ACQUISITION_ACTION_DERIVED.  Pure and deterministic: the same items always give the same result. */
NSArray *PCBLItemsWithHostBookkeeping(NSArray *items, NSMutableArray *normalizations);
/* C14-02: the Binary Lab C02 client that supplies an owner scope's fingerprint for a capability. */
@interface NSObject (PCBinaryLabOwnerMutationFingerprintProvider)
- (NSString *)ownerMutationFingerprintForCapability:(NSString *)capability arguments:(NSDictionary *)arguments;
@end

@interface PCBinaryLabManager : NSObject
{
    id _userTestObservationView; /* rebuildable context-only owner projection */
    NSString *_workspaceRoot;
    NSString *_taskIdentifier;            /* provenance only (C13 D-01): never scientific identity or freshness */
    NSString *_storageRoot;               /* <history>/Stage16/Lineages/<lineage>/BinaryLab (C13 D-11) */
    NSString *_historyRoot;
    NSString *_lineageIdentifier;
    NSString *_activeInvestigationIdentifier;
    /* continuation identity fence. When non-nil, this Agent task is
       authorised to operate on exactly one predecessor Binary Lab investigation.
       latest.plist and model tool choice cannot redirect that authority. */
    NSString *_requiredInvestigationIdentifier;
    int _hostOpenMutation;                        /* G5C16 SP3 item 4: pc_refusal_mutation of the last host open entry (NONE until a durable build begins) */
    NSString *_runBoundInvestigationIdentifier;   /* RD-3: run-scoped, write-once; nil until the Session's host binding sets it */
    BOOL _sessionRunManager;                      /* amend-final m13: write-once YES, never cleared */
    NSString *_pendingUserTestDeliverableIdentifier;
    BOOL _userTestResultHostCaptured;     /* G5C14b R-D4: set only for the duration of applyHostCapturedUserTestResult: */
    /* Exact Agent predecessor for reconstruction continuation binding.  This is
       supplied only by the existing host continuation graph; model arguments
       never populate it. */
    PCLineageSegmentKind _lineageSegmentKind;
    BOOL _lineageSegmentKindReceived;
    NSString *_continuationLineageIdentifier;
    NSString *_continuationPredecessorSegmentIdentifier;
    NSString *_continuationSegmentIdentifier;
    PCEpistemicLedger *_epistemicLedger;
    PCEpistemicRecordStore *_epistemicRecordStore;
    /* Current task capability context is runtime authority, not retained
       scientific state.  It is supplied by the Agent/ToolExecutor so an earlier UNAVAILABLE public-web disposition cannot survive when the route is now
       authorised and configured. */
    BOOL _taskWebResearchContextConfigured;
    BOOL _taskWebResearchAuthorized;
    BOOL _taskWebResearchToolsAvailable;
    BOOL _taskWebSearchProviderAvailable;
    BOOL _publicWebFreshnessEstablished;   /* RC579.1: cached once the lineage's PUBLIC_WEB epoch is known to be >= 1 (one manager per lineage) */
    BOOL _publicWebFreshnessEstablishFailed;   /* RC579.2: the last establishment attempt returned a non-OK status (kept by the freshness owner) */
    int _publicWebFreshnessLastStatus;         /* RC579.2: that pc_blf_status */
    /* Contract 01 J11: Binary Lab scientific records committed inside the
       current scientific-commit scope. */
    NSMutableArray *_declaredScientificCommits;
    /* C14-02: the Contract 02 transaction whose owner mutation the current commit scope belongs to (nil otherwise). */
    NSString *_ownerMutationTransaction;
    NSString *_channelReviewOwnerTransaction;
    NSString *_ownerMutationCapability;
    NSDictionary *_ownerMutationArguments;
    NSString *_ownerMutationResultJSON;
    NSDictionary *_ownerMutationCallContext;
    /* Recomputed under the lineage fence at every cold prebind; never authority. */
    NSMutableDictionary *_failedInvalidationRecoveryProofs;
    NSMutableDictionary *_capabilityReuseRecoveryProofs;
    NSDictionary *_conclusionAttributionContext;
    id _ownerMutationFingerprintProvider;   /* not retained: the Binary Lab C02 client that owns this manager's scope */
    /* Lineage epoch fence applied to every scientific store write. */
    int (*_localMaterialFenceCheck)(void *);
    void *_localMaterialFenceUser;
    id _localMaterialFenceMonitor;
    /* Contract 03 §5.2 (E21): the in-memory view of what COMMIT_SUPERSEDE will commit, in effect only between
       beginAcquisitionProjectionSupersedingRequestIdentifier:reason: and endAcquisitionProjection.  Never written. */
    NSDictionary *_acquisitionProjection;
    NSString *_explicitAcquisitionPredecessor;
    NSString *_acquisitionCompileTransaction;
    NSString *_acquisitionCompileRequest;
}

/* C13 D-11: Binary Lab S4 lives under its lineage.  Binds this manager's storage to the lineage; there is no other
 * storage location and no reader for earlier (application-support / incarnation-keyed) stores. */
- (BOOL)bindLineageStorageForHistoryRoot:(NSString *)historyRoot lineageIdentifier:(NSString *)lineageIdentifier;
- (NSString *)lineageIdentifier;
/* C13 D-01: lineage-level freshness epochs (S4 sub-record).  Observation of the public-web channel's canonical state
 * (availability + authorisation) under the held lineage lease; called at C04 continuation step 4. */
- (BOOL)observePublicWebFreshnessUnderLease:(const void *)lineageLease;
/* RC579.1: establish-only, idempotent first observation for a lineage whose first execution entry is a new lineage; see pc_blf_establish_public_web. */
- (BOOL)establishPublicWebFreshnessUnderLease:(const void *)lineageLease;
- (NSDictionary *)currentFreshnessForChannel:(int)channel;
+ (NSArray *)retainedInvestigationChoicesForWorkspaceRoot:(NSString *)workspaceRoot
                                                         error:(NSError **)error;
/* (C05 §4.4, "a workspace-watcher event at a registered destination path"): the workspace-relative landing
 * paths of every acquisition request that is still waiting for its return, across the workspace's retained investigations.
 * READ-ONLY and presentation-facing: it validates no evidence, takes no lease and changes no record. The watcher uses it only
 * to decide whether to ask the existing owner-intake route to run; the owner validates. */
+ (NSArray *)outstandingReturnLandingPathsForWorkspaceRoot:(NSString *)workspaceRoot;
/* G5C6 (OD-1): per lineage, the canonical identity of each landed EXTERNAL_EVIDENCE return the owner's host intake will take in
 * (active, outstanding, typed, packet-bound request whose returned results are located by exact packet identity):
 * lineage -> [{requestIdentifier, investigationIdentifier}].  Read-only, lease-free, uncached, no timestamps. */

- (NSString *)workspaceRoot;   /* Rev6.5 I3: the root the manager was opened on (read-only; reserved for the visit-envelope reuse test) */
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
             taskIdentifier:(NSString *)taskIdentifier;
- (void)setTaskWebResearchAuthorized:(BOOL)authorized toolsAvailable:(BOOL)available searchProviderAvailable:(BOOL)searchAvailable;
- (BOOL)setRequiredInvestigationIdentifier:(NSString *)investigationIdentifier;
/* G5C16 SP3 item 4: the mutation (PC_MUT_NONE or PC_MUT_UNKNOWN) of the most recent host open entry (setRequiredInvestigationIdentifier: /
 * beginInvestigationWithTitle:...).  NONE: it failed (or succeeded) before any Ledger / record store build began, so nothing durable was written;
 * UNKNOWN: a Ledger / record store build began (it may have created directories, born marks or rolled records forward) and its outcome is not proven undone. */
- (int)hostOpenMutation;
/* G5C16 RD-3 (amend-provenance §2.2-§2.5; amend-final m13): the run-scoped bound identity.
 * bindRunInvestigationIdentifier:reason: is write-once (equal value: no-op YES; different value: NO with
 * *reason = RUN_BOUND_INVESTIGATION_WRITE_ONCE; invalid identifier: NO with RUN_BOUND_INVESTIGATION_IDENTIFIER_INVALID).
 * It never validates the manifest.  endRunBinding is called only at the run boundary (Session END.EXECUTOR).
 * markSessionRunManager is write-once YES, called only through the executor bridge right after the run's executor is made. */
- (BOOL)bindRunInvestigationIdentifier:(NSString *)identifier reason:(NSString **)reason;
- (NSString *)runBoundInvestigationIdentifier;
- (void)endRunBinding;
- (void)markSessionRunManager;
- (BOOL)isSessionRunManager;
/* I2 discriminator: returns @"ACTIVE", @"BOUND_INVALID" or @"NOT_ENGAGED"; for BOUND_INVALID (and Session-bound NOT_ENGAGED)
 * *hostFacts = {run_bound_id, required_id, active_id_before, manifest_path, stage}. */
- (NSString *)investigationAvailability:(NSDictionary **)hostFacts;
/* Read-only Pharos source preflight using the executor's existing external
 * evidence owner. A nil result means authority or source binding failed. */
- (NSDictionary *)pharosSourceWitnessForArguments:(NSDictionary *)arguments externalEvidenceOwner:(id)owner;
- (NSDictionary *)derivePharosInterventionPlanForArguments:(NSDictionary *)arguments externalEvidenceOwner:(id)owner;
- (NSDictionary *)commitPharosEvidenceRequestForPlan:(NSString *)planIdentifier arguments:(NSDictionary *)arguments externalEvidenceOwner:(id)owner;
- (NSDictionary *)compilePharosAcquisitionForTransaction:(NSString *)transactionIdentifier request:(NSString *)requestIdentifier arguments:(NSDictionary *)arguments externalEvidenceOwner:(id)owner;
- (NSDictionary *)recoverPharosDraftForTransaction:(NSString *)transactionIdentifier request:(NSString *)requestIdentifier arguments:(NSDictionary *)arguments externalEvidenceOwner:(id)owner;
- (NSDictionary *)readPharosDecompilationEvidence:(NSString *)evidenceIdentifier function:(NSString *)functionIdentifier
                                        startLine:(NSUInteger)startLine maxLines:(NSUInteger)maxLines;
- (NSDictionary *)retainPharosReportAtResultsDirectory:(NSString *)resultsDirectory trustedPacket:(NSDictionary *)packet;
/* I1 (RD-11, amend-contract §6.1): the one result-dependent retention predicate.  The executor forwards to it and the
 * Session asserts evidence == nil => ![PCBinaryLabManager toolRequiresEvidenceRetention:tool result:result]. */
+ (BOOL)toolRequiresEvidenceRetention:(NSString *)tool result:(NSDictionary *)result;
/* G5C16 rule RCX (amend-provenance §4.4 item 5): the reconstruction authority context; on nil, *failure is GAP_NOT_CURRENT or
 * INVESTIGATION_UNAVAILABLE.  The failure-less selector remains a one-line call (the reconstruction manager's existing users). */
- (NSDictionary *)reconstructionAuthorityContextForGapIdentifier:(NSString *)gapIdentifier failure:(NSString **)failure;
/* Canonical owner-issued segment classification. Incomplete identities remain invalid. */
- (void)setLineageSegmentKind:(PCLineageSegmentKind)kind
           lineageIdentifier:(NSString *)lineageIdentifier
predecessorSegmentIdentifier:(NSString *)predecessorSegmentIdentifier
          segmentIdentifier:(NSString *)segmentIdentifier;
- (NSString *)activeInvestigationIdentifier;
/* Scoped host call provenance for optional conclusion attribution. */
- (void)setConclusionAttributionContext:(NSDictionary *)context;
/* Read only a conclusion already named by the currently bound manifest. */
- (NSDictionary *)boundTerminalConclusionForIdentifier:(NSString *)identifier;
/* Read an exact nonterminal finding under the currently bound investigation. */
- (NSDictionary *)boundNonterminalFindingForIdentifier:(NSString *)identifier;
- (NSString *)validatedActiveInvestigationPath;   /* G5C16 S3: the -status investigationPath without status materialisation; nil = not engaged / invalid */
/* INTERNAL HOST ENTRY (BL-10).  The executor opens the one investigation of a
   lineage through hostOpenInvestigationForLineageWithTitle:mode:lineageIdentifier:error:, which
   calls this with the S1-fixed mode.  It is not a model capability and the model
   never supplies `mode`. */
- (NSDictionary *)beginInvestigationWithTitle:(NSString *)title mode:(NSString *)mode lineageIdentifier:(NSString *)lineageIdentifier;
- (NSString *)investigationMode;
- (NSDictionary *)status;
- (NSDictionary *)workingState;
- (NSDictionary *)workingStateForRelevantStateItemIdentifiers:(NSArray *)stateItemIdentifiers;
- (NSDictionary *)importWorkspaceFile:(NSString *)relativePath role:(NSString *)role;
- (NSDictionary *)importWorkspaceFile:(NSString *)relativePath role:(NSString *)role sourceIdentity:(NSDictionary **)identity;
- (NSDictionary *)recordStateClaim:(NSString *)claim
                          category:(NSString *)category
                            status:(NSString *)status
                        confidence:(NSString *)confidence
                evidenceReferences:(NSArray *)evidenceReferences
    dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                        claimScope:(NSString *)claimScope
                     validatorType:(NSString *)validatorType
                 verificationBasis:(NSDictionary *)verificationBasis
                            reason:(NSString *)reason;
- (NSDictionary *)transitionStateItem:(NSString *)stateItemIdentifier
                             toStatus:(NSString *)status
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences
                  successorIdentifier:(NSString *)successorIdentifier
                 verificationBasis:(NSDictionary *)verificationBasis;
- (NSDictionary *)qualifyVerificationBasisForProposition:(NSString *)proposition
                                           claimScope:(NSString *)claimScope
                                        validatorType:(NSString *)validatorType
                                   evidenceReferences:(NSArray *)evidenceReferences
                                     verificationBasis:(NSDictionary *)verificationBasis
                                   originGapIdentifier:(NSString *)originGapIdentifier;
- (NSDictionary *)recordExperiment:(NSString *)hypothesisStateItemIdentifier
                        environment:(NSString *)environment
                            actions:(NSString *)actions
                             result:(NSString *)result
                         conclusion:(NSString *)conclusion
                 evidenceReferences:(NSArray *)evidenceReferences;
- (NSDictionary *)checkPathway:(NSArray *)stateItemIdentifiers
                proposedAction:(NSString *)proposedAction
       reconsiderationRationale:(NSString *)reconsiderationRationale;

- (NSDictionary *)epistemicStatus;
/* read-only host-owned current-pointer/retained-text projection used
   by PCReferenceResolver.  No authority is created or mutated by this call. */
- (NSDictionary *)referenceResolutionSnapshot;
- (NSDictionary *)retainedHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier;
- (NSDictionary *)latestHypothesisRecord:(NSString *)identifier;
- (NSDictionary *)reprojectHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier;
- (NSDictionary *)hypothesisCreationForOwnerTransaction:(NSString *)transactionIdentifier readOnly:(BOOL)readOnly;
- (int)hypothesisProjectionComplete:(NSString *)hypothesisIdentifier;
- (int)completeHypothesisProjectionForTransaction:(NSString *)transactionIdentifier hypothesis:(NSString *)hypothesisIdentifier state:(NSString *)stateIdentifier;
- (BOOL)setRevisionOwnerTransaction:(NSString *)transactionIdentifier;
- (BOOL)setReconciliationOwnerTransaction:(NSString *)transactionIdentifier;
- (BOOL)reconciliationIdentifierAbsent:(NSString *)identifier transaction:(NSString *)transactionIdentifier;
- (int)retainedReconciliationStateForTransaction:(NSString *)transactionIdentifier;
- (NSDictionary *)currentReconciliationReceiptForTransaction:(NSString *)transactionIdentifier;
/* G5C16 closures O4 / amend-provenance §1.1 (O-27): nil with *cause in {INVESTIGATION_BINDING_LOST, RUN_BINDING_ABSENT,
 * BINDING_MISMATCH, ORCHESTRATOR_UNAVAILABLE, CONTROL_UNREADABLE, MANIFEST_INVALID}; the hostFacts variant also returns
 * {cause, run_bound_id, required_id, active_id, manifest_path}.  -referenceResolutionSnapshot is a one-line call (NULL, NULL). */
- (NSDictionary *)referenceResolutionSnapshotWithFailure:(NSString **)cause;
- (NSDictionary *)referenceResolutionSnapshotWithFailure:(NSString **)cause hostFacts:(NSDictionary **)hostFacts;
/* Contract 01 J5 scope fingerprints and predicate facts, produced by the
   owner and consumed read-only (liveness is one consumer):
     { scopeFingerprints: { scope_key: hex | "" },
       predicateFacts:    { "PREDICATE|target": "1" | "0" | "" } }
   "" means unknown.  Nothing is evaluated unless an investigation and its
   epistemic record store are already open for this task: this method never
   opens, creates, reconciles, repairs or writes investigation state, and it
   never relaxes or evaluates a kernel admission rule. */
- (NSDictionary *)scopeFingerprintsForScopeKeys:(NSArray *)scopeKeys predicateKeys:(NSArray *)predicateKeys;
/* Side-effect-free identity read for §3.1 revise_hypothesis experiment keys. */
/* intent-program transaction support.  These are host-only helpers;
   they create no scientific authority and are not exposed as model tools. */
- (BOOL)setChannelReviewOwnerTransaction:(NSString *)transactionIdentifier;
- (NSDictionary *)intentLayerCurrentResolutionChannelReviewForGapIdentifier:(NSString *)gapIdentifier;
- (NSDictionary *)intentLayerCurrentResolutionChannelReviewForGapIdentifier:(NSString *)gapIdentifier uncertain:(BOOL *)uncertain;
- (NSDictionary *)intentLayerPendingAcquisitionPacketForRequestIdentifier:(NSString *)requestIdentifier;
- (NSDictionary *)intentLayerPendingAcquisitionPacketForRequestIdentifier:(NSString *)requestIdentifier uncertain:(BOOL *)uncertain;
/* Fenced confirmation for transaction recovery of a visible pending draft. */
- (NSDictionary *)confirmIntentLayerPendingAcquisitionPacketForRequestIdentifier:(NSString *)requestIdentifier uncertain:(BOOL *)uncertain;
/* Read the exact transaction-owned request and its witnessed membership.
 * state is CURRENT, CLOSED, or UNKNOWN; verified states carry the request. */
- (NSDictionary *)intentLayerRequestReplayAuthorityForIdentifier:(NSString *)requestIdentifier;
/* Outstanding request-to-transaction witnesses; nil means owner history is unavailable. */
- (NSArray *)intentLayerOutstandingAcquisitionTransactionWitnesses;
- (NSDictionary *)intentLayerRetainedExhaustionForRequestIdentifier:(NSString *)requestIdentifier uncertain:(BOOL *)uncertain;
- (NSDictionary *)intentLayerPartialExhaustionEvidenceForRequestIdentifier:(NSString *)requestIdentifier;
- (NSDictionary *)intentLayerPartialExhaustionEvidenceForRequestIdentifier:(NSString *)requestIdentifier transactionIdentifier:(NSString *)transactionIdentifier;
- (BOOL)intentLayerCanResumeReusedExhaustionForRequestIdentifier:(NSString *)requestIdentifier transactionIdentifier:(NSString *)transactionIdentifier;
- (NSDictionary *)compileIntentAcquisitionForTransaction:(NSString *)transactionIdentifier
                                                  request:(NSString *)requestIdentifier
                                                    notes:(NSString *)notes;
- (NSDictionary *)createEpistemicFramework:(NSString *)question
                                  dimensions:(NSArray *)dimensions
                          evidenceReferences:(NSArray *)evidenceReferences
                                       reason:(NSString *)reason;
- (NSDictionary *)recordHypothesisContract:(NSString *)claim
                                   maturity:(NSString *)maturity
                                predictions:(NSArray *)predictions
                                 falsifiers:(NSArray *)falsifiers
                              openQuestions:(NSArray *)openQuestions
                         evidenceReferences:(NSArray *)evidenceReferences
                   originEvidenceReferences:(NSArray *)originEvidenceReferences
                        frameworkIdentifier:(NSString *)frameworkIdentifier
                                 assessment:(NSString *)assessment
                                     reason:(NSString *)reason;
- (NSDictionary *)reviseHypothesisContract:(NSString *)hypothesisIdentifier
                                   maturity:(NSString *)maturity
                                predictions:(NSArray *)predictions
                                 falsifiers:(NSArray *)falsifiers
                              openQuestions:(NSArray *)openQuestions
                    openQuestionDispositions:(NSArray *)openQuestionDispositions
                         evidenceReferences:(NSArray *)evidenceReferences
              successorHypothesisIdentifier:(NSString *)successorHypothesisIdentifier
                                 assessment:(NSString *)assessment
                                     reason:(NSString *)reason;
- (NSDictionary *)recordHypothesisRelation:(NSString *)sourceHypothesisIdentifier
                       targetHypothesisIdentifier:(NSString *)targetHypothesisIdentifier
                                      type:(NSString *)relationType
                                 rationale:(NSString *)rationale
                        evidenceReferences:(NSArray *)evidenceReferences
              supersedesRelationIdentifier:(NSString *)supersedesRelationIdentifier;
- (NSDictionary *)recordEvidenceInterpretation:(NSString *)evidenceIdentifier
                           frameworkIdentifier:(NSString *)frameworkIdentifier
                                       effect:(NSString *)effect
                                    relevance:(NSString *)relevance
                 affectedHypothesisIdentifiers:(NSArray *)affectedHypothesisIdentifiers
                                     rationale:(NSString *)rationale;
- (NSDictionary *)recordTestContract:(NSString *)title
                              intent:(NSString *)intent
                             purpose:(NSString *)purpose
                 frameworkIdentifier:(NSString *)frameworkIdentifier
               hypothesisIdentifiers:(NSArray *)hypothesisIdentifiers
                         assumptions:(NSArray *)assumptions
                expectedObservations:(NSArray *)expectedObservations
             materialChangeCriterion:(NSString *)materialChangeCriterion
                  evidenceReferences:(NSArray *)evidenceReferences
                                cost:(NSString *)cost
                                risk:(NSString *)risk
                    userIntervention:(NSString *)userIntervention;
- (NSDictionary *)revalidateTestContract:(NSString *)testIdentifier
                             frameworkIdentifier:(NSString *)frameworkIdentifier
                             disposition:(NSString *)disposition
                                rationale:(NSString *)rationale;
- (NSDictionary *)reconcileEpistemicImpact:(NSArray *)triggerIdentifiers
                                    impact:(NSDictionary *)impact
                         frameworkAdequacy:(NSString *)frameworkAdequacy
                              nextFrontier:(NSArray *)nextFrontier
               nextFrontierClassifications:(NSArray *)nextFrontierClassifications
                                    reason:(NSString *)reason;
/* G5C14b R-C1: the same transaction with the optional append-only disposition_statements delta. */
- (NSDictionary *)reconcileInvestigationBreadth:(NSArray *)sourceCoverage
                                   evidenceGaps:(NSArray *)evidenceGaps
                          dispositionStatements:(NSArray *)dispositionStatements
                                         reason:(NSString *)reason;
/* INTERNAL steps of the one external-evidence transaction (Contract 03 section 5.1, steps 11 to 12a: PACKET_COMPILE,
   PACKET_REVIEW, PACKET_RECOMPILE).  The intent layer calls them; they are not model capabilities.
   acquisition: compile mechanics solely from the retained EvidenceContractSet. */
- (NSDictionary *)generatePortableAcquisitionPacketForEvidenceRequestIdentifier:(NSString *)evidenceRequestIdentifier
                                                                           notes:(NSString *)notes;
- (NSDictionary *)intentLayerCompiledAcquisitionReviewForIdentifier:(NSString *)reviewIdentifier;
/* Management Charter Q1: issue the compiled draft through the review authority with a host-authored review (no model review asked for) */
- (NSDictionary *)issueCompiledAcquisitionPacketWithoutModelReviewForRequestIdentifier:(NSString *)requestIdentifier;
- (NSDictionary *)reviewCompiledAcquisitionPacketIdentifier:(NSString *)packetIdentifier
                                                disposition:(NSString *)disposition
                                            contractReviews:(NSArray *)contractReviews
                                                  rationale:(NSString *)rationale;
- (NSDictionary *)causalClosureStatus;
/* Scientific Terminal Authority (Contract 05 §6.2): the one API for the
   scientific outcome.  result = { outcome: NONE|COMPLETED|BLOCKED|INCONCLUSIVE,
   basis_fingerprint, basis_record, investigation_bound, host_defect,
   conclusion and denial (when NONE) }.  Single-valued; read-only. */
- (NSDictionary *)scientificTerminalState;
/* RC581 B: the existing AUTHORITY_READ_SCOPE boundaries, for a caller that spans several owner queries over unchanged authority
 * (one C05 arbitration boundary).  The returned ledger (retained, may be nil) is what the matching end closes. */
- (PCEpistemicLedger *)beginManagerAuthorityReadScope;
- (void)endManagerAuthorityReadScope:(PCEpistemicLedger *)scopeLedger;
/* S19-12 (host-only): retire the investigation a scope revision opened and then abandoned. Refused unless it is an owned
 * investigation provenanced to `lineageIdentifier` and is neither this manager's active nor its required investigation.
 * Idempotent: an investigation already gone is reported retired. */
- (NSDictionary *)retireAbandonedInvestigationWithIdentifier:(NSString *)identifier lineageIdentifier:(NSString *)lineageIdentifier;
/* Contract 01 J11 scientific-commit scope around one kernel call.  Begin
   discards any undrained declarations; end returns
   { committed: bool, record_ids: [..] } gathered from Binary Lab, the
   Epistemic Ledger and the Record store, each declared by the owner at its own
   durable write. */
- (BOOL)workingStateAuthorityFailureIsTemporaryEvidenceRead;
- (void)beginScientificCommitScope;
- (NSDictionary *)endScientificCommitScope;
/* C14-02 undo: copy the lineage stores before the first effect of a journaled owner mutation; restore that copy when reconciliation
 * finds an unattributed effect of the same transaction (see PCBinaryLabManager.m). */
- (BOOL)snapshotOwnerStateForTransaction:(NSString *)transaction;
- (BOOL)ownerRestoreHasNoSurvivorsForTransaction:(NSString *)transaction;
- (BOOL)restoreOwnerStateForTransaction:(NSString *)transaction expectedPrestate:(NSString *)prestate capability:(NSString *)capability arguments:(NSDictionary *)arguments fingerprintProvider:(id)provider;
/* 0: no current publication for this transaction; 1: exact witness;
 * -1: a pending or matching witness is unreadable or inconsistent. */
- (int)userTestPublicationStateForTransaction:(NSString *)transaction arguments:(NSDictionary *)arguments;
- (BOOL)userTestPublicationMatchesTransaction:(NSString *)transaction arguments:(NSDictionary *)arguments result:(NSDictionary *)result;
/* Reconstruct only an exact, transaction-bound interrupted publication. */
- (BOOL)withdrawFailedUserTestPreparationForTransaction:(NSString *)transaction receipt:(NSDictionary *)receipt;
- (NSDictionary *)recoverUserTestPublicationForTransaction:(NSString *)transaction arguments:(NSDictionary *)arguments;
/* G5C16 RD-14 (amend-final M3.3 item 2a): the only reset of the commit scope.  Drains the declared commits of the manager,
 * the Epistemic Ledger and the record store, clears the owner-mutation binding and both authority-read-failure latches.
 * Writes no receipt and runs no checkpoint revalidation.  Returns { abandoned_record_ids:[..], owner_mutation_transaction }
 * (owner_mutation_transaction is NSNull when none was bound). */
- (NSDictionary *)abandonScientificCommitScope;
/* The executor supplies the already closed operation journal before the
 * existing owner receipt is published. Receipt bookkeeping is outside it. */
- (NSDictionary *)endScientificCommitScopeWithMutationJournal:(NSDictionary *)journal;
/* C14-02 owner semantics for Binary Lab's journaled single-step mutations (C02 §4.4).
 * Binding: the next commit scope belongs to transaction `transaction`; endScientificCommitScope then writes the owner's
 * durable commit receipt (records committed + post-state fingerprint of the mutation's owner scope) before returning.
 * Fingerprint: the owner's own digest of the state region `scope` names (see PCBinaryLabMutationSemantics.h);
 * nil when the scope is not owned by this manager.  Receipt: the owner's record of a committed mutation, or nil. */
- (void)bindScientificCommitScopeToOwnerMutation:(NSString *)transaction capability:(NSString *)capability
                                       arguments:(NSDictionary *)arguments fingerprintProvider:(id)provider;
/* Preserve the just-returned owner result and host call identity in its
 * transaction receipt before leaving the bound commit scope. */
- (void)recordOwnerMutationResult:(NSDictionary *)result callContext:(NSDictionary *)context;
- (BOOL)hasCapabilityReuseRecoveryProof:(NSString *)transaction callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash;
- (NSString *)ownerMutationFingerprintForScope:(NSString *)scope arguments:(NSDictionary *)arguments;
- (NSDictionary *)ownerImportSourceIdentityForCapability:(NSString *)capability arguments:(NSDictionary *)arguments;
- (NSString *)ownerImportFingerprint:(NSString *)base sourceIdentity:(NSDictionary *)identity arguments:(NSDictionary *)arguments;
- (NSDictionary *)ownerMutationReceiptForTransaction:(NSString *)transaction;
/* An unreadable, malformed or unsafe receipt is unknown, not absent. */
- (NSDictionary *)ownerMutationReceiptForTransaction:(NSString *)transaction uncertain:(BOOL *)uncertain;
/* Confirm separately bound visible receipt bytes and their existing directory
 * before a completed failed attempt first becomes terminal. */
- (BOOL)confirmOwnerMutationReceipt:(NSDictionary *)receipt transaction:(NSString *)transaction;
/* Exact original-call candidates, including receipts whose C02 record has
 * been archived. This reads the existing receipt store; it adds no index. */
- (NSArray *)ownerMutationTransactionsForCall:(NSString *)callID turn:(unsigned int)turn uncertain:(BOOL *)uncertain;
/* A user-test publication is tactical; its owner receipt cannot declare scientific records. */
+ (BOOL)userTestReceiptHasValidScientificCommit:(NSDictionary *)receipt;
/* 1 current, 0 a different readable current breadth, -1 owner proof unavailable. */
- (int)ownerBreadthReceiptRecordState:(NSArray *)records result:(NSDictionary *)result;
+ (NSString *)ownerTreeFingerprintAtPath:(NSString *)path;
/* G5C15 R7: the one typed form of the public-web channel disposition (G5C14b R-E1).  NOT_APPLICABLE is admissible only
 * with a target-machine material kind and arrives at the review authority as NOT_APPLICABLE:TARGET_MACHINE_ARTEFACT:<KIND>;
 * a kind with any other disposition, or NOT_APPLICABLE without one, is the refusal text (nil when compatible).  Both the
 * specialist capability (Tool Executor) and the acquisition intent's channel review (Intent Layer) compose through these. */
+ (NSString *)publicWebMaterialKindRefusalForDisposition:(id)disposition materialKind:(id)kind;
+ (id)typedPublicWebDisposition:(id)disposition materialKind:(id)kind;
- (NSDictionary *)qualifyNegativeClaim:(NSString *)claim
                             claimClass:(NSString *)claimClass
                      boundSourceClass:(NSString *)boundSourceClass
                           absoluteRoot:(NSString *)absoluteRoot
                     coverageEvidenceRefs:(NSArray *)coverageEvidenceRefs
                    concreteEvidenceRefs:(NSArray *)concreteEvidenceRefs
                    candidateDispositions:(NSArray *)candidateDispositions
             currentCorpusFrontierSignature:(NSString *)currentCorpusFrontierSignature
                              rationale:(NSString *)rationale;
- (NSArray *)negativeClaimCorpusBindingsForEvidenceReferences:(NSArray *)evidenceReferences;
/* G5C7 (D7), narrowed (SO-04 / C11): bounded-negative currency at point of consumption.  The evidence references returned are the
   standing conclusion's own citations; a changed live frontier is recorded as host CORPUS_FRONTIER_OBSERVATION evidence and
   withdraws the negative claim through ledger invalidation.  Uncited store breadth is not included. */
- (NSDictionary *)invalidateNegativeClaimEvidence:(NSString *)negativeClaimIdentifier
                                       corpusRoot:(NSString *)corpusRoot
                                qualifiedFrontier:(NSString *)qualifiedFrontier
                                     liveFrontier:(NSString *)liveFrontier;
- (NSDictionary *)reviewResolutionChannelsForGapIdentifier:(NSString *)gapIdentifier
                                  localAnalysisDisposition:(NSString *)localAnalysisDisposition
                             productCapabilityDisposition:(NSString *)productCapabilityDisposition
                              humanAcquisitionDisposition:(NSString *)humanAcquisitionDisposition
                                   publicWebDisposition:(NSString *)publicWebDisposition
                              externalEvidenceDisposition:(NSString *)externalEvidenceDisposition
                              humanDiscriminatingObservation:(NSString *)humanDiscriminatingObservation
                                 humanDiscriminatingOutcomes:(NSArray *)humanDiscriminatingOutcomes
                                    humanAcquisitionRationale:(NSString *)humanAcquisitionRationale
                                           publicWebRationale:(NSString *)publicWebRationale
                                      externalEvidenceRationale:(NSString *)externalEvidenceRationale
                                                   evidenceRefs:(NSArray *)evidenceRefs
                                                      rationale:(NSString *)rationale;
/* Contract 03 §5.1 step 6 / §5.2 (E20, E21): the PURE validator of the resolution-channel review.  It takes exactly the arguments of
   reviewResolutionChannelsForGapIdentifier: and evaluates the SAME rules (that entry is "this validator, then the writer"; there is
   no second copy of any rule).  It performs NO write and creates NO directory.  Returns
     { ok:YES, result:{ review:<the record the writer would persist, without its timestamp>, disposition:<the writer's disposition> } }
   or { ok:NO, code, error, ..., refusals:[{code, message, hostKnownValues}], refusalCount } carrying EVERY knowable refusal together
   (the first refusal's own fields are the top-level ones; each kernel code and fact is unchanged). */
- (NSDictionary *)preflightResolutionChannelReviewForGapIdentifier:(NSString *)gapIdentifier
                                          localAnalysisDisposition:(NSString *)localAnalysisDisposition
                                     productCapabilityDisposition:(NSString *)productCapabilityDisposition
                                      humanAcquisitionDisposition:(NSString *)humanAcquisitionDisposition
                                           publicWebDisposition:(NSString *)publicWebDisposition
                                      externalEvidenceDisposition:(NSString *)externalEvidenceDisposition
                                      humanDiscriminatingObservation:(NSString *)humanDiscriminatingObservation
                                         humanDiscriminatingOutcomes:(NSArray *)humanDiscriminatingOutcomes
                                            humanAcquisitionRationale:(NSString *)humanAcquisitionRationale
                                                   publicWebRationale:(NSString *)publicWebRationale
                                              externalEvidenceRationale:(NSString *)externalEvidenceRationale
                                                           evidenceRefs:(NSArray *)evidenceRefs
                                                              rationale:(NSString *)rationale;
/* 4.2.2.14.7: continuation is a distinct lifecycle gate. It must not be
   inferred from the generic causal-closure bridge or from "latest checkpoint". */
- (NSDictionary *)userActionProjection;   /* RC579.12 D5 */
- (NSDictionary *)ownerOutstandingDependenciesResult; /* {state: VERIFIED|NOT_APPLICABLE|UNAVAILABLE|HOST_DEFECT, reason, dependencies} */
/* YES only while the active EvidenceRequest is in a genuine return-side state (RETURN_OUTSTANDING, ACQUISITION_REPAIR_REQUIRED,
 * ACQUISITION_REPAIR_AWAITING_VALIDATION): the only states in which the repair capabilities exist. READ-ONLY. */
- (BOOL)acquisitionRepairStateActive;
- (NSDictionary *)acquisitionRepairAvailability; /* {state: ACTIVE|INACTIVE|UNAVAILABLE|HOST_DEFECT, reason} */
/* S11 provider BINARY_LAB.candidate_validated (C05 6.4, D-30): YES only when Binary Lab holds a validated candidate: a retained candidate whose
 * user test was recorded with outcome PASS against that exact candidate hash. READ-ONLY. */
/* The deliverable the next requested user test is for; recorded on that request, the only way a validated candidate can satisfy a deliverable. */
- (void)setPendingUserTestDeliverableIdentifier:(NSString *)deliverableIdentifier;
- (NSDictionary *)recordAgentToolEvidence:(NSString *)toolName
                                 arguments:(NSDictionary *)arguments
                                    result:(NSDictionary *)result;
- (NSDictionary *)readLedgerItem:(NSString *)identifier;
- (NSDictionary *)invalidateEvidence:(NSString *)evidenceIdentifier
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences;
- (NSDictionary *)createCandidateFromWorkspaceFile:(NSString *)relativePath
                                              name:(NSString *)candidateName;
- (NSDictionary *)createRepairCandidateFromWorkspaceKext:(NSString *)relativePath
                                                   name:(NSString *)candidateName
                                     transformationType:(NSString *)transformationType
                                      libraryIdentifier:(NSString *)libraryIdentifier
                                         libraryVersion:(NSString *)libraryVersion
                                           binaryOffset:(unsigned long long)binaryOffset
                                            expectedHex:(NSString *)expectedHex
                                         replacementHex:(NSString *)replacementHex
                                     evidenceReferences:(NSArray *)evidenceReferences
                                              rationale:(NSString *)rationale;
/* The request kernel checks the supplied need and cited identity against the current
   integrity, safety and durability rules. A local-material determination may inform
   the request; it is not a compulsory prerequisite or scientific judgement.
   It assigns the K2 acquisition destination map (see destinationMapForRequestIdentifier:). */
- (NSDictionary *)requestEvidenceWithReason:(NSString *)reason
                              requestedPaths:(NSArray *)requestedPaths
                              existenceBasis:(NSString *)existenceBasis
                             humanOnlyReason:(NSString *)humanOnlyReason
                          solutionOracleRisk:(NSString *)solutionOracleRisk
                                 missingFact:(NSString *)missingFact
                         evidenceOriginClass:(NSString *)evidenceOriginClass
                       localMethodsAttempted:(NSArray *)localMethodsAttempted
                            derivationStatus:(NSString *)derivationStatus
                         externalEnvironment:(NSString *)externalEnvironment
                   externalAcquisitionAction:(NSString *)externalAcquisitionAction
                   forwardDependencyAnalysis:(NSString *)forwardDependencyAnalysis
                     sameEnvironmentRequests:(NSArray *)sameEnvironmentRequests
                           batchingRationale:(NSString *)batchingRationale
                  interventionPlanIdentifier:(NSString *)interventionPlanIdentifier
                                batchComplete:(BOOL)batchComplete
                      localMaterialNeedIdentifier:(NSString *)localMaterialNeedIdentifier;
/* Contract 03 §5.1 step 6 / §5.2 (E20, E21): the PURE validator of the evidence request.  It takes exactly the arguments of
   requestEvidenceWithReason: plus the two records that the transaction has not committed yet at step 6, and evaluates the SAME
   rules (requestEvidenceWithReason: is "this validator, then the writer").  It performs NO write and creates NO directory.
     derivedPlan           the result of deriveExternalInterventionPlanForEnvironment: (what commitDerivedExternalInterventionPlan:
                           would persist) standing in for the retained plan, contract set and platform profile.  nil: the retained
                           plan is read, as requestEvidenceWithReason: does.
     derivedChannelReview  the `review` of preflightResolutionChannelReviewForGapIdentifier: standing in for the retained review of
                           the effective gap(s).  nil with a derivedPlan: that review was itself refused, so its refusals are already
                           in the caller's set and the review gate is not evaluated again.
   An evidence request that the transaction would supersede is evaluated as ABANDONED when
   beginAcquisitionProjectionSupersedingRequestIdentifier:reason: is in effect.
   Returns { ok:YES, result:{ request:<the record the writer would persist, without its timestamp>, ... } } or the refusal set in the
   shape of preflightResolutionChannelReviewForGapIdentifier:. */
- (NSDictionary *)preflightEvidenceRequestWithReason:(NSString *)reason
                                      requestedPaths:(NSArray *)requestedPaths
                                      existenceBasis:(NSString *)existenceBasis
                                     humanOnlyReason:(NSString *)humanOnlyReason
                                  solutionOracleRisk:(NSString *)solutionOracleRisk
                                         missingFact:(NSString *)missingFact
                                 evidenceOriginClass:(NSString *)evidenceOriginClass
                               localMethodsAttempted:(NSArray *)localMethodsAttempted
                                    derivationStatus:(NSString *)derivationStatus
                                 externalEnvironment:(NSString *)externalEnvironment
                           externalAcquisitionAction:(NSString *)externalAcquisitionAction
                           forwardDependencyAnalysis:(NSString *)forwardDependencyAnalysis
                             sameEnvironmentRequests:(NSArray *)sameEnvironmentRequests
                                   batchingRationale:(NSString *)batchingRationale
                          interventionPlanIdentifier:(NSString *)interventionPlanIdentifier
                                        batchComplete:(BOOL)batchComplete
                          localMaterialNeedIdentifier:(NSString *)localMaterialNeedIdentifier
                                          derivedPlan:(NSDictionary *)derivedPlan
                                 derivedChannelReview:(NSDictionary *)derivedChannelReview;
/* The in-memory view of COMMIT_SUPERSEDE for the PURE derivations of one PREFLIGHT.  Begin validates, without writing, exactly what
   evidenceRequestStatusWithAbandonReason: validates before it abandons the active request, and returns { ok:YES } (the active request
   is then treated as ABANDONED, with the carries its abandonment re-issues, by every pure derivation) or the refusal COMMIT_SUPERSEDE
   would return.  End removes the view.  Nothing is ever written. */
- (NSDictionary *)beginAcquisitionProjectionSupersedingRequestIdentifier:(NSString *)identifier reason:(NSString *)reason;
- (void)endAcquisitionProjection;
- (BOOL)beginExplicitAcquisitionPredecessor:(NSString *)identifier reason:(NSString *)reason;
- (void)endExplicitAcquisitionPredecessor;
/* One structure for the refusals of a whole PREFLIGHT: { ok:NO, <the first refusal's own fields>, refusals:[{code,message,hostKnownValues}],
   refusalCount }.  Each element of `refusals` is a kernel refusal and may itself already be a set; entries are listed in order without repeats. */
- (NSDictionary *)acquisitionRefusalSetFromRefusals:(NSArray *)refusals;
/* Evidence status is read-only. Host intake owns returns; withdrawal and
   acquisition supersession share the request owner's abandonment implementation. */
- (NSDictionary *)evidenceRequestStatus;
- (NSDictionary *)withdrawEvidenceRequest:(NSString *)identifier reason:(NSString *)reason;
- (NSDictionary *)evidenceRequestStatusWithAbandonReason:(NSString *)abandonReason requestIdentifier:(NSString *)identifier;
/* RESUME_LIVENESS_RETURNED_AUDIT_DERIVATION: read-only.  Returns the
   manifest-active (else latest) EvidenceRequest only when it is READY, carrying
   the returned_acquisition_semantic_audit projection; otherwise nil.
   Never imports, validates, fences or mutates retained state. */
- (NSDictionary *)requestUserTestForCandidate:(NSString *)candidateName
                                   targetPath:(NSString *)targetPath
                             steps:(NSArray *)steps
                                    filesChanged:(NSArray *)filesChanged
                                      summary:(NSString *)summary
                           restartRequirement:(NSString *)restartRequirement
                                  restartKind:(NSString *)restartKind
                              successCriteria:(NSString *)successCriteria
                         testContractIdentifier:(NSString *)testContractIdentifier
                         expectedTargetSHA256:(NSString *)expectedTargetSHA256
                              expectedOSBuild:(NSString *)expectedOSBuild
                        expectedHardwareModel:(NSString *)expectedHardwareModel
                                        notes:(NSString *)notes;
- (NSDictionary *)requestUserTestForCandidate:(NSString *)candidateName
                                   targetPath:(NSString *)targetPath
                             steps:(NSArray *)steps
                                    filesChanged:(NSArray *)filesChanged
                                      summary:(NSString *)summary
                           restartRequirement:(NSString *)restartRequirement
                                  restartKind:(NSString *)restartKind
                              successCriteria:(NSString *)successCriteria
                         testContractIdentifier:(NSString *)testContractIdentifier
                         expectedTargetSHA256:(NSString *)expectedTargetSHA256
                              expectedOSBuild:(NSString *)expectedOSBuild
                        expectedHardwareModel:(NSString *)expectedHardwareModel
                       operationContractSetID:(NSString *)operationContractSetID
                              operationTarget:(NSDictionary *)operationTarget
                        operationEvidenceItems:(NSArray *)operationEvidenceItems
                      verifyCandidateAtTarget:(NSNumber *)verifyCandidateAtTarget
                                 reloadAction:(NSString *)reloadAction
                                        notes:(NSString *)notes;
- (NSDictionary *)userTestStatus;
- (NSDictionary *)userTestObservationContext;
- (NSDictionary *)requestCapability:(NSString *)capabilityName
                  originGapIdentifier:(NSString *)originGapIdentifier
                              question:(NSString *)question
                        currentToolGap:(NSString *)currentToolGap
                         requiredInputs:(NSString *)requiredInputs
                        requiredOutputs:(NSString *)requiredOutputs
                      safetyConstraints:(NSString *)safetyConstraints
          successOrFalsificationCriterion:(NSString *)criterion
             existingPrimitivesConsidered:(NSArray *)existingPrimitivesConsidered
            primitiveCompositionAttempted:(BOOL)primitiveCompositionAttempted
                         compositionResult:(NSString *)compositionResult
                  implementationFeasibility:(NSString *)implementationFeasibility
          hasTargetObservationalComponent:(BOOL)hasTargetObservationalComponent
                   targetObservationalFact:(NSString *)targetObservationalFact
            targetObservationalEnvironment:(NSString *)targetObservationalEnvironment
    targetObservationalAcquisitionObjective:(NSString *)targetObservationalAcquisitionObjective;
/* Contract 03 §5.1 steps 2/6 and 8 (ACQ-08, F-12, F-13).  Planning is split into a
   PURE derive and the ONLY writer.  There is no wrapper that does both.
   derive performs every validation (all refusal sites), builds the target-identity
   and platform-profile records in memory, integrates carry-forwards in memory and
   derives the contracts.  It performs NO write and creates NO directory.
   Returns { ok, result:{ derived plan, everything commit needs } } or the kernel refusal. */
- (NSDictionary *)deriveExternalInterventionPlanForEnvironment:(NSString *)environment
                                                    objective:(NSString *)objective
                                                    costClass:(NSString *)costClass
                                                evidenceItems:(NSArray *)evidenceItems
                                            batchingRationale:(NSString *)batchingRationale
                                               targetOSFamily:(NSString *)targetOSFamily
                                           targetArchitecture:(NSString *)targetArchitecture
                                         targetProductVersion:(NSString *)targetProductVersion
                                           targetBuildVersion:(NSString *)targetBuildVersion
                                          targetHardwareModel:(NSString *)targetHardwareModel
                                       targetToolchainProfile:(NSString *)targetToolchainProfile
                                reuseExpectedTargetIdentityID:(NSString *)expectedTargetIdentityID
                                 reuseTargetPlatformProfileID:(NSString *)targetPlatformProfileID
                                             environmentNotes:(NSString *)environmentNotes;
/* The only writer of plan state: target identity, platform profile, contract set,
   plan and the manifest pointer.  Returns the plan payload. */
- (NSDictionary *)commitDerivedExternalInterventionPlan:(NSDictionary *)derived;
/* Management Charter producer 2 (DESIGN-01 §3): binary_lab_record_conclusion.  outcome RESTORED | CANNOT_BE_DONE | NOT_AT_THIS_TIME;
 * evidence [{evidence_id, statement, role?}]; open_questions [{question, reason}] or [].  A6 integrity only (A6-INTEGRITY-MAP.md). */
/* Gate 2 I (Charter A6; UNVERIFIED Objective-C): `terminal` is the model's explicit designation (NSNumber BOOL; nil = the legacy default,
 * TERMINAL).  terminal=NO records an intermediate finding: durable, inert (the conclusion pointer does not move), the run is not terminal.
 * terminal=YES is checked HERE against the bounded assignment-accounting conditions (PCConclusionConditions.c) using the task's explicit
 * user-required deliverable identifiers (`openDeliverables`, may be nil) and this owner's retained facts; an unqualified completion claim
 * (RESTORED) that conflicts is recorded as a finding with the designation WITHHELD.  RECEIPT (result dictionary, existing shape + keys):
 * terminal (BOOL: YES only when the pointer moved), terminalDesignation (NOT_REQUESTED|ACCEPTED|WITHHELD|NOT_PROVEN), a6Conditions
 * [{condition, basis ESTABLISHED|MISSING_DEPENDENCY, subject, missingDependency?, claimKind?}], nonterminalReason (text, when terminal is NO).
 * WITHHELD = an established conflict (a cited claim positively contradicted by its owner's retained facts, a deliverable verified unmet, or
 * a structured claim contradiction); NOT_PROVEN = no established conflict but a NAMED owner fact was unavailable. WITHHELD leaves
 * the pointer unchanged; NOT_PROVEN also leaves it unchanged while retaining the finding, completionAccounting UNKNOWN and the missing dependency.  Gate 2 J: every owner fact is tri-state.
 * Gate 2 L: `projection` is the conductor's typed state of the OPTIONAL commission projection `user_required_deliverables`:
 * {state: PRESENT (deliverables:[ids], scopes:{id:scopeId}?) | NOT_PRESENT (intent readable, key not present: condition 1 over the projection is NOT
 * APPLICABLE; the receipt carries a6Note, no withholding, no verified-empty claim) | UNREADABLE (dependency:name; also nil/unrecognised = a
 * host fact unavailable: terminal RESTORED is NOT_PROVEN naming that dependency; the finding is retained and the run remains available)}.
 * `ownerTracked` = explicit requirements an owner already tracks (open validated-patch deliverables), evaluated in EVERY state (nil = none).
 * `supersessions` = OPTIONAL [{deliverable_id, alternative_request_id}]: an explicit declaration that a user-test request's demonstrated outcome
 * supersedes a named deliverable; retained with the conclusion record and VERIFIED against the user-test owner's retained outcome and scope
 * (request's testContractIdentifier) = the deliverable's commissioned scope (projection scopes map).  A workaround without a demonstrated
 * outcome, or with a different scope, is insufficient.  Receipt adds a6Note when present.
 * `scopeChanges` is the lineage owner's -authorisedScopeChangesForLineage: dictionary (nil = no lineage owner reachable = UNAVAILABLE).
 * The conductor consumes the receipt; it does not decide it. */
- (NSDictionary *)recordConclusionWithOutcome:(id)outcome summary:(id)summary evidence:(id)evidence openQuestions:(id)openQuestions
                                     terminal:(id)terminal projection:(NSDictionary *)projection ownerTrackedDeliverables:(NSArray *)ownerTracked
                                scopeChanges:(NSDictionary *)scopeChanges supersessions:(id)supersessions corpusObservations:(NSArray *)corpusObservations;
- (NSArray *)conclusionEvidenceReferences:(id)evidence contextOnly:(BOOL)contextOnly;
- (BOOL)corpusObservations:(NSArray *)observations mayAffectEvidenceIdentifier:(NSString *)evidenceID;
/* Lineage epoch fence for every store write; NULL = unfenced.  The check returns 0 to refuse. */
- (void)setLocalMaterialFenceCheck:(int (*)(void *))check user:(void *)user;
/* Explicit object whose monitor is also used by lineage lease release. */
- (void)setLocalMaterialFenceCheck:(int (*)(void *))check user:(void *)user monitor:(id)monitor;
/* C15 PER-BL-03: the lineage execution-epoch fence for every S4/S5 store write (C04 §2.1). NO unless a fence
 * is bound and the bound owner still holds the current lineage epoch. An unbound manager never writes S4. */
- (BOOL)scientificStoreWriteFenceHolds;
- (NSDictionary *)scientificCorrectionContinuityCue;
- (NSDictionary *)verifiedFailedInvalidationForTransaction:(NSString *)transaction;
/* Serialize reconstruction publication with the canonical owner's releaseLeases.
 * The callback does no identity classification; it operates under the already
 * held lease, and cannot outlive the owner's release. */
- (BOOL)performReconstructionPublication:(BOOL (*)(void *))publish context:(void *)context;

/* ---- K2 destination map (Contract 03 §5.6) ---- */
/* [{requested, landing}] recorded at request creation, or an empty array. */
- (NSArray *)destinationMapForRequestIdentifier:(NSString *)requestIdentifier;

/* ---- dependency owner states and host return intake (ACQ-12, ACQ-14, BL-12; Contract 05 §4) ---- */
/* "OUTSTANDING" | "RETURNED" | "RETIRED" | "UNKNOWN".  kind: EXTERNAL_EVIDENCE (ownerReference = the
   EvidenceRequest identifier) or USER_TEST (ownerReference = the user-test request identifier).  Derived
   ONLY from the owner's own record states. */
- (NSString *)dependencyOwnerStateForKind:(NSString *)kind ownerReference:(NSString *)ownerReference;
/* S4: the OWNER's typed RETURN receipt for the same reference (encoded line, PCAcquisitionReceipt.h): the disposition of the return (none
   yet / partial / complete / repair required / superseded by the successor this owner names / withdrawn), VERIFIED / UNAVAILABLE / HOST_DEFECT.
   Read-only.  @"" when the arguments are unusable. */
- (NSString *)dependencyReceiptForKind:(NSString *)kind ownerReference:(NSString *)ownerReference;
/* HOST intake: detects and applies a returned EvidenceRequest result through the SAME kernel entry the model-facing
   evidence status uses, with NO model turn.  { ok, applied:BOOL, requestIdentifier, state }.  It takes no lineage
   state: it records.  The lineage arbiter alone decides whether execution resumes. */
- (NSDictionary *)applyReturnedEvidenceIntake;
/* BL-12: { request_id (optional: the active user-test request), outcome:PASS|FAIL|INCONCLUSIVE|BLOCKED,
   evidence_files:[paths], note }.  The ONE kernel entry for a user-test result. */
- (NSDictionary *)applyUserTestResult:(NSDictionary *)structuredResult;
/* G5C14b R-D4 / R-C2: the same entry, for the host's Resume capture only.  Only a host-captured return may carry the
   human-only outcome CANNOT_SUPPLY (no Results folder; closes the request; leaves the gap unresolved; mints the
   USER_DECLARED_UNAVAILABLE fact). */
- (NSDictionary *)applyHostCapturedUserTestResult:(NSDictionary *)structuredResult;
@end
