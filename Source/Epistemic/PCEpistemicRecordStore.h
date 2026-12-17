#import <Cocoa/Cocoa.h>

/* Revision evidence is the authored set plus evidence on resolved questions. */
NSArray *PCEpistemicRevisionEvidenceProjection(id evidenceReferences, id dispositions);
NSArray *PCEpistemicRevisionQuestionProjection(id questions, id dispositions, id previousEntries);

@class PCEpistemicLedger;

/* The retained breadth entry identifies the model-authored delta. */
typedef enum {
    PCEOSubmissionOriginModelDelta = 1
} PCEOSubmissionOrigin;

/* Shared ACQ safety-policy authority. Keep one literal so Manager and record store cannot drift. */

/* The GAP_RESOLUTION_AUTHORITY_CURRENTNESS predicates (PCEpistemicGapHasResolutionRecord, PCEpistemicGapHasNoncanonicalTerminalRecord,
   PCEpistemicGapResolutionUncited, PCEpistemicGapResolutionAuthorityCurrent) moved to the evidence owner: PCEpistemicLedger.h. */

/* PCEpistemicRecordStore: the model's optional notebook (Charter: records are information).  It persists and validates the
 * optional record tools (framework, hypothesis, relation, interpretation, test contract, reconciliation, strategic frontier,
 * breadth, derived gap) and exposes facts-only reads.  It has NO veto: it holds no flag, epoch, arming, revalidation or
 * critical-blocker authority and decides nothing about what the model may do next.  Evidence-integrity rules live in
 * PCEvidenceIntegrityCore and PCEpistemicLedger.  Extracted verbatim from the former Epistemic Orchestrator class (deleted).
 * UNVERIFIED: Objective-C is not compiled or executed in this environment. */
@interface PCEpistemicRecordStore : NSObject
{
    NSString *_investigationPath;
    NSDictionary *_interpretationView;
    unsigned int _interpretationViewCount;
    NSDictionary *_questionLatestByHypothesis;
    unsigned int _questionViewRecordCount;
    PCEpistemicLedger *_ledger;
    /* Contract 01 J11: record identifiers of durable scientific records this
       record store committed since the owner last drained them. */
    NSMutableArray *_declaredScientificCommits;
    NSString *_authorityReadFailure;   /* IR1 D-04 */
    NSDictionary *_authorityReadFailureFacts; /* bounded first breadth-record defect */
    NSString *_revisionOwnerTransaction;
    NSString *_reconciliationOwnerTransaction;
    NSArray *_pendingBreadthDispositionStatements;   /* G5C14b R-C1: the disposition_statements of the breadth call in progress */
}

/* Contract 01 J11: hypotheses, relations, interpretations, frameworks, test
   records, reconciliations, strategic/breadth records, derived gap origins and
   checkpoints committed since the last drain.  Declared at the record store's
   own durable write; never inferred by a consumer. */
- (NSArray *)drainDeclaredScientificCommits;
/* G5C16 RD-14 (amend-final M3.3 item 2a): for -[PCBinaryLabManager abandonScientificCommitScope].  Drains the declared
   commits (returned; [] when none) and resets this object's authority-read-failure latch.  No receipt, no write. */
- (NSArray *)abandonDeclaredScientificCommits;
/* IR1 D-04 AUTHORITY_READ_FAILURE latch.  A present-but-unreadable authority record (or a present-but-unlistable record
   directory) is never treated as absent: the first such read latches its reason here.  While latched, no authority record is
   written, authority derivations return BINARY_LAB_HOST_OPERATION_FAILED (an existing HOST_INTERNAL code: host incident,
   PAUSED HOST_DEFECT, Resume re-tests), and the Binary Lab owner converts the enclosing capability result to the same code.
   Absent (ENOENT) or empty directories remain valid empty history.  The owner resets the latch at the start of every
   scientific commit scope, so each capability call re-tests from disk.  No lifecycle state is added. */
- (void)resetAuthorityReadFailure;
- (NSString *)authorityReadFailure;
- (BOOL)authorityReadFailureIsTemporaryEvidenceRead;

- (id)initWithInvestigationPath:(NSString *)investigationPath ledger:(PCEpistemicLedger *)ledger;

- (NSDictionary *)epistemicStatus;
/* read-only resolver projection.  This exposes only host-owned current
   pointers and immutable retained text needed to resolve model sentinels; it
   does not create, mutate or qualify epistemic authority. */
- (NSDictionary *)referenceResolutionSnapshot;
/* G5C16 closures O4: as above; when it returns nil, *cause (may be NULL) is CONTROL_UNREADABLE. */
- (NSDictionary *)referenceResolutionSnapshotWithFailure:(NSString **)cause;
- (NSDictionary *)questionReferenceSnapshotWithFailure:(NSString **)cause;
/* Neutral read-only projection of the record store's control facts
   (reconciliation, strategic and breadth currentness, current record
   identifiers).  Produced by the record store; consumed by Binary Lab's
   scope fingerprints, the scientific projection and liveness.  Never writes,
   repairs or creates authority (loadControl is read-only). */
- (NSDictionary *)authorityControlProjection;

- (NSDictionary *)createFrameworkWithQuestion:(NSString *)question
                                    dimensions:(NSArray *)dimensions
                            evidenceReferences:(NSArray *)evidenceReferences
                                         reason:(NSString *)reason
                                        creator:(NSString *)creator;

- (NSDictionary *)recordHypothesisWithClaim:(NSString *)claim
                                    maturity:(NSString *)maturity
                                 predictions:(NSArray *)predictions
                                  falsifiers:(NSArray *)falsifiers
                               openQuestions:(NSArray *)openQuestions
                          evidenceReferences:(NSArray *)evidenceReferences
                    originEvidenceReferences:(NSArray *)originEvidenceReferences
                         frameworkIdentifier:(NSString *)frameworkIdentifier
                                  assessment:(NSString *)assessment
                                      reason:(NSString *)reason
                                     creator:(NSString *)creator;

- (NSDictionary *)reviseHypothesisContract:(NSString *)hypothesisIdentifier
                                   maturity:(NSString *)maturity
                                predictions:(NSArray *)predictions
                                 falsifiers:(NSArray *)falsifiers
                              openQuestions:(NSArray *)openQuestions
                    openQuestionDispositions:(NSArray *)openQuestionDispositions
                         evidenceReferences:(NSArray *)evidenceReferences
              successorHypothesisIdentifier:(NSString *)successorHypothesisIdentifier
                                 assessment:(NSString *)assessment
                                     reason:(NSString *)reason
                                    creator:(NSString *)creator;

/* Exact retained predecessor; nil means it could not be proven available. */
- (NSDictionary *)retainedHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier;
- (NSDictionary *)latestHypothesisRecord:(NSString *)identifier;
/* CC-1: live identifiers for bounded current-state projections. */
- (NSArray *)currentLiveHypothesisIdentifiers;
/* Reapply the latest retained revision's ledger projection; nil means consistent. */
- (NSDictionary *)reprojectHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier;
/* -1 unreadable, 0 not projected, 1 consistent with the latest revision. */
- (int)hypothesisProjectionComplete:(NSString *)hypothesisIdentifier;
/* Owner proof: CREATED, NONE or UNKNOWN from complete retained creation witnesses. */
- (NSDictionary *)hypothesisCreationForOwnerTransaction:(NSString *)transaction lineage:(NSString *)lineage;
- (NSDictionary *)frameworkRecord:(NSString *)identifier;
- (void)setRevisionOwnerTransaction:(NSString *)transactionIdentifier;
- (NSDictionary *)testRecord:(NSString *)identifier;
- (void)setReconciliationOwnerTransaction:(NSString *)transactionIdentifier;
/* -1 if unreadable, 0 if none, 1 if any retained record names this transaction. */
- (BOOL)reconciliationIdentifierAbsent:(NSString *)identifier transaction:(NSString *)transactionIdentifier;
- (int)retainedReconciliationStateForTransaction:(NSString *)transactionIdentifier;
- (NSDictionary *)currentReconciliationReceiptForTransaction:(NSString *)transactionIdentifier;

- (NSDictionary *)recordHypothesisRelationFrom:(NSString *)sourceHypothesisIdentifier
                                            to:(NSString *)targetHypothesisIdentifier
                                          type:(NSString *)relationType
                                     rationale:(NSString *)rationale
                            evidenceReferences:(NSArray *)evidenceReferences
                  supersedesRelationIdentifier:(NSString *)supersedesRelationIdentifier
                                       creator:(NSString *)creator;

- (NSDictionary *)recordEvidenceInterpretation:(NSString *)evidenceIdentifier
                            frameworkIdentifier:(NSString *)frameworkIdentifier
                                        effect:(NSString *)effect
                                     relevance:(NSString *)relevance
                  affectedHypothesisIdentifiers:(NSArray *)affectedHypothesisIdentifiers
                                      rationale:(NSString *)rationale
                                        creator:(NSString *)creator;

- (NSDictionary *)recordTestContractWithTitle:(NSString *)title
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
                              userIntervention:(NSString *)userIntervention
                                       creator:(NSString *)creator;

- (NSDictionary *)revalidateTestContract:(NSString *)testIdentifier
                             forFramework:(NSString *)frameworkIdentifier
                             disposition:(NSString *)disposition
                                rationale:(NSString *)rationale
                                  creator:(NSString *)creator;

- (NSDictionary *)reconcileImpactWithTriggerIdentifiers:(NSArray *)triggerIdentifiers
                                                  impact:(NSDictionary *)impact
                                       frameworkAdequacy:(NSString *)frameworkAdequacy
                                            nextFrontier:(NSArray *)nextFrontier
                             nextFrontierClassifications:(NSArray *)nextFrontierClassifications
                                                  reason:(NSString *)reason
                                                 creator:(NSString *)creator;

- (NSDictionary *)investigationFrontier;

/* performance-preserving direct breadth queries. These methods read
   the same host-validated current BreadthReconciliation record used by
   causalClosureStatus, without constructing unrelated closure/status state. */
- (NSDictionary *)currentMaterialEvidenceGapWithIdentifier:(NSString *)gapIdentifier;
/* DESIGN-02: any gap in the current breadth record, whatever its status (a cited gap must exist; nothing more is required of it) */
- (NSDictionary *)breadthGapWithIdentifier:(NSString *)identifier;
/* A3 R3 (G1/G4, Charter "records are information"): the latest retained revision of a GAP-* ever issued in this investigation --
 * the current breadth record first, then the committed breadth history newest-first -- whatever its status or materiality.
 * nil only for an id that was never issued (the A1 condition). */
- (NSDictionary *)retainedEvidenceGapWithIdentifier:(NSString *)identifier;
/* DESIGN-02: the current breadth record's gaps (nil when there is no breadth record yet); a direct read, no closure computation */
- (NSArray *)currentBreadthEvidenceGaps;
/* Presentation-only provenance disclosures; never changes the retained
 * reconciliation, its scientific decision or its position fingerprint. */
- (NSDictionary *)breadthRecordWithLoaderAttributionWarnings:(NSDictionary *)record;
/* Exact current owner record, or nil when unavailable. */
- (NSDictionary *)currentBreadthReconciliationRecord;
- (NSDictionary *)currentMaterialUnresolvedEvidenceGapWithIdentifier:(NSString *)gapIdentifier;
/* an exact current material gap that may receive new exact-GAP
   authority — unresolved, or RESOLVED whose resolution authority has been
   withdrawn (requalification). */
- (NSDictionary *)currentMaterialRequalifiableEvidenceGapWithIdentifier:(NSString *)gapIdentifier;
/* Canonical predicates bound to this record store's ledger (see
   PCEpistemicGapResolutionAuthorityCurrent above).  Withdrawn == a retained
   resolution record that is no longer current. */
- (BOOL)gapResolutionAuthorityCurrent:(NSDictionary *)gap;
- (BOOL)gapResolutionAuthorityWithdrawn:(NSDictionary *)gap;

/* G5C16 amend-provenance §4.4 item 6: the one breadth entry; `origin` names who built the delta (PCEOSubmissionOrigin). */
- (NSDictionary *)reconcileInvestigationBreadthForOrigin:(PCEOSubmissionOrigin)origin
                                         sourceCoverage:(NSArray *)sourceCoverage
                                           evidenceGaps:(NSArray *)evidenceGaps
                                                 reason:(NSString *)reason
                                                creator:(NSString *)creator;
/* G5C14b R-C1: the optional append-only disposition_statements delta of the NEXT breadth reconciliation call (consumed and
   cleared by that call; nil: none).  The breadth transaction itself is unchanged in shape. */
- (void)setPendingBreadthDispositionStatements:(NSArray *)dispositionStatements;


/* it never grants
   continuation authority in 4.2.2.14.7. */

- (NSDictionary *)causalClosureStatus;
/* A6 (DESIGN-02, SONNET-04r2 P2-5): information only.  For the cited evidence identifiers, the retained facts that bear against
 * them: the model's own latest interpretation under the current framework with effect CONTRADICTS, and current material gap
 * resolutions citing the item whose verdict is CONFLICT.  Never a refusal and never Pantheon's scientific verdict. */
/* Completeness concerns the cited evidence only; uncertainty is information,
 * not a judgment about whether the model may record a conclusion. */
- (NSArray *)evidenceConflictInformationForEvidenceIdentifiers:(NSArray *)evidenceIdentifiers complete:(BOOL *)complete;
/* G5C14b R-C2: the unresolved material gaps a CANNOT_SUPPLY return makes unavailable: those bound to the hypotheses of the
   user test's contract (empty when the test has no contract or none is bound). */
- (NSArray *)unresolvedMaterialGapIdentifiersForTestContract:(NSString *)testContractIdentifier;
/* Checked control transition used before a BLOCKED investigation is reopened
   for Trusted Frontier revalidation. */


- (BOOL)userTestPromotionReadyForTestIdentifier:(NSString *)testIdentifier reason:(NSString **)reason failureCode:(NSString **)failureCode;

@end
