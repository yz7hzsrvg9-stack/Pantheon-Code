/*
 * PCConductorGateway.h -- the conductor-owned per-call Contract 02 gateway.  Mac OS X 10.5 / GCC 4.0, manual retain/release,
 * no blocks, no properties, no fast enumeration.
 *
 * STATUS: UNVERIFIED.  Objective-C that has not been compiled by a native toolchain or executed.  The C decisions it calls
 * (PCConductorGatewayCore.c) ARE compiled and tested on Linux.
 *
 * WHAT THIS IS.  A faithful port of the retiring session's per-call gateway (Rev6.5 Agent/PCAgentSession.m:
 * -executeSessionToolNamed:..., -executeContainedSessionToolNamed:..., -gatewayAdmissionForToolNamed:...,
 * -gatewayClassRefusalForCapability:..., -canonicalToolResultForToolName:...context:, -recordCapabilityExecutionException:...,
 * -toolResultByRecordingBinaryLabEvidenceForToolName:..., the offer methods, -runTransactionTurnBoundary,
 * -accountCompletedModelDecisionWithTrace:, -reconcileTransactionScopesAtBoundary:...) so that PCConductor no longer bypasses
 * admission, policy, the mutation-journal bracket, evidence retention or the single Contract 02 envelope crossing.
 * It owns NO scientific policy, no lifecycle and no loop: PCConductor is still the one conductor.  It does not import or call
 * PCAgentSession, PCLivenessController, PCExecutionArbiter or PCEpistemicOrchestrator.
 *
 * ORDERED STEPS of -executeCallNamed:... (as in the Session):
 *   0 crossing context + [adapter setCurrentCallContext:]
 *   1 GATEWAY_ENTRY: pc_mj_depth() == 0 and scientificCommitScopeDepth == 0, else HOST MUTATION_SCOPE_UNBALANCED
 *   2 TOOL_EXPLICITLY_PROHIBITED_BY_USER (user prohibition list; empty in the conductor)
 *   3 CAPABILITY_NOT_ADVERTISED (the advertised set is the one dynamic offer; see below)
 *   4 arguments must parse to a JSON object (CAPABILITY_ARGUMENTS_NOT_JSON)
 *   5 executor binding: adapter, lineage owner, per-call S-3 rebind (bindBinaryLabRunInvestigationIdentifier: then
 *     setBinaryLabRequiredInvestigationIdentifier:), writes/web/objective
 *   6 R6 typed admission (admitDirectArguments:) unless journaled; declared sentinels become absent
 *   7 contained dispatch (@try): class gate, PCPolicyEngine decision, stop re-check, route dispatch bracketed by
 *     pc_mj_last_seq() before/after, evidence retention, the one C02 crossing unless the result already carries
 *     c02_crossing_token; @catch: pc_mj_unwind, abandonScientificCommitScopeToDepth:0, PCCapabilityExecutionExceptionFacts
 *     (containment GATEWAY), HOST CAPABILITY_EXECUTION_EXCEPTION
 *
 * ONE DYNAMIC OFFER SOURCE.  -installTurnOffer: computes pc_cgw_offer_vector() once; the same bytes are installed in C02
 * (setOfferRevision:absence:) and define -offeredToolNames (the model-visible schema names) and the advertised set the
 * gateway admits.  There is no second predicate.
 *
 * NOT PORTED (stated, not hidden): the model-boundary handle codec (resolvedArgumentsWithModelHandles:), Session routes
 * (retained-result read, completion declaration), IDE concerns (change-ledger S12 record, build checkpoints, Ask-mode web
 * approval, progress delegates for external evidence acquisition) and the arbiter's dependency registration
 * (executionRegisterDependenciesFromEnvelope:, executionCollectHostDiagnostics:).  Those routes are withheld by the offer
 * (pc_cgw_connected is all zero) and are therefore unreachable.
 */
#import <Foundation/Foundation.h>
#include "PCConductorGatewayCore.h"

@class PCToolExecutor;
@class PCTransactionAdapter;
@class PCLineageOwner;
@class PCPolicyEngine;

/* The result of one gateway call.  `result` has crossed Contract 02 exactly once. */
@interface PCConductorGatewayOutcome : NSObject
{
    NSDictionary *_result;
    NSString *_hostDefect;          /* non-nil: a HOST invariant failed; the conductor aborts the rest of the batch and pauses */
    NSString *_evidenceIdentifier;
    NSString *_resourceBoundNote;
    BOOL _dispatched;               /* permission start recorded; the owner route may then be invoked */
    BOOL _evidenceRetained;         /* retention succeeded (or was not required) */
    BOOL _semanticallyReplayed;
    BOOL _ownerEstablishedObservation;
}
- (NSDictionary *)result;
- (NSString *)hostDefect;
- (NSString *)evidenceIdentifier;
- (NSString *)resourceBoundNote;
/* Called by the conductor while holding its permission-state lock. */
- (void)setDispatched:(BOOL)dispatched;
- (BOOL)evidenceRetained;
- (BOOL)semanticallyReplayed;
- (BOOL)ownerEstablishedObservation;
@end

/* Routes the gateway cannot own.  The conductor implements them. */
@protocol PCConductorGatewayRoutes <NSObject>
/* PCAP_ROUTE_CONDUCTOR_NOTEBOOK: the conductor's own planning tool.  *defect is set on a host fault. */
- (NSDictionary *)gatewayExecuteNotebookToolNamed:(NSString *)name arguments:(NSDictionary *)arguments turn:(unsigned int)turn defect:(NSString **)defect;
- (BOOL)gatewayStopRequested;
/* Atomically check current permission and mark the call started. The offered
 * policy remains an independent ceiling checked by the gateway. */
- (BOOL)gatewayBeginDispatchForTool:(NSString *)tool policy:(const pc_cgw_policy *)policy outcome:(PCConductorGatewayOutcome *)outcome stopped:(BOOL *)stopped;
/* The registry route PCCAP_ROUTE_CONDUCTOR_RETAINED_RESULT (read_tool_result), served by the conductor's pager.  Dispatched only when
 * the offer policy connects it.  *defect is set on a host fault. */
- (NSDictionary *)gatewayExecuteRetainedResultReadWithArguments:(NSDictionary *)arguments turn:(unsigned int)turn defect:(NSString **)defect;
/* The registry route PCCAP_ROUTE_CONDUCTOR_REFERENCE_PAGE (read_reference_page): one page of references with a count and a continuation
 * cursor over the reference projection.  Dispatched only when the offer policy connects it.  *defect is set on a host fault. */
- (NSDictionary *)gatewayExecuteReferencePageReadWithArguments:(NSDictionary *)arguments turn:(unsigned int)turn defect:(NSString **)defect;
@optional
/* S6: the Ask-mode web-research approval for ONE call (YES = admitted).  Absent = admitted (no Ask setting). */
- (BOOL)gatewayWebResearchApprovedForToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;
/* Authority tiers (19 Dec 2026): the target veto for ONE run_command call naming target_paths (YES = admitted).  Absent = admitted. */
- (BOOL)gatewayCommandTargetApprovedForToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;
/* S6: the owner-side post-step of an executed result (the build checkpoint).  Returns the (possibly decorated) result; never nil for a non-nil input. */
- (NSDictionary *)gatewayDecorateExecutedResult:(NSDictionary *)executed toolName:(NSString *)toolName;
- (void)gatewayNote:(NSString *)line;
@end

@interface PCConductorGateway : NSObject
{
    NSString *_workspaceRoot;
    PCLineageOwner *_owner;                 /* non-owning: the conductor's lease holder */
    id _routes;                             /* non-owning */
    PCToolExecutor *_executor;              /* non-owning: the conductor's specialist executor */
    PCTransactionAdapter *_transaction;     /* retained: one Contract 02 engine per leased lineage */
    BOOL _closing;
    id _operationCustody; /* retained in-flight or uncertain call context */
    PCPolicyEngine *_policy;                /* retained: the one owner of the write discipline */
    NSString *_investigationIdentifier;
    NSArray *_prohibitedTools;
    pc_cgw_policy _offerPolicy;
    NSData *_offerAbsence;                  /* the installed vector; nil until installTurnOffer succeeds */
    NSArray *_offeredNames;
    unsigned long _offerRevision;
}

/* Cross an already-proved exact Build/Clean receipt without dispatching it. */
- (NSDictionary *)crossRecoveredBuildResult:(NSDictionary *)result toolName:(NSString *)toolName arguments:(NSDictionary *)arguments;
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot lineageOwner:(PCLineageOwner *)owner routes:(id)routes;

/* The conductor's authority ceiling and connected-route set.  Defaults to pc_cgw_policy_default(): nothing effectful
 * connected.  Must be set before -openTransaction:. */
- (void)setOfferPolicy:(const pc_cgw_policy *)policy;
- (void)setProhibitedTools:(NSArray *)names;

/* Adapter open at start AND resume: [[PCTransactionAdapter alloc] initWithLineageOwner:reason:] then
 * registerDirectCapabilitiesFromCanonicalRecords:[PCCapabilityDefinitions allCanonicalRecords].  Closes any prior adapter. */
- (BOOL)openTransactionReason:(NSString **)reason;
- (PCTransactionAdapter *)transaction;

/* Binds the specialist executor and run-scoped investigation. */
- (BOOL)bindExecutor:(PCToolExecutor *)executor investigation:(NSString *)investigation reason:(NSString **)reason;

/* Session boundaries.  Each returns NO when Contract 02 state did not become durable; the caller fails closed. */
- (BOOL)reconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason;      /* SEGMENT_START / RESUME_OR_RETURN_FROM_WAIT */
- (BOOL)runTransactionTurnBoundary:(NSString **)reason;                                  /* C02 7.4 before every model turn */
- (BOOL)accountCompletedModelDecisionForTurn:(unsigned long)turn reason:(NSString **)reason;
- (NSDictionary *)lastBoundaryDefect;
- (BOOL)pendingModelDecisionTurn:(unsigned long *)turn;

/* The one dynamic offer (installTurnOfferIntoTools:).  Recomputes; installs in C02 only when it differs from the installed
 * vector or none is installed.  NO + *reason: nothing was installed. */
- (BOOL)installTurnOffer:(NSString **)reason;
- (BOOL)offerInstalled;
- (NSArray *)offeredToolNames;              /* model-visible names: exactly the entries whose absence is 0; nil before install */
- (BOOL)isAdvertised:(NSString *)name;
- (int)offerAbsenceForCapability:(NSString *)name;   /* the installed C02 vector's answer (-1: no offer) */

/* One model-requested call, through every gateway step.  `rawArguments` is the model's arguments (a dictionary, a JSON
 * string, or nil).  Never throws.  The returned outcome's result has crossed C02. */
- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName
                                   rawArguments:(id)rawArguments
                                           turn:(unsigned int)turn
                                 callIdentifier:(NSString *)callIdentifier;
/* Same call with its already-durable original journal digest for owner provenance. */
- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
                                 callIdentifier:(NSString *)callIdentifier journalHash:(NSString *)journalHash;
- (PCConductorGatewayOutcome *)continueRecoveredReconciliationNamed:(NSString *)toolName rawArguments:(id)rawArguments
    turn:(unsigned int)turn callIdentifier:(NSString *)callIdentifier transaction:(NSString *)transaction journalHash:(NSString *)journalHash;

/* The identity is taken from the retained decision for this call. */
- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity;
- (PCConductorGatewayOutcome *)continueRecoveredReconciliationNamed:(NSString *)toolName rawArguments:(id)rawArguments
    turn:(unsigned int)turn callIdentifier:(NSString *)callIdentifier transaction:(NSString *)transaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity;

/* Closes and releases the adapter.  Idempotent.  Must precede the lineage lease release. */
- (void)close;
- (BOOL)closeChecked:(NSString **)reason;
- (BOOL)prepareForTeardown:(NSString **)reason;
/* After retaining the uncertain call's bounded journal/result, quarantine its
 * operation without permitting any further model dispatch. */
- (void)quarantineUncertainOperation;
@end
