/*
 * PCConductor.h -- the Pantheon conductor (Objective-C).  Mac OS X 10.5 / GCC 4.0, manual retain/release, no blocks.
 *
 * Governing rule (clean-sheet design, 3 Nov 2026): the conductor coordinates facts and decisions owned elsewhere.  It never
 * creates a second authority, invents a scientific obligation, or hides an uncertain outcome.
 *
 * ONE loop.  Per turn: build context from durable state -> ask the provider -> run each tool call through the existing
 * PCToolExecutor (STARTED journalled first) -> retain evidence through the existing evidence owner -> commit the turn through
 * PCLineageOwner -> update the one investigation record.  Owners used, not re-implemented:
 *     PCLineageOwner        leases, lineage identity, segments, the canonical TURN_COMMITTED cursor, epoch fence
 *     PCToolExecutor        every tool, and evidence retention (recordBinaryLabEvidenceForToolName:...)
 *     PCCapabilityAuthority the one tool table (progress_class and journal_effect are columns of its rows)
 *     PCConductorCore.c     the four-state record, single supervision state machine (pc_sup), call journal (portable C)
 *
 * PER-CALL GATEWAY (S1, UNVERIFIED Objective-C): every model-requested call crosses PCConductorGateway, the conductor-owned port of
 * the retiring session's Contract 02 gateway (admission, class gate, PCPolicyEngine, mutation-journal bracket, evidence retention,
 * the single C02 envelope).  The same gateway opens the C02 adapter, installs the one dynamic offer (model-visible names and the C02
 * absence vector come from one computation) and runs the C02 boundaries at start AND resume.
 *
 * INTERRUPTED-TURN RECOVERY (S2, UNVERIFIED Objective-C; the classification is portable C and tested): a lineage whose cursor is
 * behind a retained decision is resumed by completing THAT turn from its durable records: C02 boundary reconciliation first, then
 * each call by its journal fact -- finished calls reuse their fully retained result, never-started calls run, an open read-only
 * call is run again, an uncertain external effect is closed explicitly as UNCERTAIN and never replayed.  Open workspace/evidence
 * effects still refuse (no owner reconciliation is connected: effectful routes remain withheld).
 *
 * PRESENT IN THIS ISOLATED WORKTREE: a read-only Binary Lab slice that binds the Contract 02 adapter,
 * regenerates a bounded context from durable notebook and lineage records, and can take a scripted provider OR an
 * injected PCConductorLiveProvider. The live adapter uses the existing HTTP transports and PCResourceLedger; it is NOT
 * connected to the application UI, and neither adapter has been compiled with a native Foundation SDK.
 *
 * PENDING OPERATIONS (S4, UNVERIFIED Objective-C; decisions are portable C, PCConductorPending.c): acquisition / user-test / capability-request /
 * repair capabilities are dispatched by their owners through the gateway and Contract 02; the conductor holds only REFERENCES to every
 * owner-backed pending operation, reads every state from the owner, stays ACTIVE while independent work can proceed, and records the core's
 * single wait identity only for a genuine global wait.  Crash reconciliation reads the owner's receipts, never PREPARING/ISSUED labels.
 *
 * CURRENTLY NOT IMPLEMENTED: general IDE write/build/test, evidence-backed notebook closure via
 * the model, whole-corpus closure, scientific observation canonicalisation for all tools, native UI wiring, the clean
 * removal of Session/arbiter/liveness/orchestrator. Thus Gate 1 and Gate 2 remain FAIL; do not run on the G5.

 */
#import <Foundation/Foundation.h>
#include "PCConductorCore.h"
#include "PCConductorNotebook.h"
#include "PCConductorPending.h"
#include "PCConductorTerminal.h"

@class PCWorkspace;
@class PCChangeLedger;
@class PCToolExecutor;
@class PCLineageOwner;
@class PCTransactionAdapter;
@class PCConductorGateway;
@class PCConductorObservations;

/* Provider-neutral.  One model decision per call.  The wire format lives only behind this protocol.
 * Returns {@"text": NSString (optional), @"calls": NSArray of {@"name": NSString, @"arguments": NSDictionary}} or nil with
 * *error set.  Live calls also carry @"provider_call_id"; the conductor mints separate host identifiers. */
@protocol PCConductorProviderControl <NSObject>
- (BOOL)gatewayStopRequested;
- (void)emitActivity:(NSString *)activity;
@end

@protocol PCConductorProvider <NSObject>
- (NSDictionary *)decideWithContext:(NSString *)context toolNames:(NSArray *)toolNames error:(NSString **)error;
@optional
- (NSDictionary *)decideWithContext:(NSString *)context toolNames:(NSArray *)toolNames control:(id<PCConductorProviderControl>)control error:(NSString **)error;
/* The scripted provider has no external effects; the live provider binds its canonical resource ledger here. */
- (BOOL)bindLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason;
- (void)setCurrentTurn:(unsigned int)turn;
/* Supply only the last committed decision and its ordered retained results. */
- (BOOL)setPreviousDecision:(NSDictionary *)decision resultJSONs:(NSArray *)results error:(NSString **)error;
- (NSDictionary *)prepareContinuationWithTurns:(NSArray *)turns byteBudget:(NSUInteger)budget error:(NSString **)error;
- (void)setContinuationContextPrefix:(NSString *)prefix currentContext:(NSString *)current portableFallbackContext:(NSString *)fallback delivery:(NSDictionary *)delivery;
- (void)resetScientificContinuation;
- (NSUInteger)contextLimitTokens;
- (void)setContextLimitTokens:(NSUInteger)tokens;
- (NSUInteger)contextSoftHistoryLimit;
- (NSUInteger)contextHardHistoryLimit;
- (void)restoreContextLimitMeasurement:(NSDictionary *)measurement;
- (BOOL)recordCommittedTurn:(unsigned int)turn reason:(NSString **)reason;
- (BOOL)beginActiveRun:(NSString **)reason;
- (BOOL)checkpointActiveRun:(NSString **)reason;
- (BOOL)endActiveRun:(NSString **)reason;
- (NSDictionary *)resourceUsageSummary;
- (BOOL)noteRetainedResourceGap:(NSString **)reason;
- (void)cancelActiveRequest;
- (void)endBoundRun;
@end

@interface PCConductor : NSObject <PCConductorProviderControl>
{
    NSString *_workspaceRoot;
    NSString *_historyRoot;
    id<PCConductorProvider> _provider;      /* retained for the lifetime of this conductor run */
    id _activityDelegate;                   /* retained until checked close */
    PCWorkspace *_workspace;
    PCToolExecutor *_executor;
    PCLineageOwner *_owner;
    unsigned long long _callSessionEpoch;
    unsigned long long _callCursorEpoch;
    NSString *_callCursorSegment;
    BOOL _callCursorBorn;
    pc_calls_session *_callSession;         /* disposable, epoch-fenced journal cache; never the cursor owner */
    PCConductorGateway *_gateway;           /* conductor-owned per-call Contract 02 gateway; owns the adapter below */
    PCTransactionAdapter *_transaction;     /* NON-OWNING mirror of the gateway's Contract 02 adapter (one per leased lineage) */
    NSString *_lineageIdentifier;
    NSString *_investigationIdentifier;     /* the Binary Lab investigation the host opened for this lineage */
    NSString *_stateRoot;                   /* <history>/Stage16/Lineages/<id>/conductor : owner-derived, never caller-chosen */
    NSString *_recordPath;
    NSString *_notebookPath;
    NSString *_checkpointValidationNotice;  /* discarded checkpoint diagnostic; canonical owners remain authoritative */
    PCConductorObservations *_observations;
    pc_notebook *_notebook;         /* planning only; no duplicate evidence or conclusion authority */
    BOOL _notebookUnavailable;      /* unavailable notes are not evidence that no notes existed */
    pc_cond_record _record;
    BOOL _recordLoaded;
    BOOL _open;
    BOOL _userControlOnly;
    BOOL _closeInProgress;
    BOOL _lifecycleCustody;
    BOOL _lifecycleStarting;
    BOOL _closedForDealloc;
    BOOL _teardownInProgress;
    BOOL _userEndSettlementOnly; /* reuse recovery driver without dispatching new/effectful calls */
    BOOL _userEndSettlementSucceeded;
    BOOL _providerBoundForRun;
    BOOL _resourceGapUnretained;
    NSDictionary *_lastBoundaryDefect;
    NSString *_recordWriteFailure; /* transient detail for decision/accounting record writers */
    NSString *_lifecyclePublicationError; /* transient scheduling hold, never a durable lifecycle state */
    volatile BOOL _stopRequested;
    BOOL _stopRetired;   /* 20-12: YES once the adapter has ended runnable execution, until the next start/resume/run */
    NSMutableArray *_log;
    NSString *_lastResultText;
    NSString *_lastModelText;
    /* Interrupted-turn recovery plan (nil/0 when none).  Built by -settleOpenCalls:error:, consumed by the next -runTurns:. */
    unsigned int _recoveryTurn;
    NSDictionary *_recoveryDecision;
    NSArray *_recoveryActions;              /* NSNumber pc_cgw_recovery_action per call, in call order */
    NSArray *_recoveryProgress;             /* NSNumber pc_progress recorded in the journal for finished calls */
    NSArray *_recoveryOwnerTransactions;    /* exact proved transaction identifier per call, or empty string */
    NSSet *_recoveryOwnerFailures;          /* same plan's failed attempts; never a successful-recovery fallback */
    void *_refs;                            /* pc_refs *: the disposable reference projection (PCConductorRefs.c); NULL until opened */
    NSMutableArray *_notebookTurnReferenceEvents; /* staged events in call order, including recovered calls */
    unsigned int _currentCallTurn, _currentCallIndex;   /* the call in flight (notebook write-ahead record key) */
    unsigned int _noticeInFlight;           /* supervision notice id carried by the request being made; 0 none; delivered only on acceptance */
    unsigned int _auditAppended;            /* highest supervision audit sequence already written as a durable lineage line */
    BOOL _recoveryStandaloneJournal;        /* uncommitted journal entries exist: no cached session until the turn commits */
    BOOL _recoveryNeedsReplan;              /* a user pause interrupted completion of a retained decision */
    /* S4 (UNVERIFIED Objective-C): REFERENCES to owner-backed pending operations.  State is always the owner's answer; the set is
     * a disposable cache re-derived from the owner's outstanding list and mirrored in the lineage record "pendingrefs-rec". */
    pc_pend_set _pending;
    NSMutableArray *_breadcrumbs;           /* bounded: the OWNERS' own diagnostics (code: detail [owner: x]); never a conductor-made command */
    NSString *_persistedPendingRefs;        /* the text last written to the lineage record */
    BOOL _pendingHistoryUnknown;            /* an unwitnessed legacy absence cannot prove a complete history */
    pc_pend_consent _consent;               /* licence/consent model, fed ONLY from the owner's LICENCE receipt: a decline is not terminal */
    BOOL _lastReceiptFaultWasDefect;        /* S4: the last refresh kept a reference because an owner receipt was a HOST DEFECT (vs merely unavailable) */
    NSDictionary *_lastUserTestOutcome;     /* the OWNER's answer to the last applied user-test result (never reinterpreted) */
    NSMutableArray *_userInputs;            /* S6: {identifier, text, presented}; mirrors the lineage records uin-NNNN / uinp-NNNN */
    NSString *_userInputsLineage;
    unsigned int _userInputSeq;
    NSMutableArray *_continuityMaterial;
    NSDictionary *_continuityPortableLatest;
    NSString *_continuityPrefix, *_continuityCommission, *_continuityOwnerSnapshot;
    NSString *_continuityNotebook, *_pendingContinuityNotebook;
    NSArray *_pendingContinuityReplaySpans; /* CC-2 */
    BOOL _continuityNeedsNotebook;
    unsigned int _continuitySummarySource, _continuitySummaryThrough, _continuityCompactedThrough;
    NSMutableArray *_continuityGroups;       /* bounded committed native groups, presentation only */
    NSMutableArray *_inputsShown;           /* S6: identifiers carried by the turn being built */
    NSMutableArray *_presentedInputsPending; /* S6: identifiers shown to the model since the last -takePresentedUserInputIdentifiers */
    PCChangeLedger *_changeLedger;          /* S6/S12: non-nil exactly when writes are admitted; the executor's ledger */
    NSString *_changeLedgerBindingWrittenPath;
    NSString *_ledgerDefect;                /* S6/S12: a named host defect (constant string) the run stops on at the next boundary */
    int _permissionMode;                    /* S6: pc_perm_mode; UNSET (0) leaves the pre-existing ceiling untouched */
    unsigned int _approvedClassMask;        /* S6: classes the user approved under the current mode (cleared on a mode change) */
    unsigned long _permissionRevision;       /* changes whenever the mode changes, including away-and-back */
    id _approvalSource;                     /* S6: assigned, not retained (the adapter): -conductorRequestTaskApproval: */
    BOOL _commandTargetApprovedForNextDispatch; /* Authority tiers: Medium's per-call target approval, consumed by the next dispatch */
    unsigned long long _commandTargetApprovalRevision;   /* Authority tiers: the permission revision the Medium approval was given under */
    NSArray *_commandTargetApprovedList;   /* Authority tiers: the canonical external locations the Medium user approved */
    NSMutableSet *_hostRunAcquisitionPackets;   /* Authority tiers: packets High has already run on this Mac in this session */
    NSDictionary *_lastConclusionFinding;   /* Gate 2 K: the Binary Lab owner's last ok:YES conclusion receipt that was NOT terminal (designation, reason, a6Conditions); presentation only, cleared on an accepted terminal */
    BOOL _findingPresentationUnavailable; /* bounded reopen projection only */
    NSString *_nonterminalText;             /* Owner reasons or a factual unavailable-corpus recheck notice, shown while terminal state cannot be confirmed. */
    NSString *_codingWorkspaceSummary;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot historyRoot:(NSString *)historyRoot provider:(id<PCConductorProvider>)provider;

/* Read-only interpretation of a committed turn for the history exporter. */
+ (NSDictionary *)exportFactsForCommittedTurnBody:(NSString *)body turn:(unsigned int)turn decision:(NSDictionary *)decision;
/* Exact raw retained decision-argument digest for journal binding. */
+ (NSString *)exportArgumentHashForDecisionText:(NSString *)decision index:(NSUInteger)index;
/* 13 Dec (owner): a Development task's reported findings (report_problems), folded from its committed records:
 * {state: NONE|REPORTED|UNAVAILABLE, findings: [{id,path,first_line,last_line,kind,description,suggestion,related,
 * status: open|fixed|withdrawn, reason, reported_by}], fix_targets: [qualified IDs its Fix binding names]}. */
+ (NSDictionary *)developmentFindingsInHistoryRoot:(NSString *)history lineage:(NSString *)lineage;

/* Fresh investigation: leases, lineage, segment, host-opened Binary Lab investigation, record ACTIVE.  NO + *error on any failure
 * (nothing is half-started: leases are released). */
- (BOOL)startInvestigationWithObjective:(NSString *)objective error:(NSString **)error;
/* The full commission as the lineage owner's S1 intent revision 1 (keys: objective [required], investigation_mode, completion_condition,
 * constraints, scope_exclusions, prohibited_tools, task_class).  The investigation record holds only the REFERENCE "intent:<lineage>#<revision>",
 * so a commission of any length (and any UTF-8) is never truncated and amendments (-reviseIntent: by the owner) are read at the next context. */
- (BOOL)startInvestigationWithCommission:(NSDictionary *)commission error:(NSString **)error;
/* Explicit recovery of the reference projection from the committed turn records (the ONLY operation that enumerates history).  Never called
 * per decision.  NO + *error when the originals cannot be enumerated; the projection then stays REBUILD NEEDED and every query says so. */
- (BOOL)rebuildReferenceProjection:(NSString **)error;

/* Reopen a lineage this process does not hold: leases, new segment, re-bind of the recorded investigation, RECOVER event, journal
 * settlement.  The record is read strictly; a damaged record is NO, never repaired. */
- (BOOL)resumeLineage:(NSString *)lineageIdentifier error:(NSString **)error;
/* Safe retained recovery for direct user End or scope change; cannot run model turns. */
- (BOOL)resumeLineageForUserControl:(NSString *)lineageIdentifier error:(NSString **)error;

/* PAUSED(user) -> ACTIVE through the transition table.  NO if the record is not in a state the user may resume. */
- (BOOL)userResume:(NSString **)error;
- (BOOL)resumeWaitingForRetainedInput:(NSString *)identifier error:(NSString **)error;
- (BOOL)resumeUserEndedLineage:(NSString *)lineageIdentifier withUserInput:(NSString *)text identifier:(NSString **)identifier error:(NSString **)error;

/* Run at most maxTurns committed turns (a harness bound, not a product limit).  Returns the record state afterwards. */
- (pc_cond_state)runTurns:(unsigned int)maxTurns;
- (NSDictionary *)lastBoundaryDefect;
/* Interrupted effects requiring the existing owner/journal recovery before End. */
- (NSArray *)unsettledRecoveryEffects;
/* Non-nil after a required lifecycle transition could not be published. */
- (NSString *)lifecyclePublicationError;
/* Transient scheduling hold while an already-requested supervision pause awaits live-operation settlement. */
- (BOOL)waitingForSupervisionSettlement;
- (BOOL)resourceGapUnretained;

/* ---- S4: owner-backed pending operations (UNVERIFIED Objective-C; the decisions are portable C, PCConductorPending.c) ----
 * The run is ACTIVE while independent work can proceed.  It is WAITING (the core's single wait identity, recorded with the first
 * pending reference) only when nothing independent is runnable, the model yielded, or the owner declares a global dependency.  Every state
 * below is the owner's answer; the conductor accepts nothing, infers nothing, and converts no failure into a scientific absence. */
/* The host's "returned"/Resume action and lineage open: the owners take in whatever returned (evidence intake, local access), every
 * reference is re-asked of its owner, and a WAITING record is reconciled from the OWNER's receipts (never from PREPARING/ISSUED labels).
 * NO + *error only when the transition could not be made durable. */
- (BOOL)reconcilePendingOperations:(NSString **)error;
/* A structured user-test result captured by the host: applied by the OWNER (binaryLabApplyUserTestResult:), then reconciled.  Returns the
 * owner's own envelope unchanged (nil when no run is open). */
- (NSDictionary *)submitUserTestResult:(NSDictionary *)structuredResult error:(NSString **)error;
/* Presenter view: one dictionary per reference {kind, owner_ref, dependent_scope, owner_state, partial_returns}. */
- (NSArray *)pendingOperations;
- (NSDictionary *)userActionProjection;
- (NSDictionary *)userCheckProjection;
- (BOOL)pendingPresentationAvailable;
/* The owners' own diagnostics (licence / capability-repair / intake), as recorded; never a retry command. */
- (NSArray *)pendingBreadcrumbs;
/* S4: licence consent is the OWNER's retained fact.  The conductor reads the external-evidence owner's typed LICENCE receipt each refresh and
 * feeds the consent model from it (PC_PEND_C_*: NONE / ASKED / DECLINED / AUTHORISED); no caller can supply a receipt.  A decline is never
 * terminal, and the receipt records authority without refusing anything (information, not permission). */
/* ---- S6: the user's End Investigation (a lifecycle fact distinct from scientific completion), restart discovery, presented-input drain ----
 * -userEnd: writes the durable receipt then ends the record (PC_END_USER); idempotent for a user-ended record, refused for any other end.
 * -endLineageByUser: opens a retained lineage, ends it and closes.  +recoverableLineagesInHistoryRoot: is read-only (no lease): the non-ended
 * conductor lineages (state ACTIVE = interrupted by a crash) and the damaged records (never silently skipped); also the ended ones a user
 * can select: user-ended (end_reason USER) and, since 21 Dec, concluded (end_reason CONCLUDED, selectable for follow-up questions only).
 * -takePresentedUserInputIdentifiers drains the identifiers of mid-run inputs the model was shown (the adapter posts its notification from them). */
- (BOOL)userEnd:(NSString **)error;
+ (NSArray *)recoverableLineagesInHistoryRoot:(NSString *)historyRoot error:(NSString **)error;
- (NSArray *)takePresentedUserInputIdentifiers;

/* Scientific or user-ended summary; nil while the investigation has not ended. */
- (NSString *)finalSummary;
- (NSString *)finalSummaryForTerminalPresentation:(NSDictionary *)presentation;

/* ---- S6: mid-run user input.  Durable and lineage-fenced (records uin-NNNN, uinp-NNNN); shown verbatim in the next turn's context.
 * NO + *reason when no live run exists or the message could not be retained (it is then NOT accepted).  Safe from any thread. */
- (BOOL)submitUserInput:(NSString *)text identifier:(NSString **)identifier task:(NSString **)task reason:(NSString **)reason;
- (BOOL)isUserInputPending:(NSString *)identifier;

/* ---- Gate 2 K (UNVERIFIED Objective-C): the user's explicit, authorised scope change for ONE declared user-required deliverable (Charter A6
 * condition 1, "authenticated user-authorised scope change").  The conductor only ROUTES the user's act; A6 decides in the Binary Lab owner.
 * Inputs come from the UI's explicit fields (deliverable, change EXCLUDED|REDUCED|REPLACED, the user's own statement); NEVER from model text and
 * never reachable from a tool call.  Steps: (1) the statement is retained as a durable user-input record uin-NNNN (the same record a mid-run message
 * makes; the model is shown it verbatim); (2) that record is re-read and must be non-empty, otherwise NOTHING is written; (3) under the held lineage
 * lease the owner commits S1 revision n+1 through -[PCLineageOwner reviseIntent:...] carrying the cumulative `authorised_scope_changes`
 * [{deliverable_id, change, user_authority_ref = uin-NNNN}] and makes it COHERENT.  Refused (NO + *reason, no revision) when the run is not open or is
 * ended, the lease is not held, the deliverable is not one the commission declares (`user_required_deliverables`), the change word is not one of the
 * three, the statement is empty, the user record cannot be retained and re-read, or the intent cannot be read exactly.  *userRecord/*revision are set
 * on success. ---- */
- (BOOL)recordUserAuthorisedScopeChangeForDeliverable:(NSString *)deliverableIdentifier change:(NSString *)change statement:(NSString *)statement
                                           userRecord:(NSString **)userRecord revision:(unsigned long *)revision reason:(NSString **)reason;

/* ---- S6: permission modes (UNVERIFIED Objective-C; the table is portable C, PCConductorPermission.c, a port of the Session's D18-08 grant table) ----
 * -setPermissionMode: takes the typed "LOW"/"MEDIUM"/"HIGH" (anything else is UNSET, which leaves the conductor's ceiling unchanged); it takes effect at
 * dispatch start for already offered calls; offers are refreshed at the next turn boundary. A class the mode does not grant is admitted only after -requestApprovalForClasses:, which asks the host through the
 * approval source (an object answering -conductorRequestTaskApproval:(NSMutableDictionary *), keys prompt/capabilities/permission_mode, answer
 * request[@"approved"]); it returns the class names newly approved.  The source is NOT retained. */
- (void)setPermissionMode:(NSString *)mode;
- (NSString *)permissionMode;
- (void)setApprovalSource:(id)source;
- (NSArray *)requestApprovalForClasses:(NSArray *)classNames;
- (BOOL)permissionGrantedForClass:(NSString *)className;

/* ---- S5: terminal consistency (UNVERIFIED Objective-C; decisions are portable C, PCConductorTerminal.c) ----
 * Before every ordinary provider request the conductor reads the Scientific Terminal Authority (read-only) and: publishes the terminal
 * receipt and ends the run when the owner accepted a conclusion; tells the model truthfully that the state is NONTERMINAL, with the owner's own
 * named reasons, when it is legitimately incomplete; and, when the owners contradict each other or cannot answer, runs the existing host
 * recovery once and otherwise pauses with a recoverable HOST_DEFECT that is not attributed to the model. */
/* Presentation of the end: kind, outcome, terminal_receipt and optional nonterminal_finding.
 * Scientific conclusions are model-reported, with completion_accounting and its uncertainty; successful_outcome applies to non-scientific endings. */
- (NSDictionary *)terminalPresentation;
/* Read-only proof inputs captured from the exact live terminal owner before checked close. */
/* Presentation-only owner observation; nil means unavailable. */
- (NSString *)scientificOutcomeForPresentation;

/* Safe from any thread: the loop pauses at the next turn boundary (USER pause). */
- (BOOL)requestStopIfActive;
/* Safe from any thread: requests cancellation of the provider request and of the build, command, runtime, research and
 * Binary Lab work this conductor still owns, WITHOUT latching a Stop (for a held close: a latched Stop would pause the
 * next continuation).  YES when the conductor could be addressed.  Cancellation does not by itself establish settlement. */
- (BOOL)requestOwnedWorkCancellation;
/* Called by the presenter when its run loop has returned (before it builds the result or closes): no loop remains to
 * consume a Stop, so an outstanding one is retired and later Stops only cancel owned work until the next start, resume
 * or -runTurns:.  Safe from any thread. */
- (void)endRunnableExecution;
- (void)setActivityDelegate:(id)delegate;

/* Release leases and the executor binding.  Idempotent. */
- (void)close;
- (BOOL)closeChecked:(NSString **)error;

- (const pc_cond_record *)record;
- (NSDictionary *)resourceUsageSummary;
- (NSString *)lineageIdentifier;
- (NSString *)stateRoot;
- (PCLineageOwner *)lineageOwner;
- (NSArray *)log;                            /* human-readable lines, for the evidence archive */
- (NSString *)lastModelText;
@end
