#import <Cocoa/Cocoa.h>
/* Shared with coding completion: the exact existing test/build-input rule. */
FOUNDATION_EXPORT BOOL PCTestPathLooksLikeTrackedBuildInput(NSString *relative);
#import "../Stage16/PCLineageOwner.h"
#include "../Stage16/PCMutationJournal.h"
#include "PCRefusalProvenance.h"

@class PCWorkspace;
@class PCChangeLedger;
@class PCRuntimeManager;
@class PCDebuggerManager;
@class PCCommandRunner;
@class PCBuildManager;
@class PCPolicyEngine;
@class PCBinaryLabManager;
@class PCBinaryLabExternalEvidenceManager;
@class PCBinaryLabStaticEvidenceManager;
@class PCBinaryLabObservationManager;
@class PCBinaryLabConcurrencyManager;
@class PCBinaryLabAutonomyManager;
@class PCBinaryLabReconstructionManager;
@class PCReferenceResolver;
@class PCInvestigationIntentLayer;
@class PCLineageOwner;

@class PCTransactionAdapter;
@class PCEnvironmentInspector;

/* G5C16 RD-14 (amend-provenance §7.3 item 0 as amended by amend-final M3.3): the commit-scope token.  A plain C struct passed
 * by value (ObjC 1.0, GCC 4.0).  Minted by -enterScientificCommitScope at EVERY level; consumed by -leaveScientificCommitScope:. */
typedef struct { pc_mj_token mj; unsigned int level; } PCScopeToken;

/* G5C16 RD-14: the one rendering of a pc_mj_journal as the `mutation_journal` dictionary carried in `scientific_commit`
 * and in host_facts: {seq, closed, aborted, levels_unwound, owner_entries:[{kind,path}], owner_count, host_entries:[...],
 * host_count, syncs_unlabelled_owner, syncs_unlabelled_host, overflow} (NSNumbers; kind is "WRITE"|"SYNC"|"STORE_WRITE"|
 * "STORE_REMOVE").  NULL renders the absent journal {seq:0, closed:0, ...}. */
NSDictionary *PCMutationJournalDictionary(const pc_mj_journal *journal);

/* G5C16 R6 (mechanisms §2.7 "What is recorded"): the one classifier of a post-validation exception, shared by both containment
 * points (the Session gateway and the intent-layer trampolines).  Returns the R11 facts {exception_name, exception_reason
 * (<= 512 UTF-16 units, composed-character safe), capability, canonical_target, argument_fingerprint, admission:"ADMITTED",
 * containment:"GATEWAY"|"KERNEL_CALLBACK"}. */
NSDictionary *PCCapabilityExecutionExceptionFacts(id exception, NSString *capability, NSDictionary *arguments,
                                                  NSString *containment);
/* G5C16 R6 local fix (mechanisms §2.6): the executor's canonical checked unsigned parser (NSNumber that is not a CFBoolean, or
 * a decimal/0x string fully consumed by strtoull without overflow).  NO = not a valid unsigned value (*out untouched).
 * Retained (stored) arguments are typed at read with it (PCBinaryLabReconstructionManager left_offset / right_offset). */
BOOL PCCheckedUnsignedLongLong(id value, unsigned long long *out);
/* The existing capability-specific call-limit owner. */
BOOL PCToolDeclaresCallLimits(NSString *toolName);

/* G5C16 B-19 (provenance B.1): the Session states the change-ledger binding; the executor never infers it from nil. */
typedef enum { PCChangeLedgerBindingNotAdmitted = 0, PCChangeLedgerBindingBound = 1 } PCChangeLedgerBinding;

@interface PCToolExecutor : NSObject
{
    PCWorkspace *_workspace;
    PCEnvironmentInspector *_environmentInspector;
    PCChangeLedger *_changeLedger;
    NSString *_userRequest;
    NSArray *_openPatchDeliverableIdentifiers;
    NSDictionary *_deliverableProjection;   /* Gate 2 L: typed state of the OPTIONAL commission projection (nil = never set = UNREADABLE) */
    PCBuildManager *_buildManager;
    NSString *_lastQualifiedBuildIdentifier;
    BOOL _codingTask;
    volatile BOOL _checkStopRequested;   /* 13 Dec (Astra F8): Stop reaches a check_file from its admission to its end */
    NSString *_developmentFindingLineage;          /* 13 Dec (owner): report_problems qualifies its IDs with this task's lineage */
    NSMutableSet *_developmentKnownFindingIDs;     /* qualified IDs this task has already reported (rebuilt from its records on bind) */
    NSSet *_developmentFixTargetIDs;               /* qualified IDs of other tasks that this task's Fix binding may update or close */
    NSString *_activeWebRequestToken;
    PCPolicyEngine *_policyEngine;
    PCRuntimeManager *_runtimeManager;
    PCDebuggerManager *_debuggerManager;
    PCCommandRunner *_commandRunner;
    NSString *_taskIdentifier;
    PCBinaryLabManager *_binaryLabManager;
    NSString *_conclusionAttributionCallID;
    NSString *_conclusionOwnerReturnedCallID;
    NSString *_testAttributionCallID;
    NSDictionary *_testExecutionCallContext;
    NSDictionary *_testOwnerAttempt;
    PCBinaryLabExternalEvidenceManager *_binaryLabExternalEvidenceManager;
    PCBinaryLabStaticEvidenceManager *_binaryLabStaticEvidenceManager;
    PCBinaryLabObservationManager *_binaryLabObservationManager;
    PCBinaryLabConcurrencyManager *_binaryLabConcurrencyManager;
    PCBinaryLabAutonomyManager *_binaryLabAutonomyManager;
    PCBinaryLabReconstructionManager *_binaryLabReconstructionManager;
    PCReferenceResolver *_binaryLabReferenceResolver;
    PCInvestigationIntentLayer *_binaryLabInvestigationIntentLayer;
    PCLineageOwner *_lineageOwner;
    PCTransactionAdapter *_directCurrencyAdapter;   /* G5C14b D-06: the engine this executor answers direct owner currency for */
    BOOL _adapterChanging;
    unsigned _scientificCommitScopeDepth;
    BOOL _binaryLabEngagedForTask;
    int _binaryLabHostOpenMutation;   /* G5C16 SP3 item 4: pc_refusal_mutation of the last failed Binary Lab host open / re-bind through this executor (NONE when none failed) */
    BOOL _agentWritesAuthorized;   /* D18-10: the task's real write authority, for the execution-edge recheck */
    int _agentCommandScope;        /* Authority tiers: 0 read-only allowlist (Low/unset), 1 contained to the workspace (Medium), 2 + this call's target_paths (Medium approved), 3 + targets remembered for the task (High) */
    int _containmentProbeState;    /* Authority tiers: 0 not yet probed, 1 established, -1 not established (_containmentProbeDetail says why) */
    NSString *_containmentProbeDetail;
    NSMutableArray *_rememberedCommandTargets;   /* Authority tiers: external locations granted at High, kept while authority stays High in one epoch */
    unsigned long _rememberedTargetsRevision;    /* Authority tiers: the conductor permission revision those grants belong to */
    NSArray *_approvedCommandTargets;            /* Authority tiers: scope 2 only, the canonical locations the user approved for this call */
    BOOL _binaryLabStorageBindingFailed;   /* G5C16 F37-13: bindLineageStorageForHistoryRoot: returned NO (latched) */
    PCChangeLedgerBinding _changeLedgerBinding;   /* G5C16 B-19 */
}

- (id)initWithWorkspace:(PCWorkspace *)workspace;

- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger;

- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger
         taskIdentifier:(NSString *)taskIdentifier;
/* G5C16 B-19: the designated initialiser.  `binding` is BOUND when the task admits writes (a Change Ledger must be bound:
 * list_task_changes with a nil ledger is the HOST CHANGE_LEDGER_BINDING_INVALID), NOT_ADMITTED otherwise (list_task_changes
 * answers ok {ledger_state:"WRITES_NOT_ADMITTED", edits:[], edit_count:0}).  The four shorter initialisers pass
 * BOUND iff changeLedger != nil (non-Session callers only); the Session passes the binding explicitly. */
- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger
         taskIdentifier:(NSString *)taskIdentifier
    changeLedgerBinding:(PCChangeLedgerBinding)binding;

/* ---- G5C16 R3 / RD-6: the executor's declared-refusal family (amend-provenance §3.2).  Thin wrappers over
 * PCRefusalDeclaration.h with emitter "TOOL_EXECUTOR"; provenance and disposition are enum literals at the call site. ---- */
- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts;
- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message;

/* ---- G5C16 RD-14 (amend-provenance §7.3 as amended by amend-final M3.3): the per-model-call commit scope and mutation journal.
 * -enterScientificCommitScope opens a journal level (pc_mj_begin) and an executor level at EVERY call (lockstep); the manager
 * scope is begun at level 1 when a manager exists.
 * -leaveScientificCommitScope: closes with the caller's own token:
 *     nil                              an inner close (the outer scope reports);
 *     {committed, record_ids, ..., mutation_journal}   the outermost close (the manager's scientific_commit, or
 *                                      {committed:NO, record_ids:[]} without a manager, plus mutation_journal);
 *     {scope_unbalanced:YES, mutation_journal}   a token mismatch: the scope was abandoned to depth 0 and the caller
 *                                      returns hostFault MUTATION_SCOPE_UNBALANCED (invariant MUTATION_SCOPE_BALANCED).
 * -abandonScientificCommitScopeToDepth: is the only reset (containment points): depth := base; at base 0 the manager's
 *  -abandonScientificCommitScope result {abandoned_record_ids, owner_mutation_transaction} is returned (else {}).
 * -scientificCommitScopeDepth is the executor depth (exBase of the containment points; run-boundary residue). ---- */
- (PCScopeToken)enterScientificCommitScope;
- (NSDictionary *)leaveScientificCommitScope:(PCScopeToken)token;
- (NSDictionary *)abandonScientificCommitScopeToDepth:(unsigned int)base;
- (unsigned int)scientificCommitScopeDepth;

/* ---- G5C16 RD-3 / m13 / I1 bridges (amend-provenance §2.2-§2.4, amend-final m13, amend-contract §6.1): each forwards to the
 * Binary Lab manager and does nothing else (NO / nil without a manager). ---- */
- (BOOL)bindBinaryLabRunInvestigationIdentifier:(NSString *)identifier reason:(NSString **)reason;
- (NSString *)binaryLabRunBoundInvestigationIdentifier;
/* Read-only, already-bound owner projection for rebase; nil means unavailable. */
- (NSDictionary *)binaryLabRebaseWorkingState;
/* Read the bound investigation owner's mode; nil means unavailable. */
- (void)endBinaryLabRunBinding;
- (void)markBinaryLabSessionRunManager;

/* Inspection-only dispatcher. */
- (NSDictionary *)executeReadOnlyToolNamed:(NSString *)toolName
                                 arguments:(NSDictionary *)arguments;

/* Cumulative Agent dispatcher: read/edit/revert, build, command, test and runtime tools. */
- (NSDictionary *)executeAgentToolNamed:(NSString *)toolName
                              arguments:(NSDictionary *)arguments;

/* G5C12 N-4: the Change-Ledger source-state token (public for the Session's VERIFIED_BUILD provider fact T, amend-final M1.2). */
- (NSString *)changeLedgerSourceStateToken;
- (NSString *)changeLedgerSourceStateTokenCanonical:(BOOL)canonical;   /* F-14: liveness progress key only */

/* Binary Lab epistemic-state bridge. */
- (NSDictionary *)recordBinaryLabEvidenceForToolName:(NSString *)toolName
                                           arguments:(NSDictionary *)arguments
                                              result:(NSDictionary *)result;
/* Owner projections (read-only).  The Scientific Terminal Authority is the
   only route to the scientific outcome; with no engaged investigation it
   reports outcome NONE. */
- (NSDictionary *)binaryLabScientificTerminalState;
/* Read the owner record for presentation without performing corpus revalidation. */
- (NSDictionary *)binaryLabScientificTerminalPresentationState;
/* Read a conclusion already named by the bound owner; no activation or intake. */
- (NSDictionary *)binaryLabBoundTerminalConclusionForIdentifier:(NSString *)identifier;
- (NSDictionary *)binaryLabBoundNonterminalFindingForIdentifier:(NSString *)identifier;
- (void)setConclusionAttributionContext:(NSDictionary *)context;
- (BOOL)conclusionOwnerReturnedForCallID:(NSString *)callID;
- (void)resetConclusionOwnerReturned;
- (void)setTestAttributionContext:(NSDictionary *)context;
- (void)setTestExecutionCallContext:(NSDictionary *)context;
- (void)resetTestExecutionWitness;
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context;
- (NSString *)testBuildExecutionIdentifierForContext:(NSDictionary *)context;
- (void)resetTestOwnerAttempt;
- (NSDictionary *)testOwnerAttemptForCallID:(NSString *)callID;
/* C13 D-01: C04 continuation step 4 freshness refresh (public-web channel). */
- (BOOL)binaryLabObserveFreshness;
- (BOOL)binaryLabEnsureFreshnessEstablished;   /* RC579.1 */
- (NSDictionary *)binaryLabUserActionProjection;   /* RC579.12 D5 */
- (NSDictionary *)binaryLabOwnerOutstandingDependenciesResult; /* four-state owner enumeration with dependencies */
- (BOOL)binaryLabAcquisitionRepairStateActive;
/* The ids of the task's open validated-patch deliverables (S11): what a requested user test can be for. */
- (void)setOpenPatchDeliverableIdentifiers:(NSArray *)identifiers;
/* Gate 2 L (UNVERIFIED Objective-C): the typed state of the OPTIONAL commission projection `user_required_deliverables`, handed as the conductor
 * read it: {state: PRESENT, deliverables:[ids], scopes:{id:scopeId}?} | {state: NOT_PRESENT} (readable intent, key not present) | {state: UNREADABLE,
 * dependency:name} (damaged intent / lease or lookup failure).  nil (never set) is UNREADABLE, never "absent" and never "none": it is stored
 * as given and handed to binary_lab_record_conclusion unchanged.  This is not a registration ritual: nothing requires a projection to exist. */
- (void)setDeliverableProjection:(NSDictionary *)projection;
- (void)setBinaryLabExternalEvidenceProgressDelegate:(id)delegate;
- (void)setBinaryLabTaskWebResearchAuthorized:(BOOL)authorized toolsAvailable:(BOOL)available searchProviderAvailable:(BOOL)searchAvailable;
/* binds the lineage Contract 02 transaction engine. */
- (void)setTransactionAdapter:(PCTransactionAdapter *)adapter;
- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter reason:(NSString **)reason;
- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)token reason:(NSString **)reason;
/* Read-only exact match; nil also covers missing, malformed and ambiguous proof. */
- (NSString *)recoveredOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason;
- (NSString *)recoveredFailedOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason;
- (BOOL)recoveredReconciliationIdentifierAbsent:(NSString *)identifier transaction:(NSString *)transaction;
- (BOOL)recoveredRevisionReconciliationIsWitnessed:(const void *)transaction;
- (BOOL)recoveredRevisionArgumentsConflict:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason;
- (BOOL)recoveredUserTestTransaction:(NSString *)transaction matchesResult:(NSDictionary *)result reason:(NSString **)reason;
/* (C03 §4.6): the lineage owner whose held lease epoch fences every local-material store write. */
- (void)setAgentWritesAuthorized:(BOOL)authorized;
/* Authority tiers (19 Dec 2026): the command scope for the next dispatched call, set by the conductor at admission (see _agentCommandScope). */
- (void)setAgentCommandScope:(int)scope;
- (void)setAgentCommandScope:(int)scope authorityRevision:(unsigned long)revision approvedTargets:(NSArray *)approved;
/* Authority tiers: the canonical locations outside the workspace a run_command call names in target_paths; nil with *refusal when one is
 * malformed or protected.  The conductor asks Medium's question only about these. */
- (NSArray *)externalCommandTargetsForArguments:(NSDictionary *)arguments refusal:(NSDictionary **)refusal;
/* Authority tiers: at High authority the host runs an acquisition packet compiled for THIS Mac (its recorded product version, build,
 * architecture and hardware model all equal this Mac's) as the user would, contained, so the waiting acquisition returns without the
 * user.  relativeFolder is the packet's workspace folder (99-Working/AcquisitionPackets/<name>).  Preparing validates the packet and
 * establishes containment and returns a plan, or nil with *reason (another machine's packet, already run, ...); the conductor then
 * rechecks its authority and runs the plan. */
- (NSDictionary *)prepareAcquisitionPacketOnThisMacInFolder:(NSString *)relativeFolder reason:(NSString **)reason;
- (NSDictionary *)runPreparedAcquisitionPacket:(NSDictionary *)plan;
- (void)setCodingTask:(BOOL)coding;
/* 13 Dec (owner): the scope of report_problems for a Development task: its lineage, the qualified IDs it has already
 * reported (from its committed results), and the IDs a Fix binding in its first intent allows it to update or close. */
- (void)setDevelopmentFindingLineage:(NSString *)lineage knownIDs:(NSArray *)known fixTargetIDs:(NSArray *)targets;
/* Audit TP-02: a report_problems result reused by crash recovery adds its reported IDs, as running it did. */
- (void)noteRecoveredDevelopmentReport:(NSDictionary *)result;
- (void)setLineageOwner:(PCLineageOwner *)owner;

/* ---- Contract 03 host entries (all host work; none is model-callable) ---- */
     /* ACQ-15: capability name or nil */
- (NSString *)hostOpenInvestigationForLineageWithTitle:(NSString *)title mode:(NSString *)mode lineageIdentifier:(NSString *)lineageIdentifier error:(NSString **)error;
/* S19-12: host-only. Retires (removes) the never-used investigation an abandoned scope revision opened for this lineage. */
- (BOOL)binaryLabRetireAbandonedInvestigation:(NSString *)investigationIdentifier lineageIdentifier:(NSString *)lineageIdentifier error:(NSString **)error;
/* Settlement OWNER_REFRESH (C03 §4.6, A2): Binary Lab's own refresh of stale local-material needs and the re-run of the
 * open transactions' downstream steps. YES when there was nothing to refresh or the refresh completed. */
/* G5C16 RD-15 (amend-engine §3.2, closures O9): on NO, *failure is the owner's structured failure for the rc 34 detail:
 * {sub_reason, owner_code, owner_error, lm_status, need_id (only for the per-need causes), commit_reason (COMMIT_FAILED)}.
 * The step-34 refresh runs inside its own commit scope (its own token). */
/* Host return intake for LOCAL_ACCESS (E34). */
- (BOOL)binaryLabResumeLocalAccess:(NSString **)reason;
/* Host return intake for a returned EvidenceRequest result: the same kernel entry the model-facing import uses (E35). */
- (NSDictionary *)binaryLabApplyReturnedEvidenceIntake;
/* Contract 05 owner-derived dependency state: EXTERNAL_EVIDENCE and USER_TEST from Binary Lab, LOCAL_ACCESS from the
 * intent layer. "OUTSTANDING" | "RETURNED" | "RETIRED" | "HOST_WORK_REQUIRED" | "UNKNOWN". */
- (NSString *)binaryLabDependencyOwnerStateForKind:(NSString *)kind ownerReference:(NSString *)ownerReference;
/* S4 owner receipts (encoded lines; PCAcquisitionReceipt.h).  Pure passthroughs to the acquisition owners; the conductor only ACCEPTS them.
 * RETURN: the typed return disposition of the same reference (Binary Lab / intent layer).  LICENCE: the external-evidence owner's retained licence
 * decision (subject = disk-image SHA-256, nil = latest). */
- (NSString *)binaryLabDependencyReceiptForKind:(NSString *)kind ownerReference:(NSString *)ownerReference;
- (NSString *)binaryLabLatestLicenceReceiptForSubject:(NSString *)subject;
/* BL-12: {request_id, outcome:PASS|FAIL|INCONCLUSIVE|BLOCKED, evidence_files:[paths], note}; the ONE kernel entry. */
- (NSDictionary *)binaryLabApplyUserTestResult:(NSDictionary *)structuredResult;
/* Read-only projection from the user-test owner for context preparation. */
- (NSDictionary *)binaryLabUserTestObservationContext;
- (NSDictionary *)binaryLabScientificCorrectionContinuityCue;
- (BOOL)setBinaryLabRequiredInvestigationIdentifier:(NSString *)investigationIdentifier;
/* G5C16 SP3 item 4: the mutation (PC_MUT_NONE / PC_MUT_ROLLED_BACK / PC_MUT_UNKNOWN) of the most recent FAILED host open or exact re-bind through
 * this executor: set by setBinaryLabRequiredInvestigationIdentifier: and hostOpenInvestigationForLineageWithTitle:..., PC_MUT_NONE after a success. */
- (int)binaryLabHostOpenMutation;
/* A host fault that declares the mutation the failed host operation actually had (NONE or UNKNOWN; never DECLARED here). */
- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts mutation:(int)mutation message:(NSString *)message;
- (void)setBinaryLabLineageSegmentKind:(PCLineageSegmentKind)kind
                     lineageIdentifier:(NSString *)lineageIdentifier
          predecessorSegmentIdentifier:(NSString *)predecessorSegmentIdentifier
                    segmentIdentifier:(NSString *)segmentIdentifier;

/* Owner fact: a live runtime is still running or settling. */
- (BOOL)hasUnsettledRuntimeOperation;

/* thread-safe request to terminate an active xcodebuild. */
- (void)cancelActiveBuild;
- (void)clearCheckStop;   /* the conductor, as it admits check_file */
- (void)cancelActiveCommand;
- (void)cancelActiveWebResearch;
- (void)terminateActiveRuntime;
- (void)cancelActiveDebugger;
/* Rev6 CE (A5): the user's Stop reaches the Binary Lab helper processes this executor's model calls started. */
- (void)cancelActiveBinaryLabProcesses;
- (void)resetStopAfterSettlement;

@end
