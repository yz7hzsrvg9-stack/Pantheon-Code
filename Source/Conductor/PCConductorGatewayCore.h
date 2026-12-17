/*
 * PCConductorGatewayCore.h -- the portable (C89) decisions of the conductor-owned Contract 02 gateway.
 *
 * WHY C: the dynamic tool offer and the interrupted-call recovery classification are pure functions of registry rows and
 * journal facts.  Keeping them in portable C lets them be compiled and RUN on Linux (QUALIFICATION/conductor_proto/test_gateway_core.c)
 * while PCConductorGateway.m (Objective-C, UNVERIFIED) stays a thin caller that performs the I/O.  There is ONE offer
 * computation: pc_cgw_offer_vector() feeds BOTH the model-visible schema names and the Contract 02 absence vector.
 *
 * PORT NOTE.  The offer and class-gate predicates are a faithful port of the retiring session's -intentClassAbsence:allowWrites:,
 * -offerAbsenceForCapability:allowWrites:executor:, -canonicalCapabilityOfferAllowWrites:executor: and
 * -gatewayClassRefusalForCapability:allowWrites: (Rev6.5 Agent/PCAgentSession.m).  The Session derived its flags from a task
 * intent contract; the conductor has no intent contract, so the flags are a conductor-owned authority CEILING supplied by
 * PCConductor.  No scientific policy is implemented here; the retiring Session's task-contract logic is NOT imported.
 * Nothing here depends on PCAgentSession, PCLivenessController, PCExecutionArbiter or PCEpistemicOrchestrator.
 *
 * UNVERIFIED on the native toolchain; the C itself is tested on Linux (gcc/clang, strict gnu89, ASan/UBSan).
 */
#ifndef PC_CONDUCTOR_GATEWAY_CORE_H
#define PC_CONDUCTOR_GATEWAY_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The conductor's authority CEILING per intent class (1 = admitted).  A class that is admitted only makes a capability
 * ELIGIBLE; it is still withheld unless its owner route is connected (pc_cgw_connected). */
typedef struct {
    int allow_writes;               /* edit, revert */
    int allow_builds;               /* build (and, with allow_commands, command) */
    int allow_commands;
    int allow_tests;
    int allow_runtime_actions;      /* launch, terminate */
    int allow_runtime_observation;  /* observe_runtime */
    int allow_debugger;
    int allow_binary_lab;
    int allow_web_research;
    int web_tools_available;        /* configured search provider; URL fetch does not require a provider key */
    int acquisition_repair_active;  /* owner state of return-side acquisition repair: 0 until connected */
    int known_user_ceiling;          /* an explicit permission mode supplied this ceiling */
    int allow_development;           /* 12 Dec (owner): Development-only tools (class "development"); set only for CODING tasks, so an
                                        investigation is never offered them */
} pc_cgw_authority;

/* Which owner routes the conductor has GENUINELY connected through the gateway with an interrupted-call recovery path.
 * The DEFAULT is all zero.  The conductor connects retained_result_read (read-only pager), notebook_write (own planning notebook, with write-ahead
 * reconciliation) and, since S4, acquisition_route (six owner-backed capabilities, reconciled from owner receipts); every other effectful and
 * journaled route stays withheld (the existing temporary restriction). */
typedef struct {
    int notebook_write;       /* notebook_update: needs interrupted-write owner reconciliation */
    int archive_package;      /* binary_lab_inspect_archive_package: attaches images / extracts members */
    int workspace_effect;     /* journal_effect WORKSPACE */
    int evidence_effect;      /* journal_effect EVIDENCE */
    int external_effect;      /* journal_effect EXTERNAL */
    int journaled_route;      /* the 29 C02 journaled capabilities */
    int retained_result_read; /* read_tool_result: the conductor's byte-exact, digest-bound retained-result pager (read-only) */
    int acquisition_route;    /* S4: the six owner-backed acquisition / user-test / capability-request / repair capabilities
                                 (pc_cgw_acquisition_capability), dispatched through the owner and Contract 02 with owner-receipt
                                 reconciliation after a crash.  Opens ONLY those rows, not the other journaled/evidence rows. */
    int reference_page_read;  /* read_reference_page: cursor-paged navigation over PCConductorRefs references (read-only) */
} pc_cgw_connected;

typedef struct {
    pc_cgw_authority authority;
    pc_cgw_connected connected;
    const char *const *prohibited_tools;   /* user-prohibited capability names (NULL / 0: none) */
    size_t n_prohibited;
} pc_cgw_policy;

/* The conservative conductor default: Binary Lab and read-class ceilings admitted, writes/web/runtime actions not, nothing
 * connected.  Zero-fills and sets the fields. */
void pc_cgw_policy_default(pc_cgw_policy *p);

/* 0 = the intent class admits a call; otherwise the pc_tx_absence reason (PCTransactionCore.h enum values). */
int pc_cgw_intent_class_absence(const char *intent_class, const pc_cgw_policy *p);

/* S4: 1 for the capabilities whose effect is an owner-backed pending operation (binary_lab_request_external_evidence,
 * binary_lab_request_user_test, binary_lab_request_capability, binary_lab_record_user_test_result,
 * binary_lab_repair_acquisition_packet, binary_lab_review_repair_packet).  Fixed table: the set is data, not a name test in the callers. */
int pc_cgw_acquisition_capability(const char *capability);
/* 1 when a JOURNALED capability may be dispatched by the gateway: the general journaled route is connected, or the capability is an
 * acquisition-route capability and that route is connected.  (Every other journaled capability stays withheld.) */
int pc_cgw_journaled_dispatch_allowed(const char *capability, const pc_cgw_connected *c);

/* The absence reason of one capability this turn (0 = offered and admissible).  Order, as in the Session:
 * unknown name; user tool prohibition; every intent class of the row in row order; the row's owner exposure gate; the
 * completion mode; then (conductor) whether the capability's owner route is connected with a recovery path.  NULL name or
 * a name with no authority row is PC_TX_ABSENT_TASK_SCOPE. */
int pc_cgw_offer_absence(const char *capability, const pc_cgw_policy *p);

/* THE one offer computation.  Writes PCCanonicalCapabilityAuthorityCount() bytes in canonical index order into out
 * (cap must be >= that count).  Returns the count, or 0 if cap is too small / out is NULL. */
size_t pc_cgw_offer_vector(const pc_cgw_policy *p, unsigned char *out, size_t cap);

/* The class gate of the gateway: the first intent class of the capability's row (row order) that the offer's own predicate
 * reports absent, excluding edit/revert (those are policy-engine write discipline).  Returns 0 when every class admits.
 * Otherwise returns the nonzero absence and sets *code / *text (static strings) to the Session's refusal code and text. */
int pc_cgw_class_refusal(const char *capability, const pc_cgw_policy *p, const char **code, const char **text);

/* ------------------------------------------------------------------------------------------------------------------ */
/* Interrupted-turn recovery classification (S2).  Inputs are facts read from the call journal and the retained result file
 * of ONE call of the interrupted turn; the function decides what the owner-led recovery may do.  It never replays an
 * effect.  `journal_state` is a pc_call_outcome and `journal_class` a pc_effect_class (PCConductorCore.h) -- passed as int so
 * this header needs no Core include. */
typedef enum {
    PC_CGW_REC_EXECUTE = 1,           /* never started: run it now through the gateway (journalled normally) */
    PC_CGW_REC_REEXECUTE_READ_ONLY,   /* STARTED, never finished, read-only: safe to run again; its STARTED line is finished */
    PC_CGW_REC_REUSE_RESULT,          /* finished and its full result is retained: use it; do not run */
    PC_CGW_REC_REOBSERVE_READ_ONLY,   /* finished, read-only, result file lost: observe again (no new journal line) */
    PC_CGW_REC_MARK_UNCERTAIN,        /* external effect with no outcome: never re-run; close explicitly as UNCERTAIN */
    PC_CGW_REC_REFUSE_OWNER_RECONCILIATION, /* workspace/evidence effect with no outcome: needs the owner's reconciliation */
    PC_CGW_REC_REFUSE_RESULT_LOST,    /* finished effectful call whose retained result is missing: cannot be re-presented */
    PC_CGW_REC_REFUSE_INCONSISTENT,   /* facts contradict the write order (result without a finished call, ...) */
    PC_CGW_REC_SKIP_UNCERTAIN_PREDECESSOR, /* (plan only) never started, and an earlier call of the batch has an uncertain
                                             external effect: do not run it; the model is told it was not executed */
    PC_CGW_REC_CLOSE_FROM_OWNER_RECEIPT,  /* S4: an acquisition-route call with no outcome (or a lost result): never re-run; it is
                                             closed from what the OWNER's receipts show (Contract 02 boundary reconciliation first,
                                             then the owner's dependency state) and reported as UNCERTAIN with those receipts */
    PC_CGW_REC_FINISH_EXACT_OWNER         /* exact receipt-bound transaction: no owner step is run again */
} pc_cgw_recovery_action;

pc_cgw_recovery_action pc_cgw_recovery_action_for(int journal_state, int journal_class, int result_retained);
const char *pc_cgw_recovery_action_name(pc_cgw_recovery_action a);

/* The plan of a whole interrupted batch.  Calls are issued strictly in order and each call's result is retained before the
 * next STARTED, so the legal shape is  REUSE* (REEXECUTE | REOBSERVE | MARK_UNCERTAIN)? EXECUTE*.  states/classes/retained are
 * per-call journal facts (pc_call_outcome, pc_effect_class, 0/1).  Fills actions[0..n-1].  Returns 0 when every call has a
 * non-refusing action in a legal order; otherwise (index + 1) of the first offending call, with actions[index] set to the
 * refusal.  After a MARK_UNCERTAIN every later call (necessarily never started) is SKIP_UNCERTAIN_PREDECESSOR: an effect that
 * may have happened is never followed by further requested effects of the same decision. */

/* S4: as pc_cgw_recovery_action_for / pc_cgw_recovery_plan, with owner_route[i] = 1 for a call whose capability is an owner-reconciled
 * acquisition-route capability.  For those, a STARTED call without outcome (any effect class) and a finished call whose retained result
 * is missing are CLOSE_FROM_OWNER_RECEIPT instead of a refusal; it behaves like MARK_UNCERTAIN in the plan (later never-started calls
 * are skipped).  The journal's PREPARING/ISSUED-style labels are not inputs.  owner_route NULL = all zero (the original behaviour). */
pc_cgw_recovery_action pc_cgw_recovery_action_for_route(int journal_state, int journal_class, int result_retained, int owner_route);
/* Exact original completed failure: recover STARTED or FAILED without a result;
 * DONE contradicts this owner proof. Separate from successful owner route 2. */
#define PC_CGW_OWNER_COMPLETED_REFUSAL 4
/* retained[i] == 2 means owner-proved completed no-dispatch; valid only with NOT_STARTED. */
#define PC_CGW_RETAINED_NO_DISPATCH 2
size_t pc_cgw_recovery_plan_ex(const int *states, const int *classes, const int *retained, const int *owner_route, const int *retained_uncertain, size_t n,
                               pc_cgw_recovery_action *actions);


#ifdef __cplusplus
}
#endif
#endif
