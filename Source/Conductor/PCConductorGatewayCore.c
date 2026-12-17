/*
 * PCConductorGatewayCore.c -- see PCConductorGatewayCore.h.  Portable C89; the Linux test is
 * QUALIFICATION/conductor_proto/test_gateway_core.c.
 */
#include "PCConductorGatewayCore.h"
#include "PCConductorCore.h"
#include "../Tools/PCCapabilityAuthority.h"
#include "../Stage16/PCTransactionCore.h"
#include <string.h>

void pc_cgw_policy_default(pc_cgw_policy *p)
{
    if (p == NULL) return;
    memset(p, 0, sizeof(*p));
    /* The ceiling admits the classes whose READ-ONLY members the conductor offers (Binary Lab analysers, build/runtime/
     * debugger status readers).  It does not admit writes, tests, runtime actions, web research or model-declared
     * completion.  Effectful members of an admitted class stay withheld by `connected` (all zero), not by this ceiling. */
    p->authority.allow_binary_lab = 1;
    p->authority.allow_builds = 1;
    p->authority.allow_runtime_observation = 1;
    p->authority.allow_debugger = 1;
}

static int pc_cgw_streq(const char *a, const char *b) { return a != NULL && b != NULL && strcmp(a, b) == 0; }

int pc_cgw_intent_class_absence(const char *c, const pc_cgw_policy *p)
{
    int admitted = 0;
    if (c == NULL || p == NULL) return (int)PC_TX_ABSENT_TASK_SCOPE;
    if (pc_cgw_streq(c, "edit") || pc_cgw_streq(c, "revert")) admitted = p->authority.allow_writes;
    else if (pc_cgw_streq(c, "build")) admitted = p->authority.allow_builds;
    else if (pc_cgw_streq(c, "command")) admitted = (p->authority.allow_commands || p->authority.allow_builds);
    else if (pc_cgw_streq(c, "run_tests")) admitted = p->authority.allow_tests;
    else if (pc_cgw_streq(c, "launch") || pc_cgw_streq(c, "terminate")) admitted = p->authority.allow_runtime_actions;
    else if (pc_cgw_streq(c, "observe_runtime"))
        admitted = (p->authority.allow_runtime_actions || p->authority.allow_runtime_observation);
    else if (pc_cgw_streq(c, "debug")) admitted = p->authority.allow_debugger;
    else if (pc_cgw_streq(c, "binary_lab")) admitted = p->authority.allow_binary_lab;
    else if (pc_cgw_streq(c, "development")) admitted = p->authority.allow_development;   /* Development (CODING) tasks only */
    else if (pc_cgw_streq(c, "web_research")) {
        admitted = p->authority.allow_web_research;
    } else return (int)PC_TX_ABSENT_TASK_SCOPE;   /* a class no preflight admits: never offered (fail closed) */
    /* An explicit user permission mode supplies this ceiling. The conservative
     * unset default does not establish that a user denied authority. */
    return (admitted ? 0 : (int)(p->authority.known_user_ceiling && !pc_cgw_streq(c, "web_research")
        ? PC_TX_ABSENT_AUTHORITY_NOT_GRANTED : PC_TX_ABSENT_TASK_SCOPE));
}

/* Walks the trimmed, non-empty, comma-separated classes of the row's intent_capabilities_csv in row order and returns the
 * absence of the first class that is not admitted (copying that class into buf), or 0.  skip_write_classes: edit/revert are
 * ignored (the gateway's class gate leaves them to the policy engine's write discipline). */
static int pc_cgw_first_absent_class(const PCCanonicalCapabilityAuthorityRow *row, const pc_cgw_policy *p,
                                     int skip_write_classes, char *buf, size_t cap)
{
    const char *s = row->intent_capabilities_csv;
    if (cap > 0U) buf[0] = '\0';
    if (s == NULL) return 0;
    for (;;) {
        const char *start = s, *end;
        size_t len;
        while (*s != '\0' && *s != ',') s++;
        end = s;
        while (start < end && (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r')) start++;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
        len = (size_t)(end - start);
        if (len >= cap) return (int)PC_TX_ABSENT_TASK_SCOPE;   /* an absurd class name is never admitted */
        if (len > 0U) {
            int absence;
            memcpy(buf, start, len);
            buf[len] = '\0';
            absence = pc_cgw_intent_class_absence(buf, p);
            /* A URL fetch needs consent; only the search capability needs a configured search provider. */
            if (absence == 0 && strcmp(buf,"web_research")==0 &&
                pc_cgw_streq(row->capability,"web_search") && !p->authority.web_tools_available)
                absence = (int)PC_TX_ABSENT_ENVIRONMENT;
            if (skip_write_classes && (strcmp(buf, "edit") == 0 || strcmp(buf, "revert") == 0)) absence = 0;
            if (absence != 0) return absence;
        }
        if (*s == '\0') break;
        s++;
    }
    buf[0] = '\0';
    return 0;
}

static const char *const pc_cgw_acquisition_names[] = {
    "binary_lab_request_external_evidence", "binary_lab_request_kext_decompilation", "binary_lab_request_user_test", "binary_lab_request_capability",
    "binary_lab_record_user_test_result", "binary_lab_repair_acquisition_packet", "binary_lab_review_repair_packet"
};

int pc_cgw_acquisition_capability(const char *capability)
{
    size_t i;
    if (capability == NULL) return 0;
    for (i = 0U; i < sizeof(pc_cgw_acquisition_names) / sizeof(pc_cgw_acquisition_names[0]); i++)
        if (strcmp(capability, pc_cgw_acquisition_names[i]) == 0) return 1;
    return 0;
}

int pc_cgw_journaled_dispatch_allowed(const char *capability, const pc_cgw_connected *c)
{
    if (c == NULL) return 0;
    if (c->journaled_route) return 1;
    return (c->acquisition_route && pc_cgw_acquisition_capability(capability)) ? 1 : 0;
}

/* The owner route of this row is not connected through the gateway with a recovery path => withheld.  This is the
 * conductor's own temporary restriction expressed as data; it is the former read-only slice filter, unchanged in effect. */
static int pc_cgw_route_withheld(const PCCanonicalCapabilityAuthorityRow *row, const pc_cgw_connected *c)
{
    if (row->progress_class == PCCAP_PROGRESS_UNCLASSIFIED) return 1;
    if (pc_cgw_streq(row->capability, "binary_lab_inspect_archive_package") && !c->archive_package) return 1;
    /* S4: an acquisition-route capability is opened by its own flag and by no other (the general evidence flag does not reach it). */
    if (pc_cgw_acquisition_capability(row->capability)) return c->acquisition_route ? 0 : 1;
    if (pc_cgw_streq(row->implementation_route, PCCAP_ROUTE_CONDUCTOR_NOTEBOOK)) {
        if (row->effect_class == PCLC_EFFECT_READ || row->effect_class == PCLC_EFFECT_OBSERVATION) return 0;
        return c->notebook_write ? 0 : 1;
    }
    if (pc_cgw_streq(row->implementation_route, PCCAP_ROUTE_EXECUTOR_READ) ||
        pc_cgw_streq(row->implementation_route, PCCAP_ROUTE_EXECUTOR_AGENT)) {
        if (row->effect_class != PCLC_EFFECT_READ && row->effect_class != PCLC_EFFECT_OBSERVATION &&
            row->effect_class != PCLC_EFFECT_SCIENTIFIC_MUTATION && row->effect_class != PCLC_EFFECT_CONTROL_MUTATION &&
            row->effect_class != PCLC_EFFECT_ENGINEERING) return 1;
        /* Connection availability is owner metadata; journal_effect is used only for recovery. */
        if (row->exposure_gate == PCCAP_EXPOSURE_WORKSPACE_CONNECTION) return c->workspace_effect ? 0 : 1;
        if (row->exposure_gate == PCCAP_EXPOSURE_EXTERNAL_CONNECTION) return c->external_effect ? 0 : 1;
        if (row->effect_class == PCLC_EFFECT_READ || row->effect_class == PCLC_EFFECT_OBSERVATION) return 0;
        if (row->effect_class == PCLC_EFFECT_SCIENTIFIC_MUTATION || row->effect_class == PCLC_EFFECT_CONTROL_MUTATION)
            return c->evidence_effect ? 0 : 1;
        return 1;
    }
    /* The retained-result read is a READ capability served by the conductor's own pager when connected. */
    if (pc_cgw_streq(row->implementation_route, PCCAP_ROUTE_CONDUCTOR_RETAINED_RESULT))
        return (c->retained_result_read && row->effect_class == PCLC_EFFECT_READ) ? 0 : 1;
    /* The reference-page read is a READ capability served by the conductor from its disposable reference projection when connected. */
    if (pc_cgw_streq(row->implementation_route, PCCAP_ROUTE_CONDUCTOR_REFERENCE_PAGE))
        return (c->reference_page_read && row->effect_class == PCLC_EFFECT_READ) ? 0 : 1;
    /* Other Session routes: not ported; never routed. */
    return 1;
}

int pc_cgw_offer_absence(const char *capability, const pc_cgw_policy *p)
{
    const PCCanonicalCapabilityAuthorityRow *row;
    char buf[64];
    size_t i;
    int absence;
    if (capability == NULL || p == NULL) return (int)PC_TX_ABSENT_TASK_SCOPE;
    row = PCCanonicalCapabilityAuthorityLookup(capability);
    if (row == NULL) return (int)PC_TX_ABSENT_TASK_SCOPE;
    for (i = 0U; i < p->n_prohibited; i++)
        if (p->prohibited_tools != NULL && pc_cgw_streq(p->prohibited_tools[i], capability)) return (int)PC_TX_ABSENT_USER_PROHIBITED_TOOL;
    absence = pc_cgw_first_absent_class(row, p, 0, buf, sizeof(buf));
    if (absence != 0) return absence;
    if (row->exposure_gate == PCCAP_EXPOSURE_ACQ_REPAIR && !p->authority.acquisition_repair_active) return (int)PC_TX_ABSENT_OWNER_GATE;
    if (pc_cgw_route_withheld(row, &p->connected)) return (int)PC_TX_ABSENT_TASK_SCOPE;
    return 0;
}

size_t pc_cgw_offer_vector(const pc_cgw_policy *p, unsigned char *out, size_t cap)
{
    unsigned n = PCCanonicalCapabilityAuthorityCount(), i;
    if (out == NULL || p == NULL || cap < (size_t)n) return 0U;
    for (i = 0U; i < n; i++) {
        const PCCanonicalCapabilityAuthorityRow *row = PCCanonicalCapabilityAuthorityAt(i);
        int a = (row != NULL ? pc_cgw_offer_absence(row->capability, p) : (int)PC_TX_ABSENT_TASK_SCOPE);
        out[i] = (unsigned char)a;
    }
    return (size_t)n;
}

int pc_cgw_class_refusal(const char *capability, const pc_cgw_policy *p, const char **code, const char **text)
{
    const PCCanonicalCapabilityAuthorityRow *row;
    char cls[64];
    int absence;
    if (code != NULL) *code = NULL;
    if (text != NULL) *text = NULL;
    if (capability == NULL || p == NULL) return 0;
    row = PCCanonicalCapabilityAuthorityLookup(capability);
    if (row == NULL) return 0;
    absence = pc_cgw_first_absent_class(row, p, 1, cls, sizeof(cls));
    if (absence == 0) return 0;
    if (code == NULL || text == NULL) return absence;
    if (strcmp(cls, "web_research") == 0 && absence == (int)PC_TX_ABSENT_ENVIRONMENT) {
        *code = "WEB_SEARCH_UNAVAILABLE";
        *text = "Full web search is disabled or not configured. Pantheon Code has no degraded web-search fallback.";
    } else {
        *code = "CAPABILITY_NOT_ADVERTISED";
        *text = "This capability class is not admitted under the current settings.";
    }
    return absence;
}

pc_cgw_recovery_action pc_cgw_recovery_action_for(int journal_state, int journal_class, int result_retained)
{
    int read_only = (journal_class == (int)PC_EFFECT_READ_ONLY);
    switch (journal_state) {
    case PC_CALL_NOT_STARTED:
        /* A retained result of a call that never started contradicts the write order (result is written after FINISHED). */
        return result_retained ? PC_CGW_REC_REFUSE_INCONSISTENT : PC_CGW_REC_EXECUTE;
    case PC_CALL_DONE:
    case PC_CALL_FAILED:
        if (result_retained) return PC_CGW_REC_REUSE_RESULT;
        return read_only ? PC_CGW_REC_REOBSERVE_READ_ONLY : PC_CGW_REC_REFUSE_RESULT_LOST;
    case PC_CALL_REDO_SAFE:
        return result_retained ? PC_CGW_REC_REFUSE_INCONSISTENT : PC_CGW_REC_REEXECUTE_READ_ONLY;
    case PC_CALL_RECONCILE_FILES:
    case PC_CALL_RECONCILE_LEDGER:
        return result_retained ? PC_CGW_REC_REFUSE_INCONSISTENT : PC_CGW_REC_REFUSE_OWNER_RECONCILIATION;
    case PC_CALL_UNCERTAIN:
        return result_retained ? PC_CGW_REC_REFUSE_INCONSISTENT : PC_CGW_REC_MARK_UNCERTAIN;
    default:
        return PC_CGW_REC_REFUSE_INCONSISTENT;
    }
}

const char *pc_cgw_recovery_action_name(pc_cgw_recovery_action a)
{
    switch (a) {
    case PC_CGW_REC_EXECUTE: return "EXECUTE";
    case PC_CGW_REC_REEXECUTE_READ_ONLY: return "REEXECUTE_READ_ONLY";
    case PC_CGW_REC_REUSE_RESULT: return "REUSE_RESULT";
    case PC_CGW_REC_REOBSERVE_READ_ONLY: return "REOBSERVE_READ_ONLY";
    case PC_CGW_REC_MARK_UNCERTAIN: return "MARK_UNCERTAIN";
    case PC_CGW_REC_REFUSE_OWNER_RECONCILIATION: return "REFUSE_OWNER_RECONCILIATION";
    case PC_CGW_REC_REFUSE_RESULT_LOST: return "REFUSE_RESULT_LOST";
    case PC_CGW_REC_REFUSE_INCONSISTENT: return "REFUSE_INCONSISTENT";
    case PC_CGW_REC_SKIP_UNCERTAIN_PREDECESSOR: return "SKIP_UNCERTAIN_PREDECESSOR";
    case PC_CGW_REC_CLOSE_FROM_OWNER_RECEIPT: return "CLOSE_FROM_OWNER_RECEIPT";
    case PC_CGW_REC_FINISH_EXACT_OWNER: return "FINISH_EXACT_OWNER";
    }
    return "?";
}

pc_cgw_recovery_action pc_cgw_recovery_action_for_route(int journal_state, int journal_class, int result_retained, int owner_route)
{
    pc_cgw_recovery_action a = pc_cgw_recovery_action_for(journal_state, journal_class, result_retained);
    if (!owner_route) {
        if (a==PC_CGW_REC_REFUSE_OWNER_RECONCILIATION || a==PC_CGW_REC_REFUSE_RESULT_LOST)
            return PC_CGW_REC_MARK_UNCERTAIN;
        return a;
    }
    if (owner_route==PC_CGW_OWNER_COMPLETED_REFUSAL) {
        if (journal_class!=PC_EFFECT_EVIDENCE && journal_class!=PC_EFFECT_WORKSPACE && journal_class!=PC_EFFECT_EXTERNAL)
            return PC_CGW_REC_REFUSE_INCONSISTENT;
        if (journal_state==PC_CALL_FAILED)
            return result_retained ? PC_CGW_REC_REUSE_RESULT : PC_CGW_REC_FINISH_EXACT_OWNER;
        if (!result_retained && (journal_state==PC_CALL_RECONCILE_FILES || journal_state==PC_CALL_RECONCILE_LEDGER ||
                                 (journal_class==PC_EFFECT_EXTERNAL && journal_state==PC_CALL_UNCERTAIN)))
            return PC_CGW_REC_FINISH_EXACT_OWNER;
        return PC_CGW_REC_REFUSE_INCONSISTENT;
    }
    if (owner_route==3) { /* Exact settled Build/Clean owner; never dispatch the interrupted call. */
        if (journal_state!=PC_CALL_FAILED && (a==PC_CGW_REC_MARK_UNCERTAIN || a==PC_CGW_REC_REFUSE_OWNER_RECONCILIATION || a==PC_CGW_REC_REFUSE_RESULT_LOST))
            return PC_CGW_REC_FINISH_EXACT_OWNER;
        return a;
    }
    if (owner_route==2) {
        if (journal_state!=PC_CALL_FAILED &&
            (a==PC_CGW_REC_REFUSE_OWNER_RECONCILIATION || a==PC_CGW_REC_REFUSE_RESULT_LOST))
            return PC_CGW_REC_FINISH_EXACT_OWNER;
        return a;
    }
    /* Only the refusals that exist because no owner reconciliation was connected are replaced; consistency refusals stay. */
    if (a == PC_CGW_REC_REFUSE_OWNER_RECONCILIATION || a == PC_CGW_REC_REFUSE_RESULT_LOST ||
        a == PC_CGW_REC_MARK_UNCERTAIN || a == PC_CGW_REC_REEXECUTE_READ_ONLY || a == PC_CGW_REC_REOBSERVE_READ_ONLY)
        return PC_CGW_REC_CLOSE_FROM_OWNER_RECEIPT;   /* an acquisition-route call is never re-run or re-observed by running, even if its class were read-only */
    return a;
}

size_t pc_cgw_recovery_plan_ex(const int *states, const int *classes, const int *retained, const int *owner_route, const int *retained_uncertain, size_t n,
                               pc_cgw_recovery_action *actions)
{
    size_t i;
    int phase = 0;   /* 0 reusing finished calls, 1 executing the not-started tail, 2 skipping after an uncertain effect */
    if (n > 0U && (states == NULL || classes == NULL || retained == NULL || actions == NULL)) return 1U;
    for (i = 0U; i < n; i++) {
        if (retained[i] == PC_CGW_RETAINED_NO_DISPATCH)
            actions[i] = (states[i] == PC_CALL_NOT_STARTED ? PC_CGW_REC_REUSE_RESULT : PC_CGW_REC_REFUSE_INCONSISTENT);
        else
            actions[i] = pc_cgw_recovery_action_for_route(states[i], classes[i], retained[i], owner_route != NULL ? owner_route[i] : 0);
        if (actions[i] == PC_CGW_REC_REFUSE_OWNER_RECONCILIATION || actions[i] == PC_CGW_REC_REFUSE_RESULT_LOST ||
            actions[i] == PC_CGW_REC_REFUSE_INCONSISTENT) return i + 1U;
    }
    for (i = 0U; i < n; i++) {
        pc_cgw_recovery_action a = actions[i];
        if (phase == 0) {
            if (a == PC_CGW_REC_REUSE_RESULT) { if (retained_uncertain != NULL && retained_uncertain[i]) phase = 2; continue; }
            if (a == PC_CGW_REC_EXECUTE) { phase = 1; continue; }
            if (a == PC_CGW_REC_REEXECUTE_READ_ONLY || a == PC_CGW_REC_REOBSERVE_READ_ONLY || a == PC_CGW_REC_FINISH_EXACT_OWNER) { phase = 1; continue; }
            if (a == PC_CGW_REC_MARK_UNCERTAIN || a == PC_CGW_REC_CLOSE_FROM_OWNER_RECEIPT) { phase = 2; continue; }
        } else if (phase == 1) {
            if (a == PC_CGW_REC_EXECUTE) continue;
        } else {
            if (a == PC_CGW_REC_EXECUTE) { actions[i] = PC_CGW_REC_SKIP_UNCERTAIN_PREDECESSOR; continue; }
        }
        actions[i] = PC_CGW_REC_REFUSE_INCONSISTENT;
        return i + 1U;
    }
    return 0U;
}
