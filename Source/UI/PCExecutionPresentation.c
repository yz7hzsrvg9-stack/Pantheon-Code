/*
 * PCExecutionPresentation.c — . See PCExecutionPresentation.h. Pure functions; no state, no I/O.
 */
#include "PCExecutionPresentation.h"
#include "PCExecutionVocabulary.h"        /* re-homed from the retired Stage16/PCExecutionCore.h */
#include "../Stage16/PCTransactionCore.h"   /* cross-component (rc577): PC_TX_MAX_TXNS is the journal bound the message names */

#include <stdio.h>
#include <limits.h>
#include <string.h>

/* cross-component (rc577): the journal bound is read from its one definition, never typed into the message */
#define PC_XP_STR_(x) #x
#define PC_XP_STR(x) PC_XP_STR_(x)

/* Appends `text` to out[0..cap) at *len, truncating; keeps NUL termination. */
static void pc_xp_put(char *out, size_t cap, size_t *len, const char *text)
{
    size_t n = strlen(text);
    if (cap == 0u) return;
    if (*len + n >= cap) n = (cap - 1u) - *len;
    memcpy(out + *len, text, n);
    *len += n;
    out[*len] = '\0';
}

static void pc_xp_putf_ull(char *out, size_t cap, size_t *len, unsigned long long v)
{
    char b[32];
    sprintf(b, "%llu", v);
    pc_xp_put(out, cap, len, b);
}

const char *pc_xp_state_name(int state)
{
    switch (state) {
        case PC_EX_NONE: return "PREFLIGHT";
        case PC_EX_RUNNING: return "RUNNING";
        case PC_EX_WAITING: return "WAITING";
        case PC_EX_PAUSED: return "PAUSED";
        case PC_EX_INTERRUPTED: return "INTERRUPTED";
        case PC_EX_ENDED: return "ENDED";
        default: return "UNKNOWN";
    }
}

const char *pc_xp_dependency_kind_name(int kind)
{
    switch (kind) {
        case 1: return "EXTERNAL_EVIDENCE";
        case 2: return "USER_TEST";
        case 3: return "LOCAL_ACCESS";
        default: return "UNKNOWN_KIND";
    }
}

const char *pc_xp_owner_state_name(int owner_state)
{
    switch (owner_state) {
        case 0: return "OUTSTANDING";
        case 1: return "RETURNED";
        case 2: return "RETIRED";
        case 3: return "HOST_WORK_REQUIRED";
        default: return "UNKNOWN";
    }
}


const char *pc_xp_scientific_outcome_user_name(int outcome)
{
    switch (outcome) {
        case 1: return "MODEL REPORTS RESTORED";
        case 2: return "MODEL REPORTS CANNOT BE DONE";
        case 3: return "MODEL REPORTS NOT AT THIS TIME";
        case 0: return "NONE";
        default: return "UNKNOWN";
    }
}

static void pc_xp_stagnation_names(unsigned stagnation, char *out, size_t cap, size_t *len)
{
    int first = 1;
    static const struct { unsigned bit; const char *name; } names[5] = {
        { PC_EX_STAG_REPETITION, "REPETITION" }, { PC_EX_STAG_CYCLE, "CYCLE" },
        { PC_EX_STAG_NO_PROGRESS, "NO_PROGRESS" }, { PC_EX_STAG_NO_SCIENTIFIC_COMMIT, "NO_SCIENTIFIC_COMMIT" },
        { PC_EX_STAG_CONTINUITY, "CONTINUITY" }
    };
    unsigned i;
    if (stagnation == 0u) return;
    pc_xp_put(out, cap, len, "(");
    for (i = 0u; i < 5u; i++)
        if (stagnation & names[i].bit) {
            if (!first) pc_xp_put(out, cap, len, "|");
            pc_xp_put(out, cap, len, names[i].name);
            first = 0;
        }
    pc_xp_put(out, cap, len, ")");
}

size_t pc_xp_pending_causes(unsigned surviving, unsigned stagnation, char *out, size_t cap)
{
    size_t len = 0u;
    int first = 1;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    if (surviving & PC_EX_CAUSE_USER_REQUESTED) { pc_xp_put(out, cap, &len, "USER_REQUESTED"); first = 0; }
    if (surviving & PC_EX_CAUSE_STAGNATION) {
        if (!first) pc_xp_put(out, cap, &len, ", ");
        pc_xp_put(out, cap, &len, "MODEL_STAGNATION");
        pc_xp_stagnation_names(stagnation, out, cap, &len);
        first = 0;
    }
    if (surviving & PC_EX_CAUSE_HOST_DEFECT) {
        if (!first) pc_xp_put(out, cap, &len, ", ");
        pc_xp_put(out, cap, &len, "HOST_DEFECT");
        first = 0;
    }
    if (surviving & PC_EX_CAUSE_PROVIDER_FAILURE) {
        if (!first) pc_xp_put(out, cap, &len, ", ");
        pc_xp_put(out, cap, &len, "PROVIDER_FAILURE");
        first = 0;
    }
    if (surviving & PC_EX_CAUSE_CONTINUE_REQUIRED) {
        if (!first) pc_xp_put(out, cap, &len, ", ");
        pc_xp_put(out, cap, &len, "CONTINUE_REQUIRED");
        first = 0;
    }
    if (surviving & PC_EX_CAUSE_RESOURCE_BOUND) {   /* G5C16 R7 */
        if (!first) pc_xp_put(out, cap, &len, ", ");
        pc_xp_put(out, cap, &len, "RESOURCE_BOUND");
    }
    return len;
}

static const char *pc_xp_primary_name(int primary)
{
    switch (primary) {
        case PC_EX_PRIMARY_HOST_DEFECT: return "HOST_DEFECT";
        case PC_EX_PRIMARY_USER_REQUESTED: return "USER_REQUESTED";
        case PC_EX_PRIMARY_MODEL_STAGNATION: return "MODEL_STAGNATION";
        case PC_EX_PRIMARY_PROVIDER_FAILURE: return "PROVIDER_FAILURE";
        case PC_EX_PRIMARY_CONTINUE_REQUIRED: return "CONTINUE_REQUIRED";
        case PC_EX_PRIMARY_RESOURCE_BOUND: return "RESOURCE_BOUND";   /* G5C16 R7 */
        default: return "UNSPECIFIED";
    }
}

size_t pc_xp_headline(int state, int primary, int interruption, unsigned surviving, unsigned stagnation,
                      const char *unverified_build_basis, char *out, size_t cap)
{
    size_t len = 0u;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    pc_xp_put(out, cap, &len, pc_xp_state_name(state));
    if (state == PC_EX_ENDED && unverified_build_basis != NULL && unverified_build_basis[0] != '\0') {
        /* G5C16 amend-final M1.2: one string per basis kind */
        if (strncmp(unverified_build_basis, "BUILD_FAILED_WRITES_NOT_AUTHORISED:", 35) == 0)
            pc_xp_put(out, cap, &len, " -- build verification failed and source changes are not authorised: ");
        else
            pc_xp_put(out, cap, &len, " -- build verification not performed: ");
        pc_xp_put(out, cap, &len, unverified_build_basis);
        return len;
    }
    if (state == PC_EX_PAUSED) {
        char causes[256];
        pc_xp_put(out, cap, &len, "(");
        pc_xp_put(out, cap, &len, pc_xp_primary_name(primary));
        pc_xp_put(out, cap, &len, ")");
        (void)pc_xp_pending_causes(surviving, stagnation, causes, sizeof causes);
        if (causes[0] != '\0') {
            pc_xp_put(out, cap, &len, " \xE2\x80\x94 pending causes: ");
            pc_xp_put(out, cap, &len, causes);
        }
    } else if (state == PC_EX_INTERRUPTED) {
        pc_xp_put(out, cap, &len, "(");
        pc_xp_put(out, cap, &len, interruption == PC_EX_INT_PROCESS_DEATH ? "PROCESS_DEATH"
                                  : (interruption == PC_EX_INT_PROVIDER_FAILURE ? "PROVIDER_FAILURE" : "UNSPECIFIED"));
        pc_xp_put(out, cap, &len, ")");
    }
    return len;
}

int pc_xp_capacity_from_name(const char *capacity_id)
{
    if (capacity_id == NULL) return PC_XP_CAP_NONE;
    if (strcmp(capacity_id, "C02_OBLIGATION_LEDGER") == 0) return PC_XP_CAP_C02_OBLIGATION_LEDGER;
    if (strcmp(capacity_id, "C02_TRANSACTION_JOURNAL") == 0) return PC_XP_CAP_C02_TRANSACTION_JOURNAL;
    return PC_XP_CAP_NONE;
}

/* G5C16 R7: the exact sentences of mechanisms §3.7 (S11: amend-contract §7.4). */
static const char *pc_xp_capacity_sentence(int capacity_id)
{
    switch (capacity_id) {
    case PC_XP_CAP_C02_OBLIGATION_LEDGER:
        return "RESOURCE_BOUND (open-obligation ledger full): Sending a message may reconcile outstanding work, but cannot reclaim "
               "an OPEN obligation merely by restarting. Its owner must satisfy or lawfully supersede it. Closed records "
               "are pruned only when eligible; DEFERRED direct obligations may be reclaimed on a later admission. "
               "If capacity remains exhausted the task pauses again.";
    case PC_XP_CAP_C02_TRANSACTION_JOURNAL:
        return "RESOURCE_BOUND (transaction journal full: " PC_XP_STR(PC_TX_MAX_TXNS) " active): Sending a message continues; finished transactions are archived. If "
               "it is still full the task pauses again.";
    default:
        return "RESOURCE_BOUND: a classified capacity is exhausted; Sending a message re-checks it and pauses again if it is still exhausted.";
    }
}

size_t pc_xp_resume_note(int state, unsigned surviving, unsigned stagnation, int capacity_id, char *out, size_t cap)
{
    size_t len = 0u;
    int any = 0;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    if (state == PC_EX_INTERRUPTED) {
        pc_xp_put(out, cap, &len, "Send a message to continue; the owners then settle the lineage.");
        return len;
    }
    if (state != PC_EX_PAUSED) return 0u;
    if (surviving & (PC_EX_CAUSE_USER_REQUESTED | PC_EX_CAUSE_STAGNATION | PC_EX_CAUSE_PROVIDER_FAILURE)) {
        char c[160];
        size_t cl = 0u;
        c[0] = '\0';
        if (surviving & PC_EX_CAUSE_USER_REQUESTED) pc_xp_put(c, sizeof c, &cl, "USER_REQUESTED");
        if (surviving & PC_EX_CAUSE_STAGNATION) {
            if (cl > 0u) pc_xp_put(c, sizeof c, &cl, ", ");
            pc_xp_put(c, sizeof c, &cl, "MODEL_STAGNATION");
            pc_xp_stagnation_names(stagnation, c, sizeof c, &cl);
        }
        if (surviving & PC_EX_CAUSE_PROVIDER_FAILURE) {
            if (cl > 0u) pc_xp_put(c, sizeof c, &cl, ", ");
            pc_xp_put(c, sizeof c, &cl, "PROVIDER_FAILURE");
        }
        pc_xp_put(out, cap, &len, "Send a message to continue: ");
        pc_xp_put(out, cap, &len, c);
        pc_xp_put(out, cap, &len, ".");
        any = 1;
    }
    if (surviving & PC_EX_CAUSE_HOST_DEFECT) {
        pc_xp_put(out, cap, &len, any ? " " : "");
        pc_xp_put(out, cap, &len, "HOST_DEFECT is re-checked by its owner and pauses again if it persists.");
        any = 1;
    }
    if (surviving & PC_EX_CAUSE_RESOURCE_BOUND) {   /* G5C16 R7: never a budget grant */
        pc_xp_put(out, cap, &len, any ? " " : "");
        pc_xp_put(out, cap, &len, pc_xp_capacity_sentence(capacity_id));
    }
    return len;
}

size_t pc_xp_dependency_line(int kind, int owner_state, const char *identifier, const char *scope,
                             char *out, size_t cap)
{
    size_t len = 0u;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    pc_xp_put(out, cap, &len, pc_xp_dependency_kind_name(kind));
    pc_xp_put(out, cap, &len, " ");
    pc_xp_put(out, cap, &len, identifier != NULL ? identifier : "");
    pc_xp_put(out, cap, &len, " [");
    pc_xp_put(out, cap, &len, pc_xp_owner_state_name(owner_state));
    pc_xp_put(out, cap, &len, "]");
    if (scope != NULL && scope[0] != '\0') {
        pc_xp_put(out, cap, &len, " \xE2\x80\x94 blocks: ");
        pc_xp_put(out, cap, &len, scope);
    }
    return len;
}

size_t pc_xp_blocking_note(int state, unsigned outstanding, char *out, size_t cap)
{
    size_t len = 0u;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    if (outstanding == 0u) return 0u;
    switch (state) {
        case PC_EX_WAITING:
            pc_xp_put(out, cap, &len, "The lineage is WAITING: every runnable branch is blocked on an outstanding dependency (");
            pc_xp_putf_ull(out, cap, &len, outstanding);
            pc_xp_put(out, cap, &len, ").");
            break;
        case PC_EX_RUNNING:
            pc_xp_putf_ull(out, cap, &len, outstanding);
            pc_xp_put(out, cap, &len, " dependent branch(es) blocked; the lineage still has runnable work and is RUNNING.");
            break;
        case PC_EX_ENDED:
            pc_xp_putf_ull(out, cap, &len, outstanding);
            pc_xp_put(out, cap, &len, " dependency(ies) were still outstanding at the end; no action is needed.");
            break;
        default:
            pc_xp_putf_ull(out, cap, &len, outstanding);
            pc_xp_put(out, cap, &len, " dependency(ies) remain registered; returns are applied as intake only until the lineage runs.");
            break;
    }
    return len;
}

size_t pc_xp_resource_line(unsigned long long committed_turns, unsigned long long tokens,
                           unsigned long long cost_micros, unsigned long long active_ms,
                           unsigned long long attempts_unreported, unsigned long long intervals_lower_bound,
                           unsigned long long tokens_unmeasured, unsigned long long cost_unmeasured,
                           char *out, size_t cap)
{
    size_t len = 0u;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    (void)committed_turns;
    /* F4-009: a total that omits unmeasured attempts is a lower bound and says so */
    pc_xp_put(out, cap, &len, "Provider tokens ");
    if (tokens_unmeasured > 0ULL || tokens == ULLONG_MAX) pc_xp_put(out, cap, &len, "at least ");
    pc_xp_putf_ull(out, cap, &len, tokens);
    if (tokens_unmeasured > 0ULL) {
        pc_xp_put(out, cap, &len, " (");
        pc_xp_putf_ull(out, cap, &len, tokens_unmeasured);
        pc_xp_put(out, cap, &len, " attempt(s) unmeasured)");
    }
    (void)cost_micros; (void)cost_unmeasured;
    pc_xp_put(out, cap, &len, " \xC2\xB7 Provider-reported cost currency unknown");
    pc_xp_put(out, cap, &len, " \xC2\xB7 Recorded active wall time ");
    if (intervals_lower_bound > 0ULL || active_ms == ULLONG_MAX) pc_xp_put(out, cap, &len, "at least ");
    pc_xp_putf_ull(out, cap, &len, active_ms);
    pc_xp_put(out, cap, &len, " ms");
    if (attempts_unreported > 0ULL) {
        pc_xp_put(out, cap, &len, " \xC2\xB7 provider attempts with consumption unreported: ");
        pc_xp_putf_ull(out, cap, &len, attempts_unreported);
    }
    return len;
}

size_t pc_xp_late_return_line(unsigned long ordinal, const char *dependency_id, char *out, size_t cap)
{
    size_t len = 0u;
    if (cap == 0u) return 0u;
    out[0] = '\0';
    pc_xp_put(out, cap, &len, "Late return #");
    pc_xp_putf_ull(out, cap, &len, (unsigned long long)ordinal);
    pc_xp_put(out, cap, &len, " applied after ENDED: ");
    pc_xp_put(out, cap, &len, dependency_id != NULL ? dependency_id : "");
    pc_xp_put(out, cap, &len, ". Execution remains ENDED.");
    return len;
}
