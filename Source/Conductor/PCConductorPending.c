/* PCConductorPending.c -- see PCConductorPending.h.  Portable C89. */
#include "PCConductorPending.h"
#include <string.h>

static int pc_pend_nonempty(const char *s) { return s != NULL && s[0] != '\0'; }

static void pc_pend_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (cap == 0U) return;
    if (src == NULL) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

pc_pend_kind pc_pend_kind_from_name(const char *name)
{
    if (name == NULL) return PC_PEND_K_NONE;
    if (strcmp(name, "EXTERNAL_EVIDENCE") == 0) return PC_PEND_K_EXTERNAL_EVIDENCE;
    if (strcmp(name, "USER_TEST") == 0) return PC_PEND_K_USER_TEST;
    if (strcmp(name, "LOCAL_ACCESS") == 0) return PC_PEND_K_LOCAL_ACCESS;
    return PC_PEND_K_NONE;
}

const char *pc_pend_kind_name(pc_pend_kind k)
{
    switch (k) {
    case PC_PEND_K_EXTERNAL_EVIDENCE: return "EXTERNAL_EVIDENCE";
    case PC_PEND_K_USER_TEST: return "USER_TEST";
    case PC_PEND_K_LOCAL_ACCESS: return "LOCAL_ACCESS";
    default: return "";
    }
}

pc_pend_owner_state pc_pend_owner_state_from_name(const char *name)
{
    if (name == NULL) return PC_PEND_OWNER_UNKNOWN;
    if (strcmp(name, "OUTSTANDING") == 0) return PC_PEND_OWNER_OUTSTANDING;
    if (strcmp(name, "RETURNED") == 0) return PC_PEND_OWNER_RETURNED;
    if (strcmp(name, "RETIRED") == 0) return PC_PEND_OWNER_RETIRED;
    if (strcmp(name, "HOST_WORK_REQUIRED") == 0) return PC_PEND_OWNER_HOST_WORK_REQUIRED;
    return PC_PEND_OWNER_UNKNOWN;
}

const char *pc_pend_owner_state_name(pc_pend_owner_state s)
{
    switch (s) {
    case PC_PEND_OWNER_OUTSTANDING: return "OUTSTANDING";
    case PC_PEND_OWNER_RETURNED: return "RETURNED";
    case PC_PEND_OWNER_RETIRED: return "RETIRED";
    case PC_PEND_OWNER_HOST_WORK_REQUIRED: return "HOST_WORK_REQUIRED";
    default: return "UNKNOWN";
    }
}

void pc_pend_set_init(pc_pend_set *s)
{
    if (s != NULL) memset(s, 0, sizeof(*s));
}

const pc_pend_ref *pc_pend_find(const pc_pend_set *s, pc_pend_kind kind, const char *owner_ref)
{
    size_t i;
    if (s == NULL || !pc_pend_nonempty(owner_ref)) return NULL;
    for (i = 0U; i < s->count; i++)
        if (s->refs[i].kind == kind && strcmp(s->refs[i].owner_ref, owner_ref) == 0) return &s->refs[i];
    return NULL;
}

pc_pend_status pc_pend_register(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, const char *dependent_scope)
{
    pc_pend_ref *r;
    if (s == NULL || kind < PC_PEND_K_EXTERNAL_EVIDENCE || kind > PC_PEND_K_LOCAL_ACCESS || !pc_pend_nonempty(owner_ref))
        return PC_PEND_BAD_ARG;
    if (strlen(owner_ref) >= PC_PEND_ID_MAX || (dependent_scope != NULL && strlen(dependent_scope) >= PC_PEND_ID_MAX))
        return PC_PEND_BAD_ARG;   /* an identifier is never truncated: a truncated reference would name another operation */
    if (pc_pend_find(s, kind, owner_ref) != NULL) return PC_PEND_DUPLICATE_KEPT;
    if (s->count >= PC_PEND_MAX) return PC_PEND_FULL;
    r = &s->refs[s->count++];
    memset(r, 0, sizeof(*r));
    r->kind = kind;
    pc_pend_copy(r->owner_ref, sizeof(r->owner_ref), owner_ref);
    pc_pend_copy(r->dependent_scope, sizeof(r->dependent_scope), dependent_scope);
    r->last_owner = PC_PEND_OWNER_OUTSTANDING;   /* registered from the owner's outstanding list */
    return PC_PEND_OK;
}

static int pc_pend_cmp(const pc_pend_ref *a, const pc_pend_ref *b)
{
    if (a->kind != b->kind) return (a->kind < b->kind) ? -1 : 1;
    return strcmp(a->owner_ref, b->owner_ref);
}

const pc_pend_ref *pc_pend_at_sorted(const pc_pend_set *s, size_t index)
{
    size_t i, j, rank;
    if (s == NULL || index >= s->count) return NULL;
    for (i = 0U; i < s->count; i++) {
        rank = 0U;
        for (j = 0U; j < s->count; j++)
            if (pc_pend_cmp(&s->refs[j], &s->refs[i]) < 0) rank++;
        if (rank == index) return &s->refs[i];
    }
    return NULL;
}

static void pc_pend_remove(pc_pend_set *s, size_t at)
{
    size_t i;
    for (i = at; i + 1U < s->count; i++) s->refs[i] = s->refs[i + 1U];
    s->count--;
    memset(&s->refs[s->count], 0, sizeof(s->refs[0]));
}

pc_pend_action pc_pend_apply_owner_state(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, pc_pend_owner_state owner,
                                         int intake_applied)
{
    size_t i;
    int held = 0;
    if (s == NULL || !pc_pend_nonempty(owner_ref)) return PC_PEND_ACT_FAIL_UNKNOWN;
    for (i = 0U; i < s->count; i++)
        if (s->refs[i].kind == kind && strcmp(s->refs[i].owner_ref, owner_ref) == 0) { held = 1; break; }
    if (!held) {
        /* The set never held it.  A returned/retired answer is a LATE return: the owner retains it, the conductor counts it and
         * discards nothing.  Any other answer for an unheld reference is a failure (nothing is registered from a guess). */
        if (owner == PC_PEND_OWNER_RETURNED || owner == PC_PEND_OWNER_RETIRED) { s->late_returns++; return PC_PEND_ACT_RETAIN_LATE; }
        if (owner == PC_PEND_OWNER_HOST_WORK_REQUIRED && kind == PC_PEND_K_EXTERNAL_EVIDENCE) return PC_PEND_ACT_RELEASE_HOST_WORK;
        return PC_PEND_ACT_FAIL_UNKNOWN;
    }
    switch (owner) {
    case PC_PEND_OWNER_OUTSTANDING:
        s->refs[i].last_owner = owner;
        if (intake_applied) s->refs[i].partials++;     /* partial: stays pending */
        return PC_PEND_ACT_KEEP;
    case PC_PEND_OWNER_HOST_WORK_REQUIRED:
        if (kind != PC_PEND_K_EXTERNAL_EVIDENCE) return PC_PEND_ACT_FAIL_UNKNOWN;
        pc_pend_remove(s, i);
        return PC_PEND_ACT_RELEASE_HOST_WORK;
    case PC_PEND_OWNER_RETURNED:
        s->released_returned++;
        pc_pend_remove(s, i);
        return PC_PEND_ACT_RELEASE_RETURNED;
    case PC_PEND_OWNER_RETIRED:
        s->released_retired++;
        pc_pend_remove(s, i);
        return PC_PEND_ACT_RELEASE_RETIRED;
    default:
        s->refs[i].last_owner = PC_PEND_OWNER_UNKNOWN;   /* kept: UNKNOWN is a failure, never inferred as returned or absent */
        return PC_PEND_ACT_FAIL_UNKNOWN;
    }
}

static void pc_pend_fault(pc_pend_receipt_fault *fault, char *code, size_t cap, pc_pend_receipt_fault f, const char *why)
{
    if (fault != NULL) *fault = f;
    if (code != NULL && cap > 0U) pc_pend_copy(code, cap, why);
}

pc_pend_action pc_pend_apply_owner_receipt(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, const char *encoded_receipt,
                                           pc_pend_owner_state legacy_owner_word, pc_pend_receipt_fault *fault, char *fault_code,
                                           size_t fault_code_cap, pc_acqr_receipt *out)
{
    pc_acqr_receipt r;
    pc_acqr_accept_result ar;
    pc_pend_owner_state implied;
    pc_pend_receipt_fault localFault;
    size_t i;
    int held = 0;
    if (fault == NULL) fault = &localFault;
    pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_NONE, "");
    if (s == NULL || !pc_pend_nonempty(owner_ref)) return PC_PEND_ACT_FAIL_UNKNOWN;
    ar = pc_acqr_accept(encoded_receipt, PC_ACQR_K_RETURN, owner_ref, &r);
    if (ar == PC_ACQR_ACCEPT_EMPTY) pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_UNAVAILABLE, "OWNER_GAVE_NO_RECEIPT");
    else if (ar != PC_ACQR_ACCEPT_OK) {
        char why[64];
        pc_pend_copy(why, sizeof(why), "RECEIPT_");
        strncat(why, pc_acqr_accept_result_name(ar), sizeof(why) - strlen(why) - 1U);
        pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_DEFECT, why);
    } else if (r.status == PC_ACQR_S_UNAVAILABLE) pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_UNAVAILABLE, r.detail);
    else if (r.status == PC_ACQR_S_HOST_DEFECT) pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_DEFECT, r.detail);
    if (fault != NULL && *fault != PC_PEND_RF_NONE) return pc_pend_apply_owner_state(s, kind, owner_ref, PC_PEND_OWNER_UNKNOWN, 0);
    implied = pc_pend_owner_state_from_name(pc_acqr_return_owner_state(&r));
    if (implied == PC_PEND_OWNER_UNKNOWN || implied != legacy_owner_word) {
        pc_pend_fault(fault, fault_code, fault_code_cap, PC_PEND_RF_DEFECT, "RECEIPT_STATE_DISAGREES_WITH_OWNER_STATE");
        return pc_pend_apply_owner_state(s, kind, owner_ref, PC_PEND_OWNER_UNKNOWN, 0);
    }
    if (out != NULL) *out = r;
    for (i = 0U; i < s->count; i++)
        if (s->refs[i].kind == kind && strcmp(s->refs[i].owner_ref, owner_ref) == 0) { held = 1; break; }
    if (held) {
        int more = 0;
        s->refs[i].disposition = r.disposition;
        if (r.disposition == PC_ACQR_RET_PARTIAL && r.taken > s->refs[i].partial_seen) { more = 1; s->refs[i].partial_seen = r.taken; }
        return pc_pend_apply_owner_state(s, kind, owner_ref, implied, more);
    }
    return pc_pend_apply_owner_state(s, kind, owner_ref, implied, 0);
}

size_t pc_pend_outstanding(const pc_pend_set *s)
{
    size_t i, n = 0U;
    if (s == NULL) return 0U;
    for (i = 0U; i < s->count; i++)
        if (s->refs[i].last_owner == PC_PEND_OWNER_OUTSTANDING) n++;
    return n;
}

pc_pend_run_decision pc_pend_decide(const pc_pend_facts *f)
{
    if (f == NULL) return PC_PEND_RUN_FAILED_UNKNOWN;
    if (f->owner_unknown) return PC_PEND_RUN_FAILED_UNKNOWN;       /* nothing is inferred when an owner cannot answer */
    if (f->outstanding == 0U) return PC_PEND_RUN_ACTIVE;
    if (f->global_dependency) return PC_PEND_RUN_GLOBAL_WAIT;
    if (f->independent_runnable < 0) return PC_PEND_RUN_FAILED_UNKNOWN;   /* the owner could not read its frontier */
    if (f->independent_runnable == 1) return PC_PEND_RUN_ACTIVE; /* no-tool text does not express a wait */
    return PC_PEND_RUN_GLOBAL_WAIT;                                 /* no runnable work */
}

unsigned int pc_pend_supervisor_exempt(size_t outstanding, size_t calls_executed, int global_wait_entered_now)
{
    if (outstanding == 0U) return 0U;
    if (calls_executed == 0U || global_wait_entered_now) return PC_SUP_X_WAITING;
    return 0U;
}

pc_pend_recovery pc_pend_recover_wait(pc_cond_wait_kind recorded_kind, pc_cond_wait_stage recorded_stage, pc_pend_owner_state owner,
                                      int *needs_issued_edge)
{
    if (needs_issued_edge != NULL) *needs_issued_edge = 0;
    switch (owner) {
    case PC_PEND_OWNER_OUTSTANDING:
        if (needs_issued_edge != NULL && recorded_kind == PC_WAIT_ACQUISITION && recorded_stage == PC_STAGE_PREPARING) *needs_issued_edge = 1;
        return PC_PEND_REC_KEEP_WAITING;
    case PC_PEND_OWNER_RETURNED:
        if (needs_issued_edge != NULL && recorded_kind == PC_WAIT_ACQUISITION && recorded_stage == PC_STAGE_PREPARING) *needs_issued_edge = 1;
        return PC_PEND_REC_COMPLETE_RETURNED;
    case PC_PEND_OWNER_HOST_WORK_REQUIRED:
        return recorded_kind == PC_WAIT_ACQUISITION ? PC_PEND_REC_HOST_WORK_REQUIRED : PC_PEND_REC_DEFECT_NO_RECEIPT;
    case PC_PEND_OWNER_RETIRED:
        if (needs_issued_edge != NULL && recorded_kind == PC_WAIT_ACQUISITION && recorded_stage == PC_STAGE_PREPARING) *needs_issued_edge = 1;
        return PC_PEND_REC_COMPLETE_RETIRED;
    default:
        return PC_PEND_REC_DEFECT_NO_RECEIPT;
    }
}

void pc_pend_consent_init(pc_pend_consent *c)
{
    if (c != NULL) memset(c, 0, sizeof(*c));
}

pc_pend_consent_result pc_pend_consent_from_licence_receipt(pc_pend_consent *c, const pc_acqr_receipt *r)
{
    pc_pend_consent_result res;
    if (c == NULL || r == NULL || r->kind != PC_ACQR_K_LICENCE || r->status != PC_ACQR_S_VERIFIED || !pc_pend_nonempty(r->receipt_id))
        return PC_PEND_CONSENT_NEEDS_RECEIPT;
    if (r->seq == c->last_seq && strcmp(r->receipt_id, c->receipt) == 0 && (c->state == PC_PEND_C_DECLINED || c->state == PC_PEND_C_AUTHORISED))
        return PC_PEND_CONSENT_OK;                       /* the same receipt again: nothing changes */
    if (r->seq <= c->last_seq) return PC_PEND_CONSENT_ILLEGAL;   /* an older receipt replayed */
    if (c->state == PC_PEND_C_AUTHORISED) c->state = PC_PEND_C_NONE;   /* a NEW decision is a new question */
    res = pc_pend_consent_apply(c, PC_PEND_CE_ASK, NULL);
    if (res != PC_PEND_CONSENT_OK) return res;
    if (r->disposition == PC_ACQR_LIC_ACCEPTED) res = pc_pend_consent_apply(c, PC_PEND_CE_AUTHORISE, r->receipt_id);
    else res = pc_pend_consent_apply(c, PC_PEND_CE_DECLINE, r->receipt_id);
    if (res != PC_PEND_CONSENT_OK) c->state = PC_PEND_C_NONE;   /* an application that could not complete leaves no half-asked state */
    else c->last_seq = r->seq;
    return res;
}

pc_pend_consent_result pc_pend_consent_apply(pc_pend_consent *c, pc_pend_consent_event ev, const char *owner_receipt)
{
    if (c == NULL) return PC_PEND_CONSENT_ILLEGAL;
    switch (ev) {
    case PC_PEND_CE_ASK:
        if (c->state != PC_PEND_C_NONE && c->state != PC_PEND_C_DECLINED) return PC_PEND_CONSENT_ILLEGAL;
        c->state = PC_PEND_C_ASKED;
        return PC_PEND_CONSENT_OK;
    case PC_PEND_CE_DECLINE:
        if (c->state != PC_PEND_C_ASKED) return PC_PEND_CONSENT_ILLEGAL;
        if (!pc_pend_nonempty(owner_receipt)) return PC_PEND_CONSENT_NEEDS_RECEIPT;
        c->state = PC_PEND_C_DECLINED;
        c->declines++;
        pc_pend_copy(c->receipt, sizeof(c->receipt), owner_receipt);
        return PC_PEND_CONSENT_OK;
    case PC_PEND_CE_AUTHORISE:
        if (c->state != PC_PEND_C_ASKED) return PC_PEND_CONSENT_ILLEGAL;
        if (!pc_pend_nonempty(owner_receipt) || strcmp(owner_receipt, c->receipt) == 0) return PC_PEND_CONSENT_NEEDS_RECEIPT;
        c->state = PC_PEND_C_AUTHORISED;
        pc_pend_copy(c->receipt, sizeof(c->receipt), owner_receipt);
        return PC_PEND_CONSENT_OK;
    case PC_PEND_CE_INTERRUPTED:
        if (c->state != PC_PEND_C_ASKED) return PC_PEND_CONSENT_ILLEGAL;
        c->state = PC_PEND_C_NONE;     /* the outcome is unknown: neither authorised nor declined */
        return PC_PEND_CONSENT_OK;
    }
    return PC_PEND_CONSENT_ILLEGAL;
}

size_t pc_pend_breadcrumb(const char *owner_code, const char *owner_detail, const char *owner_name, char *out, size_t cap)
{
    size_t used = 0U, n;
    if (out == NULL || cap == 0U) return 0U;
    out[0] = '\0';
    if (!pc_pend_nonempty(owner_code)) return 0U;
#define PC_PEND_APPEND(str) do { const char *s_ = (str); n = strlen(s_); if (n > cap - 1U - used) n = cap - 1U - used; \
        memcpy(out + used, s_, n); used += n; out[used] = '\0'; } while (0)
    PC_PEND_APPEND(owner_code);
    if (pc_pend_nonempty(owner_detail)) { PC_PEND_APPEND(": "); PC_PEND_APPEND(owner_detail); }
    if (pc_pend_nonempty(owner_name)) { PC_PEND_APPEND(" [owner: "); PC_PEND_APPEND(owner_name); PC_PEND_APPEND("]"); }
#undef PC_PEND_APPEND
    return used;
}
