/*
 * PCConductorCore.c -- lifecycle transitions, run generation and the stall/repetition check.
 * See PCConductorCore.h.  No I/O here: PCConductorRecord.c and PCConductorCalls.c do the files.
 */
#include "PCConductorCore.h"

#include <string.h>

static void pc_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (cap == 0) return;
    if (src == NULL) { memset(dst, 0, cap); return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    memset(dst + n, 0, cap - n);   /* deterministic tail: a record compares and round-trips byte for byte */
}

static int pc_nonempty(const char *s) { return s != NULL && s[0] != '\0'; }

static void pc_clear_wait(pc_cond_record *r)
{
    r->wait_kind = PC_WAIT_NONE;
    r->wait_stage = PC_STAGE_NONE;
    memset(r->wait_id, 0, sizeof(r->wait_id));          /* deterministic tail: byte-for-byte round trip */
    memset(r->wait_detail, 0, sizeof(r->wait_detail));
}

static void pc_clear_pause(pc_cond_record *r)
{
    r->pause_reason = PC_PAUSE_NONE;
    memset(r->pause_detail, 0, sizeof(r->pause_detail));
}


void pc_cond_record_init(pc_cond_record *r, const char *investigation_id, const char *objective, const char *workspace,
                         unsigned int permissions)
{
    memset(r, 0, sizeof(*r));
    r->version = PC_COND_RECORD_VERSION;
    pc_copy(r->investigation_id, sizeof(r->investigation_id), investigation_id);
    pc_copy(r->objective, sizeof(r->objective), objective);
    pc_copy(r->workspace, sizeof(r->workspace), workspace);
    r->permissions = permissions;
    r->state = PC_ST_ACTIVE;
    pc_sup_init(&r->sup);
}

static void pc_sup_mark_paused(pc_cond_record *w);
static unsigned int pc_sat_inc(unsigned int v);

static pc_cond_transition pc_pause(pc_cond_record *w, pc_cond_pause_reason why, const char *detail)
{
    w->state = PC_ST_PAUSED;
    w->pause_reason = why;
    pc_copy(w->pause_detail, sizeof(w->pause_detail), detail);
    /* Do not leave a truncated UTF-8 character at the end of a diagnostic. */
    if (detail != NULL && strlen(detail) >= sizeof(w->pause_detail)) {
        size_t n = strlen(w->pause_detail);
        while (n > 0 && (((unsigned char)detail[n] & 0xc0U) == 0x80U)) n--;
        memset(w->pause_detail+n, 0, sizeof(w->pause_detail)-n);
    }
    return PC_TR_OK;
}

/* Only the supervisor's own pending request can become a supervision pause: the pause text, the episode and the audit
 * record all come from that one decision.  No other caller can manufacture one. */
static pc_cond_transition pc_supervision_pause(pc_cond_record *w, int trajectory)
{
    pc_cond_transition t;
    unsigned int i;
    pc_cond_retire_pause_request(w);
    if (w->sup.pause_pending == 0U || (trajectory ? w->sup.pause_fast : !w->sup.pause_fast)) return PC_TR_ILLEGAL;
    for (i = 0U; i < w->sup.ep_n; i++) {
        const pc_sup_episode *e = &w->sup.ep[i];
        if (e->id == w->sup.pause_pending && e->kind == (trajectory ? PC_SUP_K_BROAD : PC_SUP_K_DET_FAILURE) &&
            e->state != PC_SUP_S_RESOLVED && e->state != PC_SUP_S_SUPERSEDED && e->state != PC_SUP_S_PAUSED) break;
    }
    if (i == w->sup.ep_n) return PC_TR_ILLEGAL;
    t = pc_pause(w, trajectory ? PC_PAUSE_TRAJECTORY : PC_PAUSE_REPETITION, w->sup.pause_text);
    pc_sup_mark_paused(w);
    return t;
}

static void pc_sup_on_end(pc_cond_record *w);

static pc_cond_transition pc_end(pc_cond_record *w, pc_cond_end_reason why)
{
    pc_sup_on_end(w);
    w->state = PC_ST_ENDED;
    w->end_reason = why;
    pc_clear_wait(w);
    pc_clear_pause(w);
    return PC_TR_OK;
}

static pc_cond_transition pc_from_active(pc_cond_record *w, const pc_cond_event *ev)
{
    switch (ev->kind) {
    case PC_EV_PENDING_BEGIN:
        if (ev->wait_kind < PC_WAIT_ACQUISITION || ev->wait_kind > PC_WAIT_QUESTION || !pc_nonempty(ev->id))
            return PC_TR_ILLEGAL;
        w->state = PC_ST_WAITING;
        w->wait_kind = ev->wait_kind;
        w->wait_stage = (ev->wait_kind == PC_WAIT_ACQUISITION ? PC_STAGE_PREPARING : PC_STAGE_ISSUED);
        pc_copy(w->wait_id, sizeof(w->wait_id), ev->id);
        pc_copy(w->wait_detail, sizeof(w->wait_detail), ev->detail);
        return PC_TR_OK;
    case PC_EV_USER_PAUSE:       return pc_pause(w, PC_PAUSE_USER, ev->detail);
    case PC_EV_HOST_DEFECT:      return pc_nonempty(ev->detail) ? pc_pause(w, PC_PAUSE_HOST_DEFECT, ev->detail) : PC_TR_ILLEGAL;
    case PC_EV_PROVIDER_FAILURE: return pc_pause(w, PC_PAUSE_PROVIDER, ev->detail);
    case PC_EV_REPETITION:       return pc_supervision_pause(w, 0);
    case PC_EV_TRAJECTORY:       return pc_supervision_pause(w, 1);
    case PC_EV_CONCLUDED:
        if (pc_nonempty(ev->receipt)) pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_CONCLUDED);
    case PC_EV_TASK_COMPLETE:
        if (!pc_nonempty(ev->receipt) || strlen(ev->receipt) >= sizeof(w->end_receipt)) return PC_TR_ILLEGAL;
        pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_RESERVED);
    case PC_EV_USER_END:         return pc_end(w, PC_END_USER);
    case PC_EV_RECOVER:          return PC_TR_NO_CHANGE;
    default:                     return PC_TR_ILLEGAL;
    }
}

static pc_cond_transition pc_from_waiting(pc_cond_record *w, const pc_cond_event *ev)
{
    int same = pc_nonempty(ev->id) && strcmp(ev->id, w->wait_id) == 0;
    switch (ev->kind) {
    case PC_EV_USER_RESUME:
        if (w->wait_kind==PC_WAIT_CONSENT || !ev->user_confirmed || !pc_nonempty(ev->id) || strlen(ev->id)!=8U || strncmp(ev->id,"uin-",4U)!=0 ||
            ev->id[4]<'0' || ev->id[4]>'9' || ev->id[5]<'0' || ev->id[5]>'9' ||
            ev->id[6]<'0' || ev->id[6]>'9' || ev->id[7]<'0' || ev->id[7]>'9' || strcmp(ev->id,"uin-0000")==0) return PC_TR_ILLEGAL;
        w->state = PC_ST_ACTIVE;
        pc_clear_wait(w); /* scheduling projection only; pending owner set remains intact */
        return PC_TR_OK;
    case PC_EV_PENDING_ISSUED:
        if (w->wait_kind != PC_WAIT_ACQUISITION || w->wait_stage != PC_STAGE_PREPARING) return PC_TR_ILLEGAL;
        if (!same) return PC_TR_IDENTITY_MISMATCH;
        w->wait_stage = PC_STAGE_ISSUED;
        return PC_TR_OK;
    case PC_EV_PENDING_COMPLETE:
        if (!same) return PC_TR_IDENTITY_MISMATCH;
        if (w->wait_kind == PC_WAIT_ACQUISITION) {
            if (w->wait_stage != PC_STAGE_ISSUED) return PC_TR_ILLEGAL;
            if (!ev->user_confirmed) return PC_TR_NEEDS_CONFIRMATION;
        }
        w->state = PC_ST_ACTIVE;
        pc_clear_wait(w);
        /* liveness is NOT reset: admitting returned evidence is not progress by itself; the first turn that draws a new
         * observation from it is (the old weak-runway-debt rule) */
        return PC_TR_OK;
    case PC_EV_PENDING_HOST_WORK_REQUIRED:
        if (!same) return PC_TR_IDENTITY_MISMATCH;
        if (w->wait_kind != PC_WAIT_ACQUISITION) return PC_TR_ILLEGAL;
        w->state = PC_ST_ACTIVE;
        pc_clear_wait(w);
        return PC_TR_OK;
    case PC_EV_PENDING_OTHER_SETTLED:
        if (ev->wait_kind != PC_WAIT_ACQUISITION && ev->wait_kind != PC_WAIT_USER_TEST && ev->wait_kind != PC_WAIT_CONSENT) return PC_TR_ILLEGAL;
        if (!pc_nonempty(ev->id) || (same && ev->wait_kind == w->wait_kind)) return PC_TR_IDENTITY_MISMATCH;
        if (ev->detail == NULL || (strcmp(ev->detail, "RETURNED") != 0 && strcmp(ev->detail, "RETIRED") != 0 && strcmp(ev->detail, "HOST_WORK_REQUIRED") != 0)) return PC_TR_ILLEGAL;
        if (strcmp(ev->detail, "HOST_WORK_REQUIRED") == 0 && ev->wait_kind != PC_WAIT_ACQUISITION) return PC_TR_ILLEGAL;

        if (strcmp(ev->detail, "HOST_WORK_REQUIRED") != 0) {
            w->state = PC_ST_ACTIVE;
            pc_clear_wait(w);
        }
        return PC_TR_OK;
    case PC_EV_HOST_DEFECT:
        if (!pc_nonempty(ev->detail)) return PC_TR_ILLEGAL;
        pc_clear_wait(w);
        return pc_pause(w, PC_PAUSE_HOST_DEFECT, ev->detail);
    case PC_EV_PENDING_RETIRED:
        if (!same) return PC_TR_IDENTITY_MISMATCH;

        w->sup.nondecisions[PC_SUP_ND_WAIT] = pc_sat_inc(w->sup.nondecisions[PC_SUP_ND_WAIT]);
        w->state = PC_ST_ACTIVE;
        pc_clear_wait(w);
        return PC_TR_OK;
    case PC_EV_CONCLUDED:
        if (!pc_nonempty(ev->receipt) || strlen(ev->receipt) >= sizeof(w->end_receipt)) return PC_TR_ILLEGAL;   /* receipt before ENDED */
        pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_CONCLUDED);
    case PC_EV_TASK_COMPLETE:
        if (!pc_nonempty(ev->receipt) || strlen(ev->receipt) >= sizeof(w->end_receipt)) return PC_TR_ILLEGAL;
        pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_RESERVED);
    case PC_EV_USER_END:
        return pc_end(w, PC_END_USER);
    case PC_EV_RECOVER:
        if (w->wait_kind == PC_WAIT_ACQUISITION && w->wait_stage == PC_STAGE_PREPARING) {
            /* the packet was never published: there is nothing for you to run, so do not show one */
            w->state = PC_ST_ACTIVE;
            pc_clear_wait(w);
            return PC_TR_OK;
        }
        if (w->wait_kind == PC_WAIT_CONSENT) {
            /* the dialog died with the process: its outcome is unknown, and the tool call that raised it is decided by the
             * call journal, not here */
            w->state = PC_ST_ACTIVE;
            pc_clear_wait(w);
            return PC_TR_OK;
        }
        return PC_TR_NO_CHANGE;   /* an issued packet, a test card or a question is still valid after a restart */
    default:
        return PC_TR_ILLEGAL;
    }
}

int pc_cond_is_legacy_resource_pause(const pc_cond_record *r)
{
    const char *detail;
    if (r==NULL || r->state!=PC_ST_PAUSED || r->pause_reason!=PC_PAUSE_HOST_DEFECT) return 0;
    detail=r->pause_detail;
    return strcmp(detail,"RESOURCE_ACTIVE_INTERVAL_OPEN_FAILED")==0 ||
        strcmp(detail,"RESOURCE_ACTIVE_INTERVAL_CHECKPOINT_FAILED")==0 ||
        strcmp(detail,"RESOURCE_ACTIVE_INTERVAL_CLOSE_FAILED")==0 ||
        (strcmp(detail,"RESOURCE_LEDGER_TURN_COMMIT_FAILED")==0 || strncmp(detail,"RESOURCE_LEDGER_TURN_COMMIT_FAILED:",strlen("RESOURCE_LEDGER_TURN_COMMIT_FAILED:"))==0);
}

static pc_cond_transition pc_from_paused(pc_cond_record *w, const pc_cond_event *ev)
{
    switch (ev->kind) {
    case PC_EV_USER_RESUME:
        w->state = PC_ST_ACTIVE;
        pc_clear_pause(w);
        pc_sup_user_resume(w);       /* your decision to continue starts fresh enforcement; history is retained */
        return PC_TR_OK;
    case PC_EV_USER_END: return pc_end(w, PC_END_USER);
    case PC_EV_CONCLUDED:   /* an accepted terminal receipt found while paused: the run may end truthfully, never silently without it */
        if (!pc_nonempty(ev->receipt) || strlen(ev->receipt) >= sizeof(w->end_receipt)) return PC_TR_ILLEGAL;
        pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_CONCLUDED);
    case PC_EV_TASK_COMPLETE:
        if (!pc_nonempty(ev->receipt) || strlen(ev->receipt) >= sizeof(w->end_receipt)) return PC_TR_ILLEGAL;
        pc_copy(w->end_receipt, sizeof(w->end_receipt), ev->receipt);
        return pc_end(w, PC_END_RESERVED);
    case PC_EV_RECOVER:  return PC_TR_NO_CHANGE;
    default:             return PC_TR_ILLEGAL;
    }
}

pc_cond_transition pc_cond_apply(const pc_cond_record *in, const pc_cond_event *ev, pc_cond_record *out)
{
    pc_cond_record work;
    pc_cond_transition t;
    if (in == NULL || ev == NULL || out == NULL) return PC_TR_ILLEGAL;
    work = *in;
    switch (in->state) {
    case PC_ST_ACTIVE:  t = pc_from_active(&work, ev); break;
    case PC_ST_WAITING: t = pc_from_waiting(&work, ev); break;
    case PC_ST_PAUSED:  t = pc_from_paused(&work, ev); break;
    case PC_ST_ENDED:
        t=PC_TR_ILLEGAL;
        if (ev->kind==PC_EV_RECOVER) t=PC_TR_NO_CHANGE;
        else if (ev->kind==PC_EV_USER_REENTER && work.end_reason==PC_END_USER && ev->id!=NULL && strlen(ev->id)==8U && strncmp(ev->id,"uin-",4U)==0) {
            unsigned int n=0U, i; int valid=1;
            for(i=4U;i<8U;i++) { if(ev->id[i]<'0' || ev->id[i]>'9') { valid=0; break; } n=n*10U+(unsigned int)(ev->id[i]-'0'); }
            if(valid && n>work.last_reentry_uin && n>0U && n<=9999U) {
                work.last_reentry_uin=n; work.end_reason=PC_END_NONE; work.state=PC_ST_ACTIVE;
                pc_clear_wait(&work); pc_clear_pause(&work); pc_sup_user_resume(&work); t=PC_TR_OK;
            }
        }
        break;
    default:            t = PC_TR_ILLEGAL; break;
    }
    if (t == PC_TR_OK) { pc_cond_retire_pause_request(&work); *out = work; }
    else if (out != in) *out = *in;
    return t;
}

unsigned long pc_cond_begin_run(pc_cond_record *r)
{
    pc_cond_retire_pause_request(r);
    r->generation++;
    return r->generation;
}


const char *pc_cond_state_name(pc_cond_state s)
{
    switch (s) {
    case PC_ST_ACTIVE: return "ACTIVE";
    case PC_ST_WAITING: return "WAITING";
    case PC_ST_PAUSED: return "PAUSED";
    case PC_ST_ENDED: return "ENDED";
    }
    return NULL;
}

const char *pc_cond_wait_name(pc_cond_wait_kind k)
{
    switch (k) {
    case PC_WAIT_NONE: return "NONE";
    case PC_WAIT_ACQUISITION: return "ACQUISITION";
    case PC_WAIT_USER_TEST: return "USER_TEST";
    case PC_WAIT_CONSENT: return "CONSENT";
    case PC_WAIT_QUESTION: return "QUESTION";
    }
    return NULL;
}

const char *pc_cond_pause_name(pc_cond_pause_reason p)
{
    switch (p) {
    case PC_PAUSE_NONE: return "NONE";
    case PC_PAUSE_USER: return "USER";
    case PC_PAUSE_HOST_DEFECT: return "HOST_DEFECT";
    case PC_PAUSE_PROVIDER: return "PROVIDER";
    case PC_PAUSE_REPETITION: return "REPETITION";
    case PC_PAUSE_ACTION_FAILED: return "ACTION_FAILED";
    case PC_PAUSE_TRAJECTORY: return "TRAJECTORY";
    }
    return NULL;
}

const char *pc_cond_end_name(pc_cond_end_reason e)
{
    switch (e) {
    case PC_END_NONE: return "NONE";
    case PC_END_CONCLUDED: return "CONCLUDED";
    case PC_END_RESERVED: return "ASSIGNMENT";
    case PC_END_USER: return "USER";
    }
    return NULL;
}

const char *pc_cond_transition_name(pc_cond_transition t)
{
    switch (t) {
    case PC_TR_OK: return "OK";
    case PC_TR_NO_CHANGE: return "NO_CHANGE";
    case PC_TR_ILLEGAL: return "ILLEGAL";
    case PC_TR_IDENTITY_MISMATCH: return "IDENTITY_MISMATCH";
    case PC_TR_NEEDS_CONFIRMATION: return "NEEDS_CONFIRMATION";
    }
    return "?";
}

pc_progress pc_progress_for_call(const pc_call_facts *f)
{
    int observed;
    if (f == NULL) return PC_PROGRESS_NONE;
    observed = (f->valid && f->distinct);
    switch (f->cls) {
    case PC_TOOL_OBSERVATION:
        return observed ? PC_PROGRESS_STRONG : PC_PROGRESS_NONE;
    case PC_TOOL_OUTCOME:
        return (f->ok && f->outcome_established) ? PC_PROGRESS_STRONG : PC_PROGRESS_NONE;
    case PC_TOOL_TACTICAL:
        if (observed) return PC_PROGRESS_STRONG;
        return (f->ok && f->tactical_advanced) ? PC_PROGRESS_WEAK : PC_PROGRESS_NONE;
    case PC_TOOL_INFORMATIONAL:
    case PC_TOOL_UNCLASSIFIED:
    default:
        return PC_PROGRESS_NONE;
    }
}

pc_progress pc_progress_for_turn(const pc_progress *calls, size_t n)
{
    size_t i;
    pc_progress best = PC_PROGRESS_NONE;
    for (i = 0; i < n; i++) if (calls[i] > best) best = calls[i];
    return best;
}



int pc_tool_table_check(const char *const *names, const int *classes, size_t n, size_t *bad_index)
{
    size_t i, j;
    for (i = 0; i < n; i++) {
        if (classes[i] < PC_TOOL_OBSERVATION || classes[i] > PC_TOOL_INFORMATIONAL || !pc_nonempty(names[i])) {
            if (bad_index != NULL) *bad_index = i;
            return 1;
        }
        for (j = 0; j < i; j++)
            if (strcmp(names[i], names[j]) == 0) { if (bad_index != NULL) *bad_index = i; return 2; }
    }
    return 0;
}


/* ======================================================================================================================
 * The single supervisor (Charter: Progress supervision; Investigation management: intent-to-action continuity).
 *
 * Pure state machine over owner-established facts.  No I/O, no clocks, no scientific judgement.  Nothing here refuses an
 * action or ends a run; the only effect that reaches the lifecycle is a REQUEST for a recoverable pause, which the
 * conductor applies with pc_cond_apply (PC_EV_REPETITION for detector A1, PC_EV_TRAJECTORY for the 30/45/60/75 ladder).
 * ==================================================================================================================== */

#include <stdio.h>

/* ---------------------------------------------------------------- small helpers ----------------------------------- */

static int pc_h_zero(pc_sup_hash h) { return h.hi == 0U && h.lo == 0U; }
static int pc_h_eq(pc_sup_hash a, pc_sup_hash b) { return a.hi == b.hi && a.lo == b.lo; }

pc_sup_hash pc_sup_hash_string(const char *s)
{
    pc_sup_hash h;
    const unsigned char *p;
    h.hi = 2166136261u;
    h.lo = 5381u;
    h.hi = 0U; h.lo = 0U;
    if (s == NULL || s[0] == '\0') return h;
    h.hi = 2166136261u;
    h.lo = 5381u;
    for (p = (const unsigned char *)s; *p; p++) {
        h.hi ^= *p; h.hi *= 16777619u;
        h.lo = (h.lo * 33u) ^ *p; h.lo += (h.lo >> 15);
    }
    if (h.hi == 0U && h.lo == 0U) h.lo = 1U;
    return h;
}

static pc_sup_hash pc_h_mix(pc_sup_hash a, pc_sup_hash b)
{
    pc_sup_hash h;
    h.hi = (a.hi * 31u) ^ (b.hi + 0x9e3779b9u + (a.hi << 6));
    h.lo = (a.lo * 131u) ^ (b.lo + 0x85ebca6bu + (a.lo >> 2));
    if (h.hi == 0U && h.lo == 0U) h.lo = 1U;
    return h;
}

static void pc_h_hex(pc_sup_hash h, char *out17) { sprintf(out17, "%08x%08x", h.hi, h.lo); }

/* Bounded, single-line copy of text (the model's words or owner evidence).  Control characters become spaces so the durable
 * record encoding stays unambiguous; a multi-byte UTF-8 sequence is never cut. */
static void pc_sup_copy(char *dst, size_t cap, const char *src)
{
    size_t n, i;
    if (cap == 0U) return;
    if (src == NULL) { memset(dst, 0, cap); return; }
    n = strlen(src);
    if (n >= cap) {
        n = cap - 1U;
        while (n > 0U && ((unsigned char)src[n] & 0xC0u) == 0x80u) n--;
    }
    for (i = 0U; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20u || c == 0x7fu) ? ' ' : (char)c;
    }
    memset(dst + n, 0, cap - n);
}

static int pc_sup_key(char *dst, const char *src)
{
    if (!pc_nonempty(src)) return 0;
    if (strlen(src) >= PC_SUP_KEY_MAX) {
        char hex[17];
        pc_h_hex(pc_sup_hash_string(src), hex);
        strcpy(dst, "H:");
        strcat(dst, hex);
    } else pc_sup_copy(dst, PC_SUP_KEY_MAX, src);
    return 1;
}

static unsigned int pc_sat_inc(unsigned int v) { return v < 0xffffffffU ? v + 1U : v; }

void pc_sup_init(pc_sup *s)
{
    memset(s, 0, sizeof(*s));
    s->next_episode = 1U;
    s->next_notice = 1U;
    s->audit_seq = 0U;
}

void pc_sup_facts_init(pc_sup_facts *f)
{
    memset(f, 0, sizeof(*f));
}

/* ---------------------------------------------------------------- names ------------------------------------------- */


const char *pc_sup_kind_name(pc_sup_kind k)
{
    switch (k) {
    case PC_SUP_K_BROAD: return "BROAD";
    case PC_SUP_K_OWNER_ISSUE: return "OWNER_ISSUE";
    case PC_SUP_K_DET_FAILURE: return "DET_FAILURE";
    case PC_SUP_K_CYCLE: return "CYCLE";
    case PC_SUP_K_INTENT: return "INTENT";
    }
    return NULL;
}

const char *pc_sup_audit_name(pc_sup_audit_kind k)
{
    switch (k) {
    case PC_SUP_A_CHECKPOINT: return "CHECKPOINT";
    case PC_SUP_A_CHECKPOINT_ACK: return "CHECKPOINT_ACK";
    case PC_SUP_A_OPENED: return "OPENED";
    case PC_SUP_A_NOTICE_QUEUED: return "NOTICE_QUEUED";
    case PC_SUP_A_NOTICE_DELIVERED: return "NOTICE_DELIVERED";
    case PC_SUP_A_NOTICE_CANCELLED: return "NOTICE_CANCELLED";
    case PC_SUP_A_TRANSITION: return "TRANSITION";
    case PC_SUP_A_RESPONSE: return "RESPONSE";
    case PC_SUP_A_INTENT: return "INTENT";
    case PC_SUP_A_DEFERRAL_FLAG: return "DEFERRAL_FLAG";
    case PC_SUP_A_PAUSE_REQUESTED: return "PAUSE_REQUESTED";
    case PC_SUP_A_PAUSED: return "PAUSED";
    case PC_SUP_A_RESUME_FRESH: return "RESUME_FRESH";
    case PC_SUP_A_REVIEW_HELD: return "REVIEW_HELD";
    case PC_SUP_A_ADVISORY: return "ADVISORY";
    case PC_SUP_A_OVERFLOW: return "OVERFLOW";
    case PC_SUP_A_RESOLVED: return "RESOLVED";
    case PC_SUP_A_BROAD: return "BROAD";
    }
    return NULL;
}

/* ---------------------------------------------------------------- audit ------------------------------------------- */

static void pc_sup_audit(pc_cond_record *r, pc_sup_audit_kind kind, unsigned int ep, unsigned int a, unsigned int b, const char *text)
{
    pc_sup *s = &r->sup;
    pc_sup_audit_entry *e;
    if (s->audit_n >= PC_SUP_AUDIT) {
        memmove(&s->audit[0], &s->audit[1], (PC_SUP_AUDIT - 1U) * sizeof(s->audit[0]));
        s->audit_n = PC_SUP_AUDIT - 1U;
    }
    e = &s->audit[s->audit_n++];
    memset(e, 0, sizeof(*e));
    s->audit_seq = pc_sat_inc(s->audit_seq);
    s->audit_total = pc_sat_inc(s->audit_total);
    e->seq = s->audit_seq;
    e->decision = s->total;
    e->kind = kind;
    e->episode = ep;
    e->a = a;
    e->b = b;
    pc_sup_copy(e->text, sizeof(e->text), text);
}

size_t pc_sup_audit_format(const pc_sup_audit_entry *e, char *buf, size_t cap)
{
    int n;
    if (e == NULL || buf == NULL || cap == 0U) return 0U;
    n = snprintf(buf, cap, "SUP-AUDIT seq=%u decision=%u kind=%s episode=%u a=%u b=%u text=%s", e->seq, e->decision,
                 pc_sup_audit_name(e->kind) ? pc_sup_audit_name(e->kind) : "?", e->episode, e->a, e->b, e->text);
    if (n < 0) { buf[0] = '\0'; return 0U; }
    if ((size_t)n >= cap) return cap - 1U;
    return (size_t)n;
}

unsigned int pc_sup_audit_since(const pc_cond_record *r, unsigned int after, pc_sup_audit_entry *out, unsigned int cap)
{
    unsigned int i, n = 0U;
    if (r == NULL || out == NULL) return 0U;
    for (i = 0U; i < r->sup.audit_n && n < cap; i++)
        if (r->sup.audit[i].seq > after) out[n++] = r->sup.audit[i];
    return n;
}

/* ---------------------------------------------------------------- episodes ---------------------------------------- */

static int pc_sup_closed(const pc_sup_episode *e) { return e->state == PC_SUP_S_RESOLVED || e->state == PC_SUP_S_SUPERSEDED; }

static pc_sup_episode *pc_sup_ep_by_id(pc_sup *s, unsigned int id)
{
    unsigned int i;
    if (id == 0U) return NULL;
    for (i = 0U; i < s->ep_n; i++) if (s->ep[i].id == id) return &s->ep[i];
    return NULL;
}

const pc_sup_episode *pc_sup_find_episode(const pc_cond_record *r, unsigned int id)
{
    return r == NULL ? NULL : pc_sup_ep_by_id((pc_sup *)&r->sup, id);
}

static pc_sup_episode *pc_sup_live_by_key(pc_sup *s, pc_sup_kind kind, const char *key)
{
    unsigned int i;
    for (i = 0U; i < s->ep_n; i++)
        if (s->ep[i].kind == kind && !pc_sup_closed(&s->ep[i]) && strcmp(s->ep[i].key, key) == 0) return &s->ep[i];
    return NULL;
}


static pc_sup_state pc_sup_stage(const pc_sup_episode *e)
{
    switch (e->phase) {
    case 1: return PC_SUP_S_ENQUIRY;
    case 2: return PC_SUP_S_CHALLENGE;
    case 3: return PC_SUP_S_FINAL_WARNING;
    default: return PC_SUP_S_TRACKING;
    }
}

static int pc_sup_is_stage(pc_sup_state st)
{
    return st == PC_SUP_S_TRACKING || st == PC_SUP_S_ENQUIRY || st == PC_SUP_S_CHALLENGE || st == PC_SUP_S_FINAL_WARNING;
}

static void pc_sup_set_state(pc_cond_record *r, pc_sup_episode *e, pc_sup_state st, const char *why)
{
    if (e->state == st) return;
    pc_sup_audit(r, PC_SUP_A_TRANSITION, e->id, (unsigned int)e->state, (unsigned int)st, why);
    e->state = st;
}

/* Remove any queued notice items of this episode. */
static void pc_sup_cancel_notice(pc_cond_record *r, pc_sup_episode *e, const char *why)
{
    pc_sup *s = &r->sup;
    unsigned int i, w = 0U;
    int removed = 0;
    for (i = 0U; i < s->notice_n; i++) {
        if (s->notice[i].episode == e->id) { removed = 1; continue; }
        s->notice[w++] = s->notice[i];
    }
    memset(&s->notice[w], 0, (PC_SUP_NOTICE_ITEMS - w) * sizeof(s->notice[0]));
    s->notice_n = w;
    if (s->notice_n == 0U) s->notice_id = 0U;
    if (removed || e->pending_phase != 0U) pc_sup_audit(r, PC_SUP_A_NOTICE_CANCELLED, e->id, e->pending_phase, 0U, why);
    e->pending_phase = 0U;
}

static void pc_sup_close(pc_cond_record *r, pc_sup_episode *e, pc_sup_state st, const char *why);

void pc_cond_retire_pause_request(pc_cond_record *r)
{
    unsigned int i;
    pc_sup_episode *pending;
    if (r == NULL) return;
    for (i = 0U; i < r->sup.ep_n; i++) {
        pc_sup_episode *e = &r->sup.ep[i];
        if (e->kind == PC_SUP_K_OWNER_ISSUE && !pc_sup_closed(e)) {
            pc_sup_close(r, e, PC_SUP_S_SUPERSEDED, "legacy owner-issue supervision retired");
            continue;
        }
        if (e->pending_phase == 3U && e->kind != PC_SUP_K_BROAD) pc_sup_cancel_notice(r, e, "legacy final warning retired");
        if (e->kind == PC_SUP_K_DET_FAILURE && !pc_sup_closed(e) && (e->state == PC_SUP_S_DISPUTED || e->uncertain)) {
            pc_sup_cancel_notice(r, e, "legacy disputed enforcement retired");
            if (r->sup.pause_pending == e->id) r->sup.pause_fast = 0;
            e->delivered_at[4] = 0U; e->rec_since_final = 0U; e->uncertain = 0;
            pc_sup_set_state(r, e, PC_SUP_S_TRACKING, "fresh warning required after legacy dispute");
        }
    }
    pending = pc_sup_ep_by_id(&r->sup, r->sup.pause_pending);
    if (r->sup.pause_pending != 0U && (r->state != PC_ST_ACTIVE || pending == NULL || pc_sup_closed(pending) || pending->state == PC_SUP_S_PAUSED ||
        pending->state == PC_SUP_S_HOST_RECOVERY || pending->state == PC_SUP_S_DISPUTED || pending->uncertain || !pending->established ||
        !pending->pause_capable || pending->advisory_only || pending->obstruct || r->sup.overflow ||
        (r->sup.pause_fast ? (pending->kind != PC_SUP_K_DET_FAILURE || pending->delivered_at[4] == 0U || pending->rec_since_final < PC_SUP_A1_PAUSE - PC_SUP_A1_NOTIFY) :
         (pending->kind != PC_SUP_K_BROAD || pending->delivered_at[1] == 0U || pending->delivered_at[2] == 0U || pending->delivered_at[3] == 0U || r->sup.broad_age < 65U || pending->rec_since_final < 5U)))) {
        pc_sup_audit(r, PC_SUP_A_NOTICE_CANCELLED, r->sup.pause_pending, 0U, 0U, "pause request superseded by lifecycle transition");
        r->sup.pause_pending = 0U; r->sup.pause_fast = 0;
        memset(r->sup.pause_text, 0, sizeof(r->sup.pause_text));
    }
}


static void pc_sup_close(pc_cond_record *r, pc_sup_episode *e, pc_sup_state st, const char *why)
{
    pc_sup_cancel_notice(r, e, why);
    pc_sup_audit(r, PC_SUP_A_RESOLVED, e->id, (unsigned int)e->state, (unsigned int)st, why);
    e->state = st;
}

static void pc_sup_remove_index(pc_sup *s, unsigned int i)
{
    if (i >= s->ep_n) return;
    memmove(&s->ep[i], &s->ep[i + 1U], (s->ep_n - i - 1U) * sizeof(s->ep[0]));
    s->ep_n--;
    memset(&s->ep[s->ep_n], 0, sizeof(s->ep[0]));
}

/* A new episode.  Links to the most recent closed episode on the same key (a later recurrence is a NEW linked episode,
 * never a stale immediate pause).  Only closed episodes are ever evicted; an unresolved one is never lost silently. */
static pc_sup_episode *pc_sup_new_episode(pc_cond_record *r, pc_sup_kind kind, const char *key, const char *text)
{
    pc_sup *s = &r->sup;
    pc_sup_episode *e;
    unsigned int i, linked = 0U, oldest = 0U, have_oldest = 0U;
    for (i = 0U; i < s->ep_n; i++) {
        if (s->ep[i].kind == kind && pc_sup_closed(&s->ep[i]) && strcmp(s->ep[i].key, key) == 0 && s->ep[i].id > linked) linked = s->ep[i].id;
    }
    if (s->ep_n >= PC_SUP_EPISODES) {
        for (i = 0U; i < s->ep_n; i++)
            if (pc_sup_closed(&s->ep[i]) && (!have_oldest || s->ep[i].id < s->ep[oldest].id)) { oldest = i; have_oldest = 1U; }
        if (!have_oldest) {
            s->overflow = pc_sat_inc(s->overflow);
            pc_sup_audit(r, PC_SUP_A_OVERFLOW, 0U, s->overflow, 0U, key);
            return NULL;   /* explicit, advisory: nothing unresolved is evicted to manufacture a clean slate */
        }
        pc_sup_remove_index(s, oldest);
    }
    e = &s->ep[s->ep_n++];
    memset(e, 0, sizeof(*e));
    e->id = s->next_episode++;
    e->linked_from = linked;
    e->kind = kind;
    e->state = PC_SUP_S_TRACKING;
    e->opened_at = s->total;
    pc_copy(e->key, sizeof(e->key), key);
    pc_sup_copy(e->text, sizeof(e->text), text);
    pc_sup_audit(r, PC_SUP_A_OPENED, e->id, (unsigned int)kind, linked, e->key);
    return e;
}

/* ---------------------------------------------------------------- notices ----------------------------------------- */

static void pc_sup_queue(pc_cond_record *r, pc_sup_episode *e, unsigned int phase)
{
    pc_sup *s = &r->sup;
    if (e->pending_phase != 0U) return;
    if (s->notice_n >= PC_SUP_NOTICE_ITEMS) return;     /* retried at the next decision; never lost, never inferred */
    if (s->notice_id == 0U) s->notice_id = s->next_notice++;
    s->notice[s->notice_n].episode = e->id;
    s->notice[s->notice_n].phase = phase;
    s->notice_n++;
    e->pending_phase = phase;
    pc_sup_audit(r, PC_SUP_A_NOTICE_QUEUED, e->id, phase, s->notice_id, e->key);
}

int pc_sup_notice_pending(const pc_cond_record *r, unsigned int *notice_id)
{
    unsigned int i;
    if (r == NULL || r->sup.notice_id == 0U || r->sup.notice_n == 0U) return 0;
    for (i = 0U; i < r->sup.notice_n; i++) {
        const pc_sup_episode *e = pc_sup_ep_by_id((pc_sup *)&r->sup, r->sup.notice[i].episode);
        if (e != NULL && (r->sup.notice[i].phase != 3U || e->kind == PC_SUP_K_BROAD) && !pc_sup_closed(e)) {
            if (notice_id != NULL) *notice_id = r->sup.notice_id;
            return 1;
        }
    }
    return 0;
}

static size_t pc_sup_put(char *buf, size_t cap, size_t len, const char *fmt, ...);

#include <stdarg.h>
static size_t pc_sup_put(char *buf, size_t cap, size_t len, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (len + 1U >= cap) return len;
    va_start(ap, fmt);
    n = vsnprintf(buf + len, cap - len, fmt, ap);
    va_end(ap);
    if (n < 0) return len;
    if ((size_t)n >= cap - len) return cap - 1U;
    return len + (size_t)n;
}

static const char *pc_sup_or(const char *s, const char *d) { return (s != NULL && s[0] != '\0') ? s : d; }

static size_t pc_sup_item_text(const pc_cond_record *r, const pc_sup_episode *e, unsigned int phase, char *buf, size_t cap, size_t len)
{
    const pc_sup *s = &r->sup;
    const char *rec = pc_sup_or(e->recovery, "use Send to resume; resuming starts fresh enforcement and keeps this history");
    if (e->kind == PC_SUP_K_BROAD) {
        if (phase == 1U)
            return pc_sup_put(buf, cap, len,
                "Scientific-development enquiry: %u eligible decisions have passed without attributed scientific-state development. "
                "What are you trying to establish, and what do the results so far suggest you should do next?\n", s->broad_age);
        if (phase == 3U)
            return pc_sup_put(buf, cap, len, "Final warning: %u eligible decisions have passed with nothing new entering the investigation. After five more decisions with nothing new, Pantheon will pause for owner review.\n", s->broad_age);
        return pc_sup_put(buf, cap, len,
            "Challenge: %u eligible decisions have passed without attributed scientific-state development. %s%s%s"
            "Please consider whether the current approach should continue.\n", s->broad_age,
            e->resp_words[0] ? "Your earlier reply: \"" : "", e->resp_words, e->resp_words[0] ? "\" (retained). " : "");
    }
    if (phase == (unsigned int)PC_SUP_PHASE_FAST) {
        if (e->resumed > 0U && e->history_phase > 0) {
            if (e->kind == PC_SUP_K_DET_FAILURE) {
                unsigned int prior=(e->recurrences >= e->age ? e->recurrences - e->age : 0U);
                len = pc_sup_put(buf, cap, len, "Before resume: an earlier warning was delivered; %u earlier recurrences remain in the history. ", prior);
            } else len = pc_sup_put(buf, cap, len, "Before resume: an earlier warning and recurrences remain in the history. ");
        }
        if (e->kind == PC_SUP_K_DET_FAILURE)
            return pc_sup_put(buf, cap, len,
                "Repeated failure notice: the same call has failed the same way at least %u times with unchanged inputs. "
                "Evidence: %s. Please correct the call or change the approach. If there are %u total matching failures within %u eligible decisions, "
                "including at least %u further eligible recurrences after delivery, Pantheon may request a recoverable pause while the enforcement conditions still hold: %s.\n", (unsigned int)PC_SUP_A1_NOTIFY,
                e->text, (unsigned int)PC_SUP_A1_PAUSE, (unsigned int)PC_SUP_A1_WINDOW,
                (unsigned int)(PC_SUP_A1_PAUSE - PC_SUP_A1_NOTIFY), rec);
        if (e->kind != PC_SUP_K_CYCLE) return len;
        return pc_sup_put(buf, cap, len,
            "Repeated operational pattern (advice only): a period-%u pattern of operations has completed at least %u circuits. "
            "Evidence: %s. If these are deliberate repeated readings, nothing is asked of you.\n", e->period,
            (unsigned int)PC_SUP_A2_NOTIFY, e->text);
    }
    if (e->kind == PC_SUP_K_INTENT) {
        if (phase == 1U)
            return pc_sup_put(buf, cap, len,
                "Intention reminder (nothing blocked): \"%s\" -- %u eligible decisions with no attributed update. "
                "Work may have occurred; check retained work before repeating. You may continue, explain, "
                "or change or drop the direction; any reason settles this reminder.\n", e->text, e->age);
        if (phase == 2U)
            return pc_sup_put(buf, cap, len,
                "Intention reminder: \"%s\". %s%s%sNo attributed update since the first notice. "
                "Work may have occurred; check retained work before repeating. Explain, work, change or drop the direction; nothing is blocked.\n", e->text,
                e->resp_words[0] ? "Your reply: \"" : "", e->resp_words, e->resp_words[0] ? "\" (retained; a response is not execution). " : "");
        return pc_sup_put(buf, cap, len, "Reminder of your own stated intention: \"%s\". This is advisory; nothing is blocked.\n", e->text);
    }
    return len; /* unknown legacy kind is retained as history only */
}

size_t pc_sup_notice_text(const pc_cond_record *r, unsigned int notice_id, char *buf, size_t cap)
{
    const pc_sup *s;
    unsigned int i;
    size_t len = 0U;
    if (r == NULL || buf == NULL || cap == 0U) return 0U;
    buf[0] = '\0';
    s = &r->sup;
    if (notice_id == 0U || s->notice_id != notice_id || s->notice_n == 0U) return 0U;
    if (!pc_sup_notice_pending(r, NULL)) return 0U;
    len = pc_sup_put(buf, cap, len, "Pantheon supervision notice (non-blocking: nothing is refused, and no record tool, format or permission is "
                     "required; reply in ordinary prose or simply continue).\n");
    for (i = 0U; i < s->notice_n; i++) {
        const pc_sup_episode *e = pc_sup_ep_by_id((pc_sup *)s, s->notice[i].episode);
        if (e == NULL || (s->notice[i].phase == 3U && e->kind != PC_SUP_K_BROAD)) continue;
        len = pc_sup_item_text(r, e, s->notice[i].phase, buf, cap, len);
    }
    return len;
}

pc_sup_status pc_sup_notice_delivered(pc_cond_record *r, unsigned int notice_id)
{
    pc_sup *s;
    unsigned int i;
    if (r == NULL || notice_id == 0U) return PC_SUP_BAD_ARG;
    s = &r->sup;
    pc_cond_retire_pause_request(r);
    if (s->notice_id != notice_id || s->notice_n == 0U) return PC_SUP_STALE;
    for (i = 0U; i < s->notice_n; i++) {
        pc_sup_episode *e = pc_sup_ep_by_id(s, s->notice[i].episode);
        unsigned int phase = s->notice[i].phase;
        if (e == NULL || (phase == 3U && e->kind != PC_SUP_K_BROAD) || pc_sup_closed(e) || e->pending_phase != phase) continue;
        e->pending_phase = 0U;
        if (phase == (unsigned int)PC_SUP_PHASE_FAST) { e->delivered_at[4] = s->total ? s->total : 1U; e->rec_since_final = 0U; if (e->history_phase < 1) e->history_phase = 1; }
        else {
            e->phase = (int)phase;
            if (e->phase > e->history_phase) e->history_phase = e->phase;
            e->delivered_at[phase] = s->total ? s->total : 1U;
            e->age = 0U;                       /* intent intervals restart on delivery; broad thresholds use broad_age */
            e->rec_since_final = 0U;
            e->responded = 0;
            e->advisory_noted = 0;
            e->review_noted = 0;
            if (pc_sup_is_stage(e->state)) pc_sup_set_state(r, e, pc_sup_stage(e), "notice delivered");
        }
        pc_sup_audit(r, PC_SUP_A_NOTICE_DELIVERED, e->id, phase, notice_id, e->key);
    }
    s->notice_id = 0U;
    s->notice_n = 0U;
    memset(s->notice, 0, sizeof(s->notice));
    return PC_SUP_OK;
}

/* ---------------------------------------------------------------- checkpoint -------------------------------------- */

int pc_sup_checkpoint_pending(const pc_cond_record *r, unsigned int *boundary)
{
    if (r == NULL || r->sup.checkpoint_pending == 0U) return 0;
    if (boundary != NULL) *boundary = r->sup.checkpoint_pending;
    return 1;
}

pc_sup_status pc_sup_checkpoint_ack(pc_cond_record *r, const char *reference)
{
    if (r == NULL) return PC_SUP_BAD_ARG;
    if (r->sup.checkpoint_pending == 0U) return PC_SUP_STALE;
    r->sup.last_checkpoint = r->sup.checkpoint_pending;
    r->sup.checkpoints_taken = pc_sat_inc(r->sup.checkpoints_taken);
    pc_copy(r->sup.checkpoint_ref, sizeof(r->sup.checkpoint_ref), reference);
    pc_sup_audit(r, PC_SUP_A_CHECKPOINT_ACK, 0U, r->sup.checkpoint_pending, 0U, reference);
    r->sup.checkpoint_pending = 0U;
    return PC_SUP_OK;
}

pc_sup_status pc_sup_note_nondecision(pc_cond_record *r, pc_sup_nondecision why)
{
    if (r == NULL || (unsigned int)why > (unsigned int)PC_SUP_ND_TOOL_RUNNING) return PC_SUP_BAD_ARG;
    r->sup.nondecisions[why] = pc_sat_inc(r->sup.nondecisions[why]);
    return PC_SUP_OK;
}

/* ---------------------------------------------------------------- ring and detectors ------------------------------ */

static void pc_sup_ring_push(pc_sup *s, const pc_sup_ring_entry *e)
{
    if (s->ring_n >= PC_SUP_RING) {
        memmove(&s->ring[0], &s->ring[1], (PC_SUP_RING - 1U) * sizeof(s->ring[0]));
        s->ring_n = PC_SUP_RING - 1U;
    }
    s->ring[s->ring_n++] = *e;
}

static int pc_sup_ring_eq(const pc_sup_ring_entry *a, const pc_sup_ring_entry *b)
{
    /* Historical ring entries retain their original break semantics. */
    if ((a->flags & PC_SUP_RF_BREAK) || (b->flags & PC_SUP_RF_BREAK)) return 0;
    return pc_h_eq(a->op, b->op) && pc_h_eq(a->result, b->result);
}

/* Per-decision working context. */
typedef struct {
    const pc_sup_facts *f;
    unsigned int exempt;
    int development;
    int broad_count;
    unsigned int recur[24];
    unsigned int nrecur;
    unsigned int cand_pause_fast;   /* A1 episode ready for review */
    int fast_a1_win;
} pc_sup_ctx;

static void pc_sup_mark_recur(pc_sup_ctx *c, unsigned int id)
{
    unsigned int i;
    for (i = 0U; i < c->nrecur; i++) if (c->recur[i] == id) return;
    if (c->nrecur < sizeof(c->recur) / sizeof(c->recur[0])) c->recur[c->nrecur++] = id;
}

static int pc_sup_recurred(const pc_sup_ctx *c, unsigned int id)
{
    unsigned int i;
    for (i = 0U; i < c->nrecur; i++) if (c->recur[i] == id) return 1;
    return 0;
}

/* Entries usable for enforcement: after the last user resume. */
static unsigned int pc_sup_usable(const pc_sup *s)
{
    unsigned int m = 0U, i;
    for (i = s->ring_n; i > 0U; i--) { if (s->ring[i - 1U].seq > s->enforce_from) m++; else break; }
    return m;
}

static void pc_sup_a1_observe(pc_cond_record *r, pc_sup_ctx *c, pc_sup_ring_entry *entry)
{
    const pc_sup_failure_fact *ff = &c->f->failure;
    pc_sup_hash fk;
    char key[PC_SUP_KEY_MAX], hex[17];
    if (ff->corrected && pc_nonempty(ff->owner_correction_id)) {
        pc_sup *s = &r->sup; unsigned int i, j;
        pc_sup_hash owner = pc_sup_hash_string(ff->owner_correction_id);
        for (j = 0; j < s->ep_n; j++) {
            pc_sup_episode *e = &s->ep[j];
            if (e->kind == PC_SUP_K_DET_FAILURE && !pc_sup_closed(e) && pc_h_eq(e->failure_owner, owner))
                pc_sup_close(r, e, PC_SUP_S_RESOLVED, "the owner confirmed correction");
        }
        for (i = 0; i < s->ring_n; i++) if (pc_h_eq(s->ring[i].fail_owner, owner)) {
            memset(&s->ring[i].fail, 0, sizeof(s->ring[i].fail));
            memset(&s->ring[i].fail_owner, 0, sizeof(s->ring[i].fail_owner));
        }
        return;
    }
    if (!pc_nonempty(ff->failure_fp)) return;
    fk = pc_h_mix(pc_sup_hash_string(ff->failure_fp), pc_sup_hash_string(ff->inputs_fp));
    if (pc_nonempty(ff->owner_correction_id)) fk = pc_h_mix(fk, pc_sup_hash_string(ff->owner_correction_id));
    pc_h_hex(fk, hex);
    strcpy(key, "A1:");
    strcat(key, hex);
    if (!ff->established || !pc_nonempty(ff->inputs_fp) || ff->corrected) {
        pc_sup_episode *e = pc_sup_live_by_key(&r->sup, PC_SUP_K_DET_FAILURE, key);
        if (ff->corrected) {
            unsigned int i;
            if (e != NULL) pc_sup_close(r, e, PC_SUP_S_RESOLVED, "the failing call was corrected");
            for (i = 0; i < r->sup.ring_n; i++) if (pc_h_eq(r->sup.ring[i].fail, fk)) {
                memset(&r->sup.ring[i].fail, 0, sizeof(r->sup.ring[i].fail));
                memset(&r->sup.ring[i].fail_owner, 0, sizeof(r->sup.ring[i].fail_owner));
            }
        }
        return;
    }
    entry->fail = fk;
    if (pc_nonempty(ff->owner_correction_id)) entry->fail_owner = pc_sup_hash_string(ff->owner_correction_id);
    {
        pc_sup *s = &r->sup;
        unsigned int i, examined = 0U, win = 1U; /* current eligible decision; caller pushes it after this check */
        pc_sup_episode *e;
        for (i = s->ring_n; i > 0U && examined < PC_SUP_A1_WINDOW - 1U; i--) {
            if (s->ring[i - 1U].seq <= s->enforce_from) break;
            examined++; /* ring entries, not sequence gaps, are eligible decisions */
            if (pc_h_eq(s->ring[i - 1U].fail, fk)) win++;
        }
        e = pc_sup_live_by_key(s, PC_SUP_K_DET_FAILURE, key);
        c->fast_a1_win = (int)win;
        if (e == NULL && win >= PC_SUP_A1_NOTIFY) {
            e = pc_sup_new_episode(r, PC_SUP_K_DET_FAILURE, key, pc_sup_or(ff->evidence, "the same deterministic failure recurs"));
            if (e != NULL) {
                e->established = 1; e->pause_capable = 1; e->fp = fk; e->recurrences = win - 1U;
                e->age = win;
                pc_sup_copy(e->condition, sizeof(e->condition), "the same failure recurs with unchanged inputs after this warning");
                pc_sup_copy(e->recovery, sizeof(e->recovery), ff->recovery);
            }
        }
        if (e != NULL) {
            /* The shared episode step increments age for this recurrence. Keep A1's live age bounded by the same
             * window so a sparse, long-lived A1 episode cannot acquire a separate lifetime-count trajectory pause. */
            e->age = win - 1U;
            e->obstruct = 0U;
            e->fp = fk;
            if (pc_nonempty(ff->owner_correction_id)) e->failure_owner = pc_sup_hash_string(ff->owner_correction_id);
            if (pc_nonempty(ff->evidence)) pc_sup_copy(e->text, sizeof(e->text), ff->evidence);
            pc_sup_mark_recur(c, e->id);
            if (win >= PC_SUP_A1_NOTIFY && e->delivered_at[4] == 0U && e->pending_phase == 0U) {
                e->age = win;
                pc_sup_queue(r, e, PC_SUP_PHASE_FAST);
            }
        }
    }
}

static void pc_sup_a2_observe(pc_cond_record *r, pc_sup_ctx *c)
{
    pc_sup *s = &r->sup;
    unsigned int m = pc_sup_usable(s), n = s->ring_n, p, best = 0U, circuits = 0U, i, k;
    char key[PC_SUP_KEY_MAX], hex[17];
    pc_sup_hash fp, sum;
    pc_sup_episode *e;
    for (p = PC_SUP_A2_MIN_PERIOD; p <= PC_SUP_A2_MAX_PERIOD; p++) {
        unsigned int L = 0U, j;
        int constant = 1;
        if (m < 2U * p) continue;
        i = n - 1U;
        while (i >= p && (i - p) >= (n - m) && pc_sup_ring_eq(&s->ring[i], &s->ring[i - p])) { L++; if (i == 0U) break; i--; }
        if (L < p) continue;
        for (j = 1U; j < p; j++) if (!pc_sup_ring_eq(&s->ring[n - 1U - j], &s->ring[n - 1U])) { constant = 0; break; }
        if (constant && p > 1U) continue;
        best = p; circuits = (L + p) / p;
        break;
    }
    if (best == 0U) return;
    if (circuits < PC_SUP_A2_NOTIFY) return;
    sum.hi = 0U; sum.lo = 0U;
    for (k = 0U; k < best; k++) {
        const pc_sup_ring_entry *en = &s->ring[n - 1U - k];
        pc_sup_hash t = pc_h_mix(en->op, en->result);
        sum.hi += t.hi; sum.lo += t.lo;       /* order independent: the same cycle at any rotation has one identity */
    }
    sum.hi ^= best * 0x45d9f3bu;
    if (pc_h_zero(sum)) sum.lo = 1U;
    fp = sum;
    pc_h_hex(fp, hex);
    sprintf(key, "A2:%u:%s", best, hex);
    e = pc_sup_live_by_key(s, PC_SUP_K_CYCLE, key);
    if (e == NULL) {
        char text[PC_SUP_TEXT];
        snprintf(text, sizeof(text), "period %u operations, %u complete circuits; %s", best, circuits,
                 pc_sup_or(c->f->op.evidence, "no additional evidence"));
        e = pc_sup_new_episode(r, PC_SUP_K_CYCLE, key, text);
        if (e == NULL) return;
        e->established = 1; e->recurrences = circuits;
        pc_sup_copy(e->condition, sizeof(e->condition), "repeated operational pattern");
    }
    e->fp = fp;
    e->period = best;
    e->advisory_only = 1;
    e->pause_capable = 0;
    e->obstruct = 0U;
    pc_sup_mark_recur(c, e->id);
    if (e->delivered_at[4] == 0U && e->pending_phase == 0U) pc_sup_queue(r, e, PC_SUP_PHASE_FAST);
}

/* ---------------------------------------------------------------- pause composition ------------------------------- */

static void pc_sup_compose_pause(const pc_cond_record *r, const pc_sup_episode *e, char *out, size_t cap)
{
    size_t len = 0U;
    memset(out, 0, cap);
    len = pc_sup_put(out, cap, len, "ACTION NEEDED: Pantheon paused this investigation (recoverable; nothing was terminated or refused). "
                     "Issue [%s, %s]: %s. ", e->key, pc_sup_kind_name(e->kind), e->text);
    len = pc_sup_put(out, cap, len, "Condition: the notified deterministic failure with unchanged inputs recurred after the delivered warning (delivered at decision %u; paused at decision %u). ",
                     e->delivered_at[4], r->sup.total);
    if (e->resp_words[0]) len = pc_sup_put(out, cap, len, "Your latest retained reply: \"%s\" (a response is not execution). ", e->resp_words);
    len = pc_sup_put(out, cap, len, "Limits: Pantheon does not judge scientific merit. Recovery: %s. "
                     "Resuming starts fresh enforcement and keeps this history.",
                     pc_sup_or(e->recovery, "resume from the Pantheon controls after reviewing the evidence, or change the approach"));
}

static void pc_sup_request_pause(pc_cond_record *r, pc_sup_episode *e, pc_sup_ctx *c)
{
    pc_sup *s = &r->sup;
    (void)c;
    pc_sup_compose_pause(r, e, s->pause_text, sizeof(s->pause_text));
    s->pause_pending = e->id;
    s->pause_fast = 1;
    pc_sup_audit(r, PC_SUP_A_PAUSE_REQUESTED, e->id, 1U, e->delivered_at[3], s->pause_text);
}

static void pc_sup_mark_paused(pc_cond_record *r)
{
    pc_sup *s = &r->sup;
    pc_sup_episode *e = pc_sup_ep_by_id(s, s->pause_pending);
    if (e != NULL) {
        pc_sup_set_state(r, e, PC_SUP_S_PAUSED, "recoverable pause applied by the conductor");
        pc_sup_audit(r, PC_SUP_A_PAUSED, e->id, s->pause_fast ? 1U : 0U, 0U, e->key);
    }
    s->pause_pending = 0U;
    memset(s->pause_text, 0, sizeof(s->pause_text));
}

/* ---------------------------------------------------------------- the episode state machine ------------------------ */

static void pc_sup_review_note(pc_cond_record *r, pc_sup_episode *e, int cond, const char *why)
{
    if (e->review_noted == cond) return;
    e->review_noted = cond;
    pc_sup_audit(r, PC_SUP_A_REVIEW_HELD, e->id, (unsigned int)cond, 0U, why);
}

/* Common automatic-enforcement facts; unknown and active work are holds. */
static int pc_sup_enforcement_eligible(pc_cond_record *r, pc_sup_episode *e, const pc_sup_ctx *c)
{
    if (!e->established || !e->pause_capable || e->advisory_only || r->sup.overflow>0U) {
        pc_sup_review_note(r,e,1,"unestablished equivalence or tracking overflow: advisory only"); return 0;
    }
    if (e->obstruct!=0U || c->exempt!=0U || e->state==PC_SUP_S_HOST_RECOVERY || c->f->live_operation_unsettled) {
        pc_sup_review_note(r,e,2,"host-caused or unresolved obstruction"); return 0;
    }
    return 1;
}

static void pc_sup_step_episode(pc_cond_record *r, pc_sup_episode *e, pc_sup_ctx *c)
{
    int is_recur, relevant, host_now;
    if (pc_sup_closed(e) || e->state == PC_SUP_S_PAUSED) return;
    is_recur = pc_sup_recurred(c, e->id);
    if (is_recur && e->kind == PC_SUP_K_DET_FAILURE && e->delivered_at[4] != 0U && c->exempt == 0U)
        e->rec_since_final = pc_sat_inc(e->rec_since_final);

    host_now = ((c->exempt & PC_SUP_X_HOST_RECOVERY) != 0U) || (is_recur && (e->obstruct & PC_SUP_O_HOST_CAUSED) != 0U);
    if (host_now) {
        pc_sup_set_state(r, e, PC_SUP_S_HOST_RECOVERY, "host recovery: no model attribution, no aging");
        if (is_recur) e->recurrences = pc_sat_inc(e->recurrences);
        return;
    }
    if (e->state == PC_SUP_S_HOST_RECOVERY)
        pc_sup_set_state(r, e, pc_sup_stage(e), "host recovery settled; retained phase resumes");
    if (c->exempt != 0U) return;                      /* waiting / missing capability / unresolved execution never age the clock */
    if (e->kind == PC_SUP_K_BROAD && !c->broad_count) return;
    if (e->kind == PC_SUP_K_BROAD && e->delivered_at[3] != 0U) e->rec_since_final = pc_sat_inc(e->rec_since_final);
    if (e->kind == PC_SUP_K_BROAD || e->kind == PC_SUP_K_INTENT) relevant = 1;
    else relevant = is_recur;
    if (!relevant) return;
    if (e->pending_phase != 0U) {                      /* composed but not yet delivered: nothing advances, nothing is inferred */
        if (is_recur) e->recurrences = pc_sat_inc(e->recurrences);
        return;
    }
    e->age = pc_sat_inc(e->age);
    e->recurrences = pc_sat_inc(e->recurrences);

    if (e->phase == 0) {
        if (e->age >= PC_SUP_ENQUIRY && e->kind != PC_SUP_K_BROAD) pc_sup_queue(r, e, 1U);
    } else if (e->phase == 1) {
        if (e->kind == PC_SUP_K_BROAD ? r->sup.broad_age >= 44U : e->age >= PC_SUP_STEP) pc_sup_queue(r, e, 2U);
    } else if (e->phase == 2 && (e->kind == PC_SUP_K_BROAD ? r->sup.broad_age >= 59U : e->age >= PC_SUP_STEP)) {
        if (e->kind == PC_SUP_K_BROAD) pc_sup_queue(r, e, 3U);
        else if (!e->advisory_noted) {
            e->advisory_noted = 1;
            pc_sup_audit(r, PC_SUP_A_ADVISORY, e->id, 2U, 0U, "enquiry and challenge remain advisory");
        }
    }
}

/* A1 review: only after a delivered notice and a subsequent recurrence, with the same safeguards. */
static void pc_sup_fast_review(pc_cond_record *r, pc_sup_ctx *c)
{
    pc_sup *s = &r->sup;
    unsigned int i;
    for (i = 0U; i < s->ep_n && c->cand_pause_fast == 0U; i++) {
        pc_sup_episode *e = &s->ep[i];
        unsigned int after = 0U;
        if (e->kind != PC_SUP_K_DET_FAILURE || pc_sup_closed(e) || e->state == PC_SUP_S_PAUSED) continue;
        if (!pc_sup_recurred(c, e->id) || e->delivered_at[4] == 0U) continue;
        if (e->kind == PC_SUP_K_DET_FAILURE) {
            if (c->fast_a1_win < (int)PC_SUP_A1_PAUSE) continue;
            after = e->rec_since_final;
            if (after < PC_SUP_A1_PAUSE - PC_SUP_A1_NOTIFY) continue;     /* delivered warning + the full subsequent recurrences */
        }
        if (!pc_sup_enforcement_eligible(r,e,c)) continue;
        c->cand_pause_fast = e->id;
    }
}

/* ---------------------------------------------------------------- responses and intents --------------------------- */

static void pc_sup_settle_intent(pc_cond_record *r, pc_sup_episode *e, const char *why)
{
    pc_sup_cancel_notice(r, e, why);
    e->phase = 0;
    e->age = 0U;
    e->rec_since_final = 0U;
    e->uncertain = 0;
    memset(e->delivered_at, 0, sizeof(e->delivered_at));
    e->advisory_noted = 0;
    e->review_noted = 0;
    if (e->state != PC_SUP_S_PAUSED && !pc_sup_closed(e)) pc_sup_set_state(r, e, PC_SUP_S_TRACKING, why);
}

static pc_sup_episode *pc_sup_intent_live(pc_sup *s, const char *id)
{
    return pc_sup_live_by_key(s, PC_SUP_K_INTENT, id);
}

pc_sup_status pc_sup_intent_event_apply(pc_cond_record *r, pc_sup_intent_event ev, const char *id, pc_sup_commit_kind ck,
                                        pc_sup_source src, const char *words)
{
    pc_sup *s;
    char key[PC_SUP_KEY_MAX];
    unsigned int i, hit = 0U;
    pc_sup_episode *e;
    if (r == NULL || (unsigned int)ev < (unsigned int)PC_SUP_INT_DECLARE || (unsigned int)ev > (unsigned int)PC_SUP_INT_DROP) return PC_SUP_BAD_ARG;
    /* Kind alone does not identify which commitment an operation served. */
    if ((ev==PC_SUP_INT_FULFIL || ev==PC_SUP_INT_WORK_TOWARD) && !pc_nonempty(id)) return PC_SUP_REFUSED;
    s = &r->sup;
    if (r->state == PC_ST_ENDED) return PC_SUP_NOT_ACTIVE;
    if (ev == PC_SUP_INT_DECLARE || ev == PC_SUP_INT_CHANGE) {
        if (src < PC_SUP_SRC_MODEL_RECORD || src > PC_SUP_SRC_STRUCTURED_TOOL || !pc_nonempty(words) || !pc_nonempty(id)) return PC_SUP_REFUSED;
        if (!pc_sup_key(key, id)) return PC_SUP_REFUSED;
        if (ck < PC_SUP_COMMIT_ACQUIRE || ck > PC_SUP_COMMIT_OTHER) ck = PC_SUP_COMMIT_OTHER;
        e = pc_sup_intent_live(s, key);
        if (e == NULL) {
            char ex[PC_SUP_TEXT];
            pc_sup_copy(ex, sizeof(ex), words);
            e = pc_sup_new_episode(r, PC_SUP_K_INTENT, key, ex);
            if (e == NULL) return PC_SUP_OK;      /* overflow is explicit (sup.overflow) and advisory */
            e->established = 1;
            e->commit_kind = ck;
            e->pause_capable = 0; e->advisory_only = 1;
            pc_sup_copy(e->condition, sizeof(e->condition), "no attributed update, explanation or change for the stated step");
            pc_sup_audit(r, PC_SUP_A_INTENT, e->id, (unsigned int)ev, (unsigned int)ck, words);
            return PC_SUP_OK;
        }
        {
            char ex[PC_SUP_TEXT];
            pc_sup_copy(ex, sizeof(ex), words);
            if (ev == PC_SUP_INT_DECLARE && strcmp(ex, e->text) == 0) {
                /* an exact repeated promise: retained as RESPONDED, never execution, erases nothing */
                e->responded = 1;
                e->repeat_promises = pc_sat_inc(e->repeat_promises);
                pc_sup_audit(r, PC_SUP_A_INTENT, e->id, (unsigned int)ev, 99U, words);
                return PC_SUP_OK;
            }
            pc_sup_copy(e->text, sizeof(e->text), ex);
            e->commit_kind = ck;
            e->pause_capable = 0; e->advisory_only = 1;
            e->explanations = pc_sat_inc(e->explanations);
            pc_sup_settle_intent(r, e, "change of plan needs no permission");
            pc_sup_audit(r, PC_SUP_A_INTENT, e->id, (unsigned int)PC_SUP_INT_CHANGE, (unsigned int)ck, words);
        }
        return PC_SUP_OK;
    }
    /* selection for the other events */
    for (i = 0U; i < s->ep_n; i++) {
        pc_sup_episode *x = &s->ep[i];
        int match;
        if (x->kind != PC_SUP_K_INTENT || pc_sup_closed(x)) continue;
        if (pc_nonempty(id)) { if (!pc_sup_key(key, id)) return PC_SUP_BAD_ARG; match = (strcmp(x->key, key) == 0); }
        else if (ev == PC_SUP_INT_REASON) match = (x->phase >= 1 || x->pending_phase != 0U);
        else match = (ck == PC_SUP_COMMIT_CONCLUDE || ck == PC_SUP_COMMIT_NONE ? (ck == PC_SUP_COMMIT_CONCLUDE) : x->commit_kind == ck);
        if (!match) continue;
        /* An exact identifier never changes a commitment of another kind. */
        if ((ev==PC_SUP_INT_FULFIL || ev==PC_SUP_INT_WORK_TOWARD) && x->commit_kind!=ck) continue;
        hit++;
        switch (ev) {
        case PC_SUP_INT_FULFIL:
            pc_sup_audit(r, PC_SUP_A_INTENT, x->id, (unsigned int)ev, 0U, words);
            pc_sup_close(r, x, PC_SUP_S_RESOLVED, "the committed step happened");
            break;
        case PC_SUP_INT_WORK_TOWARD:
            x->engagements = pc_sat_inc(x->engagements);
            pc_sup_audit(r, PC_SUP_A_INTENT, x->id, (unsigned int)ev, 0U, words);
            pc_sup_settle_intent(r, x, "work toward the commitment (including a failed attempt) opens a fresh window");
            break;
        case PC_SUP_INT_REASON:
            x->explanations = pc_sat_inc(x->explanations);
            x->responded = 1;
            if (pc_nonempty(words)) pc_sup_copy(x->resp_words, sizeof(x->resp_words), words);
            pc_sup_audit(r, PC_SUP_A_INTENT, x->id, (unsigned int)ev, x->explanations, words);
            pc_sup_settle_intent(r, x, "a reason settles the reminder");
            if (x->explanations >= PC_SUP_DEFERRAL_FLAG && !x->flagged) {
                x->flagged = 1;
                pc_sup_audit(r, PC_SUP_A_DEFERRAL_FLAG, x->id, x->explanations, 0U, "repeated deferral with reasons: recorded, never a pause");
            }
            break;
        case PC_SUP_INT_DROP:
            pc_sup_audit(r, PC_SUP_A_INTENT, x->id, (unsigned int)ev, 0U, words);
            pc_sup_close(r, x, PC_SUP_S_SUPERSEDED, "changed or dropped plan: no permission needed");
            break;
        default: break;
        }
    }
    return hit > 0U ? PC_SUP_OK : PC_SUP_UNKNOWN_EPISODE;
}

/* The run is ending: no episode may remain PAUSED, no supervisor request or notice stays pending. */
static void pc_sup_on_end(pc_cond_record *r)
{
    pc_sup *s = &r->sup;
    unsigned int i;
    for (i = 0U; i < s->ep_n; i++) {
        pc_sup_episode *e = &s->ep[i];
        if (pc_sup_closed(e)) continue;
        pc_sup_cancel_notice(r, e, "the run ended");
        if (e->state == PC_SUP_S_PAUSED) pc_sup_set_state(r, e, pc_sup_stage(e), "the run ended");
    }
    s->pause_pending = 0U;
    memset(s->pause_text, 0, sizeof(s->pause_text));
}

/* ---------------------------------------------------------------- user resume ------------------------------------- */

void pc_sup_user_resume(pc_cond_record *r)
{
    pc_sup *s = &r->sup;
    unsigned int i;
    for (i = 0U; i < s->ep_n; i++) {
        pc_sup_episode *e = &s->ep[i];
        if (pc_sup_closed(e)) continue;
        pc_sup_cancel_notice(r, e, "user resume starts fresh enforcement");
        if (e->kind == PC_SUP_K_BROAD) { pc_sup_close(r, e, PC_SUP_S_SUPERSEDED, "user resume: fresh broad observation interval"); continue; }
        if (e->phase > e->history_phase) e->history_phase = e->phase;
        e->phase = 0;
        e->age = 0U;
        e->rec_since_final = 0U;
        memset(e->delivered_at, 0, sizeof(e->delivered_at));
        e->responded = 0;
        e->uncertain = 0;
        e->advisory_noted = 0;
        e->review_noted = 0;
        e->resumed = pc_sat_inc(e->resumed);
        pc_sup_set_state(r, e, PC_SUP_S_TRACKING, "user resume: fresh enforcement, history retained");
    }
    s->notice_id = 0U;
    s->notice_n = 0U;
    memset(s->notice, 0, sizeof(s->notice));
    s->pause_pending = 0U;
    memset(s->pause_text, 0, sizeof(s->pause_text));
    s->broad_age = 0U;
    s->broad_unknown = 0U;
    s->broad_execution = 0U;
    s->enforce_from = s->total;
    s->resumes = pc_sat_inc(s->resumes);
    pc_sup_audit(r, PC_SUP_A_RESUME_FRESH, 0U, s->resumes, s->total, "evidence retained; new recurrence and new warnings required before any re-pause");
}

/* ---------------------------------------------------------------- the decision ------------------------------------ */


pc_sup_status pc_sup_decision(pc_cond_record *r, const pc_sup_facts *f, pc_sup_outcome *out)
{
    pc_sup *s;
    pc_sup_ctx c;
    pc_sup_ring_entry entry;
    unsigned int events, i, first_seq;
    int aging, novelty_known, seen;
    if (r == NULL || f == NULL || out == NULL) return PC_SUP_BAD_ARG;
    memset(out, 0, sizeof(*out));
    if (r->state != PC_ST_ACTIVE) return PC_SUP_NOT_ACTIVE;
    s = &r->sup;
    first_seq = s->audit_seq;
    pc_cond_retire_pause_request(r);

    /* 1. eligible-decision accounting: several calls in one decision are ONE decision */
    s->total = pc_sat_inc(s->total);
    r->turns_used = s->total;
    if (s->total % PC_SUP_CHECKPOINT == 0U) {
        if (s->checkpoint_pending != 0U) s->checkpoints_missed = pc_sat_inc(s->checkpoints_missed);
        s->checkpoint_pending = s->total;
        out->checkpoint_boundary = 1;
        pc_sup_audit(r, PC_SUP_A_CHECKPOINT, 0U, s->total, s->total / PC_SUP_CHECKPOINT, "automatic continuity boundary: no reset of accounting or episodes");
    }

    memset(&c, 0, sizeof(c));
    c.f = f;
    c.exempt = f->exempt & 15U;
    aging = (c.exempt == 0U && !f->live_operation_unsettled);

    /* 2. trajectory dimensions (several may apply); missing provenance is UNKNOWN, not zero progress */
    events = f->events & 63U;
    if ((events & 15U) == 0U) events |= PC_SUP_EV_UNKNOWN;
    for (i = 0U; i < 6U; i++) if (events & (1u << i)) s->event_count[i] = pc_sat_inc(s->event_count[i]);
    novelty_known = !(events & PC_SUP_EV_UNKNOWN) && (!pc_nonempty(f->op.op_fp) || pc_nonempty(f->op.result_fp));
    c.broad_count = aging && !f->live_operation_unsettled && novelty_known;
    c.development = c.broad_count && (events & (PC_SUP_EV_OBSERVATION_CHANGED | PC_SUP_EV_ACCOUNT_CHANGED)) != 0U;

    /* 3. detectors: the ring holds eligible, non-exempt decisions only */
    if (aging) {
        memset(&entry, 0, sizeof(entry));
        entry.seq = s->total;
        entry.op = pc_sup_hash_string(f->op.op_fp);
        entry.result = pc_sup_hash_string(f->op.result_fp);
        if (!novelty_known) memset(&entry.result, 0, sizeof(entry.result));
        seen = 0;
        if (c.broad_count && pc_nonempty(f->op.op_fp)) {
            for (i=0U;i<s->ring_n;i++) if (pc_sup_ring_eq(&entry,&s->ring[i])) { seen=1; break; }
            if (!seen) c.development=1;
        }
        pc_sup_a1_observe(r, &c, &entry);
        pc_sup_ring_push(s, &entry); pc_sup_a2_observe(r, &c);
    } else if (f->failure.corrected) {
        /* An exempt decision cannot count as recurrence, but an owner-confirmed
         * correction still resolves its issue. */
        memset(&entry, 0, sizeof(entry));
        pc_sup_a1_observe(r, &c, &entry);
    }
    /* A1 above looked at the ring before this entry was pushed; its window counted the current decision itself. */
    if (c.nrecur > 0U) s->event_count[4] = pc_sat_inc(s->event_count[4]);

    if (s->pause_pending!=0U && !s->pause_fast && (!c.broad_count || c.development)) {
        pc_sup_audit(r,PC_SUP_A_NOTICE_CANCELLED,s->pause_pending,0U,0U,"trajectory request held or superseded by a later decision");
        s->pause_pending=0U; memset(s->pause_text,0,sizeof(s->pause_text));
    }

    /* 5. A known, non-exempt new result or development starts a fresh broad interval. */
    if (c.development) {
        for (i = 0U; i < s->ep_n; i++)
            if (s->ep[i].kind == PC_SUP_K_BROAD && !pc_sup_closed(&s->ep[i]))
                pc_sup_close(r, &s->ep[i], PC_SUP_S_RESOLVED, "visible scientific-state development confirmed: fresh broad observation interval");
        s->broad_age = 0U; s->broad_unknown = 0U; s->broad_execution = 0U;
    }

    /* 6. the episode state machine */
    for (i = 0U; i < s->ep_n; i++) pc_sup_step_episode(r, &s->ep[i], &c);

    /* Unknown novelty is diagnostic only: it does not age or reset the broad interval. */
    if (aging && !novelty_known) s->broad_unknown=pc_sat_inc(s->broad_unknown);

    /* 7. broad enquiry at thirty: non-blocking, no known loop required, never itself a pause */
    if (c.broad_count && !c.development) {
        int live_broad = 0;
        for (i = 0U; i < s->ep_n; i++) if (s->ep[i].kind == PC_SUP_K_BROAD && !pc_sup_closed(&s->ep[i])) live_broad = 1;
        {
            s->broad_age = pc_sat_inc(s->broad_age);
            if (events & PC_SUP_EV_EXECUTION_ADVANCED) s->broad_execution = pc_sat_inc(s->broad_execution);
            if (s->broad_age >= PC_SUP_ENQUIRY && !live_broad) {
                pc_sup_episode *b = pc_sup_new_episode(r, PC_SUP_K_BROAD, "BROAD", "no attributed scientific-state development");
                if (b != NULL) {
                    b->established = 1; b->pause_capable = 1; b->advisory_only = 0;
                    pc_sup_copy(b->condition, sizeof(b->condition), "no attributed scientific-state development");
                    pc_sup_audit(r, PC_SUP_A_BROAD, b->id, s->broad_age, 0U, "broad non-blocking scientific-development enquiry due");
                    pc_sup_queue(r, b, 1U);

                }
            }
        }
    }

    /* 8. At most one canonical pause request; A1 takes precedence over trajectory. */
    if (s->pause_pending == 0U) {
        pc_sup_fast_review(r, &c);
        if (c.cand_pause_fast != 0U) {
            pc_sup_episode *e = pc_sup_ep_by_id(s, c.cand_pause_fast);
            if (e != NULL) pc_sup_request_pause(r, e, &c);
        }
    }

    if (s->pause_pending == 0U && c.broad_count && !c.development) {
        for (i=0U;i<s->ep_n;i++) {
            pc_sup_episode *e=&s->ep[i];
            if (e->kind==PC_SUP_K_BROAD && !pc_sup_closed(e) && e->phase==3 && e->delivered_at[1] && e->delivered_at[2] && e->delivered_at[3] &&
                s->broad_age>=65U && e->rec_since_final>=5U && pc_sup_enforcement_eligible(r,e,&c)) {
                snprintf(s->pause_text,sizeof(s->pause_text),"ACTION NEEDED: Pantheon paused for owner review after %u eligible decisions with nothing new. Resume starts a fresh count.",s->broad_age);
                s->pause_pending=e->id; s->pause_fast=0;
                pc_sup_audit(r,PC_SUP_A_PAUSE_REQUESTED,e->id,0U,e->delivered_at[3],s->pause_text); break;
            }
        }
    }

    out->decision = s->total;
    out->notice_pending = (s->notice_id != 0U && s->notice_n > 0U);
    out->notice_id = out->notice_pending ? s->notice_id : 0U;
    if (s->pause_pending != 0U) {
        out->pause = PC_SUP_PAUSE_FAST;
        out->pause_event = s->pause_fast ? PC_EV_REPETITION : PC_EV_TRAJECTORY;
        pc_copy(out->pause_detail, sizeof(out->pause_detail), s->pause_text);
    }
    out->overflow = (s->overflow > 0U);
    if (s->audit_seq != first_seq) { out->audit_first = first_seq + 1U; out->audit_last = s->audit_seq; }
    return PC_SUP_OK;
}
