/* PCConductorTerminal.c -- see PCConductorTerminal.h.  Portable C89. */
#include "PCConductorTerminal.h"
#include <string.h>
#include <stdio.h>
#include <limits.h>

pc_term_outcome pc_term_outcome_from_name(const char *name)
{
    if (name == NULL) return PC_TERM_OUT_UNKNOWN;
    if (strcmp(name, "NONE") == 0) return PC_TERM_OUT_NONE;
    if (strcmp(name, "COMPLETED") == 0) return PC_TERM_OUT_COMPLETED;
    if (strcmp(name, "BLOCKED") == 0) return PC_TERM_OUT_BLOCKED;
    if (strcmp(name, "INCONCLUSIVE") == 0) return PC_TERM_OUT_INCONCLUSIVE;
    return PC_TERM_OUT_UNKNOWN;
}

const char *pc_term_outcome_name(pc_term_outcome o)
{
    switch (o) {
    case PC_TERM_OUT_NONE: return "NONE";
    case PC_TERM_OUT_COMPLETED: return "COMPLETED";
    case PC_TERM_OUT_BLOCKED: return "BLOCKED";
    case PC_TERM_OUT_INCONCLUSIVE: return "INCONCLUSIVE";
    default: return "UNKNOWN";
    }
}

static pc_term_action pc_term_uncertain(const pc_term_facts *f, const char **defect, const char *code)
{
    if (!f->recovery_attempted) return PC_TERM_RECOVER_THEN_RECHECK;
    if (defect != NULL) *defect = code;
    return PC_TERM_HOST_DEFECT;
}

pc_term_action pc_term_decide(const pc_term_facts *f, const char **defect)
{
    int terminal;
    if (defect != NULL) *defect = NULL;
    if (f == NULL) { if (defect != NULL) *defect = "TERMINAL_FACTS_MISSING"; return PC_TERM_HOST_DEFECT; }
    if (!f->owner_read_ok || f->outcome == PC_TERM_OUT_UNKNOWN) return pc_term_uncertain(f, defect, "TERMINAL_OWNER_UNREADABLE");
    if (f->host_defect) return pc_term_uncertain(f, defect, "TERMINAL_OWNER_CONTRADICTION");
    terminal = (f->outcome == PC_TERM_OUT_COMPLETED || f->outcome == PC_TERM_OUT_BLOCKED || f->outcome == PC_TERM_OUT_INCONCLUSIVE);
    /* a published receipt the owner no longer stands behind (or one naming another basis) is a contradiction between the owners */
    if (f->receipt_present && (!terminal || !f->receipt_matches)) return pc_term_uncertain(f, defect, "TERMINAL_RECEIPT_CONTRADICTS_OWNER");
    if (!f->investigation_bound) return PC_TERM_CONTINUE;
    if (!terminal) return PC_TERM_CONTINUE;
    if (f->record_ended) return f->receipt_present ? PC_TERM_CONTINUE : PC_TERM_PUBLISH_RECEIPT;   /* an ended run always has its receipt first */
    if (!f->receipt_present) return PC_TERM_PUBLISH_RECEIPT;
    return PC_TERM_END_RUN;
}


size_t pc_term_receipt_format(pc_term_outcome outcome, const char *basis_fingerprint, const char *basis_record, unsigned int turn, char *out, size_t cap)
{
    int n;
    if (out == NULL || cap == 0U) return 0U;
    if (outcome != PC_TERM_OUT_COMPLETED && outcome != PC_TERM_OUT_BLOCKED && outcome != PC_TERM_OUT_INCONCLUSIVE) { out[0] = '\0'; return 0U; }
    if (basis_fingerprint == NULL) basis_fingerprint = "";
    if (basis_record == NULL) basis_record = "";
    if (strchr(basis_fingerprint, '\n') != NULL || strchr(basis_record, '\n') != NULL || strchr(basis_fingerprint, '\r') != NULL || strchr(basis_record, '\r') != NULL) { out[0] = '\0'; return 0U; }
    if (strlen(basis_fingerprint) + strlen(basis_record) + 96U >= cap) { out[0] = '\0'; return 0U; }
    n = sprintf(out, "TERMINAL v1\noutcome=%s\nbasis_fingerprint=%s\nbasis_record=%s\nturn=%u\n", pc_term_outcome_name(outcome), basis_fingerprint, basis_record, turn);
    return n > 0 ? (size_t)n : 0U;
}

int pc_term_receipt_matches(const char *text, pc_term_outcome outcome, const char *basis_fingerprint, const char *basis_record)
{
    char want[512];
    size_t length, prefix;
    const char *p;
    unsigned int turn = 0U;
    if (text == NULL) return 0;
    length = pc_term_receipt_format(outcome, basis_fingerprint, basis_record, 0U, want, sizeof(want));
    if (length < 2U || want[length-2U] != '0' || want[length-1U] != '\n') return 0;
    prefix = length - 2U;
    if (strncmp(text, want, prefix) != 0) return 0;
    p = text + prefix;
    if (*p < '0' || *p > '9') return 0;
    do {
        unsigned int digit = (unsigned int)(*p - '0');
        if (turn > (UINT_MAX - digit) / 10U) return 0;
        turn = turn * 10U + digit;
        p++;
    } while (*p >= '0' && *p <= '9');
    return p[0] == '\n' && p[1] == '\0';
}

pc_term_kind pc_term_classify(pc_cond_end_reason reason, pc_term_outcome outcome, int *successful)
{
    if (successful != NULL) *successful = 0;
    switch (reason) {
    case PC_END_RESERVED:
        if (outcome != PC_TERM_OUT_COMPLETED && outcome != PC_TERM_OUT_BLOCKED) return PC_TERM_KIND_NOT_ENDED;
        if (successful != NULL) *successful = (outcome == PC_TERM_OUT_COMPLETED);
        return PC_TERM_KIND_ASSIGNMENT_COMPLETE;
    case PC_END_CONCLUDED:
        if (outcome != PC_TERM_OUT_COMPLETED && outcome != PC_TERM_OUT_BLOCKED && outcome != PC_TERM_OUT_INCONCLUSIVE) return PC_TERM_KIND_NOT_ENDED;   /* no accepted outcome: not presentable as terminal */
        if (successful != NULL) *successful = (outcome == PC_TERM_OUT_COMPLETED);
        return PC_TERM_KIND_TERMINAL_CONCLUSION;
    case PC_END_USER:
        return PC_TERM_KIND_USER_ENDED;
    default:
        return PC_TERM_KIND_NOT_ENDED;
    }
}

const char *pc_term_kind_name(pc_term_kind k)
{
    switch (k) {
    case PC_TERM_KIND_TERMINAL_CONCLUSION: return "TERMINAL_CONCLUSION";
    case PC_TERM_KIND_ASSIGNMENT_COMPLETE: return "ASSIGNMENT_COMPLETE";
    case PC_TERM_KIND_USER_ENDED: return "USER_ENDED";
    default: return "NOT_ENDED";
    }
}

int pc_term_skip_call(int call_is_conclusion, int terminal_accepted_earlier_in_batch)
{
    return (call_is_conclusion && terminal_accepted_earlier_in_batch) ? 1 : 0;
}
