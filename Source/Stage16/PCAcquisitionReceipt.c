/* PCAcquisitionReceipt.c -- see PCAcquisitionReceipt.h.  Portable C89. */
#include "PCAcquisitionReceipt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PC_ACQR_FIELDS 14U

static int nonempty(const char *s) { return s != NULL && s[0] != '\0'; }

static int copy_field(char *dst, const char *src)
{
    size_t n;
    if (src == NULL) src = "";
    n = strlen(src);
    if (n >= PC_ACQR_FIELD_MAX) return 0;       /* never truncated: an identity that does not fit is refused */
    memcpy(dst, src, n + 1U);
    return 1;
}

static int has_separator(const char *s)
{
    for (; s != NULL && *s != '\0'; s++) if (*s == '\t' || *s == '\n' || *s == '\r') return 1;
    return 0;
}

/* Two independent 32-bit FNV-1a passes (different seeds): torn-write / corruption detection, NOT authentication. */
static void checksum(const char *s, size_t n, char out[17])
{
    unsigned long a = 0x811c9dc5UL, b = 0x01000193UL ^ 0x9747b28cUL;
    size_t i;
    for (i = 0U; i < n; i++) {
        a ^= (unsigned char)s[i]; a = (a * 0x01000193UL) & 0xffffffffUL;
        b ^= (unsigned char)s[i]; b = (b * 0x85ebca6bUL) & 0xffffffffUL;
    }
    sprintf(out, "%08lx%08lx", a & 0xffffffffUL, b & 0xffffffffUL);
}

const char *pc_acqr_return_disposition_name(int d)
{
    switch (d) {
    case PC_ACQR_RET_NONE_YET: return "NONE_YET";
    case PC_ACQR_RET_PARTIAL: return "PARTIAL";
    case PC_ACQR_RET_COMPLETE: return "COMPLETE";
    case PC_ACQR_RET_REPAIR_REQUIRED: return "REPAIR_REQUIRED";
    case PC_ACQR_RET_SUPERSEDED: return "SUPERSEDED";
    case PC_ACQR_RET_WITHDRAWN: return "WITHDRAWN";
    case PC_ACQR_RET_LATE: return "LATE";
    case PC_ACQR_RET_HOST_WORK_REQUIRED: return "HOST_WORK_REQUIRED";
    default: return "NONE";
    }
}

const char *pc_acqr_accept_result_name(pc_acqr_accept_result r)
{
    switch (r) {
    case PC_ACQR_ACCEPT_OK: return "OK";
    case PC_ACQR_ACCEPT_EMPTY: return "EMPTY";
    case PC_ACQR_ACCEPT_MALFORMED: return "MALFORMED";
    case PC_ACQR_ACCEPT_CHECKSUM: return "CHECKSUM";
    case PC_ACQR_ACCEPT_KIND_MISMATCH: return "KIND_MISMATCH";
    case PC_ACQR_ACCEPT_SUBJECT_MISMATCH: return "SUBJECT_MISMATCH";
    }
    return "?";
}

static int is_sig(const char *s)
{
    size_t i;
    if (s == NULL || strlen(s) != 64U) return 0;
    for (i = 0U; i < 64U; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

/* The internal-consistency rule shared by encode (refuses to emit) and accept (refuses to take in). */
static int consistent(const pc_acqr_receipt *r)
{
    if (r->kind < PC_ACQR_K_RETURN || r->kind > PC_ACQR_K_CORPUS) return 0;
    if (r->status < PC_ACQR_S_VERIFIED || r->status > PC_ACQR_S_HOST_DEFECT) return 0;
    if (!nonempty(r->receipt_id)) return 0;
    if (!nonempty(r->subject) && !(r->kind == PC_ACQR_K_LICENCE && r->status == PC_ACQR_S_UNAVAILABLE)) return 0;
    if (r->status != PC_ACQR_S_VERIFIED) {
        if (!nonempty(r->detail) || r->disposition != 0 || r->fingerprint[0] != '\0' || r->authority[0] != '\0' || r->successor[0] != '\0') return 0;
        return 1;
    }
    switch (r->kind) {
    case PC_ACQR_K_RETURN:
        if (r->disposition < PC_ACQR_RET_NONE_YET || r->disposition > PC_ACQR_RET_HOST_WORK_REQUIRED) return 0;
        if (r->fingerprint[0] != '\0' || r->authority[0] != '\0' || r->seq != 0U) return 0;
        if (strcmp(r->successor, r->subject) == 0) return 0;
        if (r->successor[0] != '\0' && r->disposition != PC_ACQR_RET_SUPERSEDED) return 0;
        if (r->disposition == PC_ACQR_RET_HOST_WORK_REQUIRED && r->taken != 0U) return 0;
        return 1;
    case PC_ACQR_K_LICENCE:
        if (r->disposition != PC_ACQR_LIC_ACCEPTED && r->disposition != PC_ACQR_LIC_DECLINED) return 0;
        if (!nonempty(r->authority) || r->seq < 1U) return 0;
        if (r->fingerprint[0] != '\0' || r->successor[0] != '\0' || r->taken != 0U || r->missing != 0U) return 0;
        return 1;
    case PC_ACQR_K_CORPUS:
        if (r->disposition != 0 || !is_sig(r->fingerprint)) return 0;
        if (r->authority[0] != '\0' || r->successor[0] != '\0' || r->seq != 0U) return 0;
        return 1;
    default:
        return 0;
    }
}

size_t pc_acqr_encode(const pc_acqr_receipt *r, char *out, size_t cap)
{
    char body[PC_ACQR_ENCODED_MAX];
    char chk[17];
    int n;
    size_t len;
    if (r == NULL || out == NULL || cap == 0U) return 0U;
    out[0] = '\0';
    if (!consistent(r)) return 0U;
    if (has_separator(r->subject) || has_separator(r->receipt_id) || has_separator(r->detail) || has_separator(r->successor) ||
        has_separator(r->fingerprint) || has_separator(r->authority)) return 0U;
    n = sprintf(body, "ACQR1\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%u\t%u\t%u", (int)r->kind, (int)r->status, r->disposition, r->subject,
                r->receipt_id, r->detail, r->successor, r->fingerprint, r->authority, r->taken, r->missing, r->seq);
    if (n <= 0) return 0U;
    len = (size_t)n;
    checksum(body, len, chk);
    if (len + 1U + 16U + 1U > cap) return 0U;
    memcpy(out, body, len);
    out[len] = '\t';
    memcpy(out + len + 1U, chk, 17U);
    return len + 17U;
}

static int parse_uint(const char *s, unsigned int *v)
{
    char *end = NULL;
    unsigned long x;
    if (!nonempty(s)) return 0;
    x = strtoul(s, &end, 10);
    if (end == NULL || *end != '\0' || x > 0x7fffffffUL) return 0;
    *v = (unsigned int)x;
    return 1;
}

pc_acqr_accept_result pc_acqr_accept(const char *encoded, pc_acqr_kind expected_kind, const char *expected_subject, pc_acqr_receipt *out)
{
    char line[PC_ACQR_ENCODED_MAX];
    char *f[PC_ACQR_FIELDS];
    char chk[17];
    pc_acqr_receipt r;
    unsigned int k, st, d;
    size_t n, i, nf = 0U, last_tab = 0U;
    if (encoded == NULL || encoded[0] == '\0') return PC_ACQR_ACCEPT_EMPTY;
    n = strlen(encoded);
    if (n >= sizeof(line)) return PC_ACQR_ACCEPT_MALFORMED;
    memcpy(line, encoded, n + 1U);
    f[nf++] = line;
    for (i = 0U; i < n; i++)
        if (line[i] == '\t') {
            if (nf >= PC_ACQR_FIELDS) return PC_ACQR_ACCEPT_MALFORMED;
            line[i] = '\0';
            f[nf++] = line + i + 1U;
            last_tab = i;
        }
    if (nf != PC_ACQR_FIELDS || strcmp(f[0], "ACQR1") != 0) return PC_ACQR_ACCEPT_MALFORMED;
    checksum(encoded, last_tab, chk);
    if (strcmp(chk, f[PC_ACQR_FIELDS - 1U]) != 0) return PC_ACQR_ACCEPT_CHECKSUM;
    memset(&r, 0, sizeof(r));
    if (!parse_uint(f[1], &k) || !parse_uint(f[2], &st) || !parse_uint(f[3], &d)) return PC_ACQR_ACCEPT_MALFORMED;
    r.kind = (pc_acqr_kind)k; r.status = (pc_acqr_status)st; r.disposition = (int)d;
    if (!copy_field(r.subject, f[4]) || !copy_field(r.receipt_id, f[5]) || !copy_field(r.detail, f[6]) || !copy_field(r.successor, f[7]) ||
        !copy_field(r.fingerprint, f[8]) || !copy_field(r.authority, f[9])) return PC_ACQR_ACCEPT_MALFORMED;
    if (!parse_uint(f[10], &r.taken) || !parse_uint(f[11], &r.missing) || !parse_uint(f[12], &r.seq)) return PC_ACQR_ACCEPT_MALFORMED;
    if (!consistent(&r)) return PC_ACQR_ACCEPT_MALFORMED;
    if (expected_kind != PC_ACQR_K_NONE && r.kind != expected_kind) return PC_ACQR_ACCEPT_KIND_MISMATCH;
    if (expected_subject != NULL && strcmp(r.subject, expected_subject) != 0) return PC_ACQR_ACCEPT_SUBJECT_MISMATCH;
    if (out != NULL) *out = r;
    return PC_ACQR_ACCEPT_OK;
}

/* ----------------------------------------------------------------------------------------------- minting helpers */

static void id_for(const char *prefix, const pc_acqr_receipt *r, char out[PC_ACQR_FIELD_MAX])
{
    char buf[PC_ACQR_ENCODED_MAX], chk[17];
    int n = sprintf(buf, "%d|%d|%d|%s|%s|%s|%s|%s|%u|%u|%u", (int)r->kind, (int)r->status, r->disposition, r->subject, r->detail,
                    r->successor, r->fingerprint, r->authority, r->taken, r->missing, r->seq);
    checksum(buf, (size_t)(n > 0 ? n : 0), chk);
    sprintf(out, "%s-%s", prefix, chk);
}

static pc_acqr_status finish(pc_acqr_receipt *out, const char *prefix, pc_acqr_status st, const char *detail)
{
    out->status = st;
    if (detail != NULL && !copy_field(out->detail, detail)) { out->detail[0] = '\0'; }
    id_for(prefix, out, out->receipt_id);
    return st;
}

static void begin(pc_acqr_receipt *out, pc_acqr_kind kind, const char *subject)
{
    memset(out, 0, sizeof(*out));
    out->kind = kind;
    if (!copy_field(out->subject, subject)) { out->subject[0] = '\0'; }
}

static pc_acqr_status defect(pc_acqr_receipt *out, const char *prefix, const char *code)
{
    out->disposition = 0; out->successor[0] = '\0'; out->fingerprint[0] = '\0'; out->authority[0] = '\0'; out->taken = 0U; out->missing = 0U; out->seq = 0U;
    return finish(out, prefix, PC_ACQR_S_HOST_DEFECT, code);
}

static pc_acqr_status unavailable(pc_acqr_receipt *out, const char *prefix, const char *code)
{
    defect(out, prefix, code);
    return finish(out, prefix, PC_ACQR_S_UNAVAILABLE, code);
}

static int prelude(const pc_acqr_return_facts *f, pc_acqr_receipt *out, pc_acqr_status *result)
{
    begin(out, PC_ACQR_K_RETURN, f != NULL ? f->subject : NULL);
    if (f == NULL || !nonempty(f->subject) || out->subject[0] == '\0') { *result = defect(out, "RR", "RECEIPT_SUBJECT_INVALID"); return 1; }
    if (!f->record_present) { *result = unavailable(out, "RR", "NO_OWNER_RECORD"); return 1; }
    if (!f->record_valid || !nonempty(f->state)) { *result = defect(out, "RR", "OWNER_RECORD_INVALID"); return 1; }
    return 0;
}

static pc_acqr_status verified_return(pc_acqr_receipt *out, int disposition, const pc_acqr_return_facts *f, const char *successor, const char *detail)
{
    out->disposition = disposition;
    out->taken = f->artifacts_taken;
    out->missing = f->paths_missing;
    if (nonempty(successor)) {
        if (strcmp(successor, f->subject) == 0 || !copy_field(out->successor, successor)) return defect(out, "RR", "SUPERSEDED_BY_SELF_OR_UNREPRESENTABLE");
    }
    return finish(out, "RR", PC_ACQR_S_VERIFIED, detail);
}

pc_acqr_status pc_acqr_mint_evidence_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out)
{
    pc_acqr_status res;
    const char *s;
    int outstanding_family;
    if (out == NULL) return PC_ACQR_S_NONE;
    if (prelude(f, out, &res)) return res;
    s = f->state;
    if (strcmp(s, "ABANDONED") == 0) {
        if (nonempty(f->superseded_by)) return verified_return(out, PC_ACQR_RET_SUPERSEDED, f, f->superseded_by, NULL);
        return verified_return(out, PC_ACQR_RET_WITHDRAWN, f, NULL, NULL);
    }
    if (strcmp(s, "READY") == 0) {
        if (f->paths_missing > 0U && !f->missing_paths_verified_optional) return defect(out, "RR", "READY_WITH_PATHS_STILL_MISSING");
        return verified_return(out, PC_ACQR_RET_COMPLETE, f, NULL, NULL);
    }
    outstanding_family = (strcmp(s, "ACQUISITION_PACKET_REQUIRED") == 0 || strcmp(s, "RETURN_OUTSTANDING") == 0 ||
                          strcmp(s, "ACQUISITION_REPAIR_AWAITING_VALIDATION") == 0);
    if (!outstanding_family && strcmp(s, "ACQUISITION_REPAIR_REQUIRED") != 0) return defect(out, "RR", "OWNER_STATE_UNRECOGNISED");
    if (strcmp(s, "ACQUISITION_PACKET_REQUIRED") == 0 && f->artifacts_taken > 0U) return defect(out, "RR", "PACKET_REQUIRED_WITH_RETURNED_ARTIFACTS");
    if (strcmp(s, "ACQUISITION_PACKET_REQUIRED") == 0)
        return verified_return(out, PC_ACQR_RET_HOST_WORK_REQUIRED, f, NULL, NULL);
    /* SO-06 / C30: the dependency is retired only by the owner's own request state (READY / ABANDONED above).  The lifecycle of the
     * local-material need is a breadth-driven fact; it does not retire an outstanding request or release the wait on it. */
    if (strcmp(s, "ACQUISITION_REPAIR_REQUIRED") == 0)
        return verified_return(out, PC_ACQR_RET_REPAIR_REQUIRED, f, NULL,
                               f->contract_integrity_failed ? "CONTRACT_INTEGRITY_FAILED" : NULL);
    return verified_return(out, f->artifacts_taken > 0U ? PC_ACQR_RET_PARTIAL : PC_ACQR_RET_NONE_YET, f, NULL, NULL);
}

pc_acqr_status pc_acqr_mint_user_test_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out)
{
    pc_acqr_status res;
    if (out == NULL) return PC_ACQR_S_NONE;
    if (prelude(f, out, &res)) return res;
    if (strcmp(f->state, "RESULT_RECORDED") == 0) return verified_return(out, PC_ACQR_RET_COMPLETE, f, NULL, NULL);
    if (strcmp(f->state, "WITHDRAWN") == 0)
        return verified_return(out, PC_ACQR_RET_WITHDRAWN, f, NULL, NULL);
    return verified_return(out, PC_ACQR_RET_NONE_YET, f, NULL, NULL);
}

pc_acqr_status pc_acqr_mint_local_access_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out)
{
    pc_acqr_status res;
    if (out == NULL) return PC_ACQR_S_NONE;
    if (prelude(f, out, &res)) return res;
    if (strcmp(f->state, "APPLIED") == 0) return verified_return(out, PC_ACQR_RET_COMPLETE, f, NULL, NULL);
    if (strcmp(f->state, "SUPERSEDED") == 0) return verified_return(out, PC_ACQR_RET_SUPERSEDED, f, f->superseded_by, NULL);
    if (strcmp(f->state, "OUTSTANDING") == 0) return verified_return(out, PC_ACQR_RET_NONE_YET, f, NULL, NULL);
    return defect(out, "RR", "OWNER_STATE_UNRECOGNISED");
}

const char *pc_acqr_return_owner_state(const pc_acqr_receipt *r)
{
    if (r == NULL || r->kind != PC_ACQR_K_RETURN || r->status != PC_ACQR_S_VERIFIED) return "";
    switch (r->disposition) {
    case PC_ACQR_RET_NONE_YET:
    case PC_ACQR_RET_PARTIAL: return "OUTSTANDING";
    case PC_ACQR_RET_HOST_WORK_REQUIRED: return "HOST_WORK_REQUIRED";
    case PC_ACQR_RET_COMPLETE:
    case PC_ACQR_RET_REPAIR_REQUIRED:
    case PC_ACQR_RET_LATE: return "RETURNED";
    case PC_ACQR_RET_SUPERSEDED:
    case PC_ACQR_RET_WITHDRAWN: return "RETIRED";
    default: return "";
    }
}

/* ----------------------------------------------------------------------------------------------- LICENCE */

pc_acqr_status pc_acqr_mint_licence(const char *subject, pc_acqr_licence_decision decision, const char *authority, unsigned int seq,
                                    pc_acqr_receipt *out)
{
    if (out == NULL) return PC_ACQR_S_NONE;
    begin(out, PC_ACQR_K_LICENCE, subject);
    if (!nonempty(subject) || out->subject[0] == '\0' || (decision != PC_ACQR_LIC_ACCEPTED && decision != PC_ACQR_LIC_DECLINED) ||
        !nonempty(authority) || !copy_field(out->authority, authority) || seq < 1U) {
        out->authority[0] = '\0';
        return defect(out, "LIC", "BAD_LICENCE_INPUT");
    }
    out->disposition = (int)decision;
    out->seq = seq;
    {   /* the identity carries the sequence: a later decision on the same subject never shares an id with an earlier one */
        char buf[PC_ACQR_ENCODED_MAX], chk[17];
        int n = sprintf(buf, "%s|%d|%s|%u", out->subject, out->disposition, out->authority, seq);
        checksum(buf, (size_t)(n > 0 ? n : 0), chk);
        out->status = PC_ACQR_S_VERIFIED;
        sprintf(out->receipt_id, "LIC-%u-%s", seq, chk);
    }
    return PC_ACQR_S_VERIFIED;
}

pc_acqr_status pc_acqr_mint_licence_unavailable(const char *subject, pc_acqr_receipt *out)
{
    if (out == NULL) return PC_ACQR_S_NONE;
    begin(out, PC_ACQR_K_LICENCE, nonempty(subject) ? subject : "");
    return unavailable(out, "LIC", "LICENCE_NOT_ASKED");
}

pc_acqr_status pc_acqr_licence_log_latest(const char *log_text, const char *subject, pc_acqr_receipt *out, unsigned int *next_seq)
{
    const char *p = log_text;
    pc_acqr_receipt rec, latest;
    unsigned int expect = 1U;
    int have = 0;
    if (out == NULL) return PC_ACQR_S_NONE;
    if (next_seq != NULL) *next_seq = 1U;
    if (p != NULL) {
        while (*p != '\0') {
            char line[PC_ACQR_ENCODED_MAX];
            const char *nl = strchr(p, '\n');
            size_t n = (nl != NULL ? (size_t)(nl - p) : strlen(p));
            if (n == 0U || n >= sizeof(line)) goto corrupt;
            memcpy(line, p, n); line[n] = '\0';
            if (pc_acqr_accept(line, PC_ACQR_K_LICENCE, NULL, &rec) != PC_ACQR_ACCEPT_OK) goto corrupt;
            if (rec.status != PC_ACQR_S_VERIFIED || rec.seq != expect) goto corrupt;   /* a gap, a repeat or a non-decision line */
            expect++;
            if (!nonempty(subject) || strcmp(rec.subject, subject) == 0) { latest = rec; have = 1; }
            p += n;
            if (*p == '\n') p++;
        }
    }
    if (next_seq != NULL) *next_seq = expect;
    if (!have) { return pc_acqr_mint_licence_unavailable(subject, out); }
    *out = latest;
    return PC_ACQR_S_VERIFIED;
corrupt:
    begin(out, PC_ACQR_K_LICENCE, nonempty(subject) ? subject : "log");
    if (out->subject[0] == '\0') copy_field(out->subject, "log");
    return defect(out, "LIC", "LICENCE_LOG_CORRUPT");
}

/* ----------------------------------------------------------------------------------------------- CORPUS */
