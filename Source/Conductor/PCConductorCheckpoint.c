/*
 * PCConductorCheckpoint.c -- see PCConductorCheckpoint.h.  C89 (GCC 4.0).
 */
#include "PCConductorCheckpoint.h"
#include "PCConductorPaging.h"
#include "PCConductorRefs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *pc_ckpt_status_name(pc_ckpt_status s)
{
    switch (s) {
    case PC_CKPT_OK: return "OK";
    case PC_CKPT_E_ARG: return "E_ARG";
    case PC_CKPT_E_TOO_SMALL: return "E_TOO_SMALL";
    case PC_CKPT_E_INVALID: return "E_INVALID";
    case PC_CKPT_E_VERSION: return "E_VERSION";
    case PC_CKPT_E_MALFORMED: return "E_MALFORMED";
    case PC_CKPT_E_CHECKSUM: return "E_CHECKSUM";
    case PC_CKPT_E_TRUNCATED: return "E_TRUNCATED";
    case PC_CKPT_E_IO: return "E_IO";
    case PC_CKPT_E_MISSING: return "E_MISSING";
    }
    return "?";
}

static int sha_ok(const char *s)
{
    size_t i;
    if (s[0] == '\0') return 1;
    if (strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}
static int ref_ok(const char *s) { return pc_refs_valid_token(s, PC_CKPT_REF_MAX); }
static int ref_or_none(const char *s) { return s[0] == '\0' || ref_ok(s); }
static int digref_ok(const pc_ckpt_digested_ref *d, int required)
{
    if (d->ref[0] == '\0') return !required && d->sha256[0] == '\0';
    return ref_ok(d->ref) && sha_ok(d->sha256);
}

/* growable bounded output */
typedef struct { char *p; size_t cap, len, need; } wbuf;
static void wput(wbuf *w, const char *s)
{
    size_t n = strlen(s);
    if (w->p != NULL && w->len + n + 1 <= w->cap) memcpy(w->p + w->len, s, n + 1);
    w->len += n;
}
static const char *dash(const char *s) { return s[0] ? s : "-"; }
static const char *source_name(pc_ckpt_source_state s)
{
    if (s==PC_CKPT_SOURCE_VERIFIED) return "VERIFIED";
    if (s==PC_CKPT_SOURCE_UNAVAILABLE) return "UNAVAILABLE";
    if (s==PC_CKPT_SOURCE_PARTIAL) return "PARTIAL";
    if (s==PC_CKPT_SOURCE_PRESENT) return "PRESENT";
    return "UNKNOWN";
}
static int source_parse(const char *s, pc_ckpt_source_state *out)
{
    if (!strcmp(s,"UNKNOWN")) *out=PC_CKPT_SOURCE_UNKNOWN;
    else if (!strcmp(s,"VERIFIED")) *out=PC_CKPT_SOURCE_VERIFIED;
    else if (!strcmp(s,"UNAVAILABLE")) *out=PC_CKPT_SOURCE_UNAVAILABLE;
    else if (!strcmp(s,"PARTIAL")) *out=PC_CKPT_SOURCE_PARTIAL;
    else if (!strcmp(s,"PRESENT")) *out=PC_CKPT_SOURCE_PRESENT;
    else return 0;
    return 1;
}

pc_ckpt_status pc_ckpt_serialize(const pc_ckpt_payload *p, char *out, size_t cap, size_t *needed)
{
    wbuf w;
    char line[PC_CKPT_REF_MAX * 2 + 200];
    unsigned int i;
    char crcline[32];
    if (needed != NULL) *needed = 0;
    if (p == NULL || (out == NULL && cap > 0)) return PC_CKPT_E_ARG;
    if (!pc_refs_valid_token(p->investigation_id, PC_CKPT_ID_MAX) || !digref_ok(&p->commission, 1) || p->commission.ref[0] == '\0' ||
        !ref_ok(p->accounting_ref) || !digref_ok(&p->brief, 0) || !ref_or_none(p->refs_handle) || !ref_or_none(p->repetition_ref) ||
        !ref_or_none(p->intervention_ref) || p->n_revisions > PC_CKPT_MAX_REVISIONS || p->n_retrieval > PC_CKPT_MAX_RETRIEVAL ||
        p->n_sci > PC_CKPT_MAX_SCI || p->n_unassimilated > PC_CKPT_MAX_UNASSIMILATED ||
        (p->revision_total_known != 0 && p->revision_total_known != 1) || (p->revision_total_known && p->revision_total < p->n_revisions) ||
        (p->hypothesis_revision_total_known != 0 && p->hypothesis_revision_total_known != 1) ||
        (p->hypothesis_revision_total_known && p->hypothesis_revision_total < p->n_sci) ||
        p->brief_source<PC_CKPT_SOURCE_UNKNOWN || p->brief_source>PC_CKPT_SOURCE_PRESENT ||
        p->refs_source<PC_CKPT_SOURCE_UNKNOWN || p->refs_source>PC_CKPT_SOURCE_PARTIAL ||
        (p->brief_source!=PC_CKPT_SOURCE_UNKNOWN && p->brief_source!=PC_CKPT_SOURCE_UNAVAILABLE && p->brief_source!=PC_CKPT_SOURCE_PRESENT) ||
        (p->brief_source==PC_CKPT_SOURCE_PRESENT && (!p->brief.ref[0] || !p->brief.sha256[0]))) return PC_CKPT_E_INVALID;
    for (i = 0; i < p->n_revisions; i++) if (!ref_ok(p->revisions[i])) return PC_CKPT_E_INVALID;
    for (i = 0; i < p->n_retrieval; i++) if (!ref_ok(p->retrieval[i])) return PC_CKPT_E_INVALID;
    for (i = 0; i < p->n_sci; i++) if (!ref_ok(p->sci[i])) return PC_CKPT_E_INVALID;
    for (i = 0; i < p->n_unassimilated; i++) if (!digref_ok(&p->unassimilated[i], 1)) return PC_CKPT_E_INVALID;
    w.p = out; w.cap = cap; w.len = 0; w.need = 0;
    sprintf(line, "PCK%d\n", PC_CKPT_VERSION); wput(&w, line);
    sprintf(line, "inv %s\n", p->investigation_id); wput(&w, line);
    sprintf(line, "decisions %lu\n", p->decision_count); wput(&w, line);
    sprintf(line, "turn %lu\n", p->committed_turn); wput(&w, line);
    sprintf(line, "commission %s %s\n", p->commission.ref, dash(p->commission.sha256)); wput(&w, line);
    for (i = 0; i < p->n_revisions; i++) { sprintf(line, "revision %s\n", p->revisions[i]); wput(&w, line); }
    if (p->revision_total_known) sprintf(line, "revision_total %lu\n", p->revision_total);
    else strcpy(line, "revision_total -\n");
    wput(&w, line);
    sprintf(line, "brief %s %s\n", dash(p->brief.ref), dash(p->brief.sha256)); wput(&w, line);
    sprintf(line,"brief_source %s\n",source_name(p->brief_source));wput(&w,line);
    for (i = 0; i < p->n_retrieval; i++) { sprintf(line, "retrieval %s\n", p->retrieval[i]); wput(&w, line); }
    for (i = 0; i < p->n_sci; i++) { sprintf(line, "sci %s\n", p->sci[i]); wput(&w, line); }
    if (p->hypothesis_revision_total_known) sprintf(line, "hypothesis_revision_total %lu\n", p->hypothesis_revision_total);
    else strcpy(line, "hypothesis_revision_total -\n");
    wput(&w,line);
    sprintf(line, "refs %lu %lu %lu %lu %lu %s\n", p->refs_processed_seq, p->open_questions, p->open_requirements, p->open_dependencies,
            p->open_contradictions, dash(p->refs_handle)); wput(&w, line);
    sprintf(line,"refs_source %s\n",source_name(p->refs_source));wput(&w,line);
    for (i = 0; i < p->n_unassimilated; i++) { sprintf(line, "unassimilated %s %s\n", p->unassimilated[i].ref, dash(p->unassimilated[i].sha256)); wput(&w, line); }
    sprintf(line, "repetition %s\n", dash(p->repetition_ref)); wput(&w, line);
    sprintf(line, "intervention %s\n", dash(p->intervention_ref)); wput(&w, line);
    sprintf(line, "accounting %s\n", p->accounting_ref); wput(&w, line);
    if (w.p != NULL && w.len + 1 <= w.cap) sprintf(crcline, "crc %08lx\n", pc_crc32(0, w.p, w.len) & 0xFFFFFFFFUL);
    else strcpy(crcline, "crc 00000000\n");
    wput(&w, crcline);
    wput(&w, "end\n");
    if (needed != NULL) *needed = w.len + 1;
    if (w.len + 1 > PC_CKPT_MAX_BYTES) { if (out != NULL && cap > 0) out[0] = '\0'; return PC_CKPT_E_INVALID; }
    if (w.len + 1 > cap) { if (out != NULL && cap > 0) out[0] = '\0'; return PC_CKPT_E_TOO_SMALL; }
    return PC_CKPT_OK;
}

/* ------------------------------------------------------------------------------------------------------------ parser */

typedef struct { const char *p; size_t left; } rd;
/* next line without its '\n'; copies into line (cap); returns 1 ok, 0 at end of data, -1 line too long, -2 no newline (truncated) */
static int next_line(rd *r, char *line, size_t cap, size_t *start_off_len)
{
    size_t i;
    (void)start_off_len;
    if (r->left == 0) return 0;
    for (i = 0; i < r->left; i++) if (r->p[i] == '\n') break;
    if (i == r->left) return -2;
    if (memchr(r->p, 0, i) != NULL) return -1;       /* an embedded NUL would hide content from the C-string parser */
    if (i + 1 > cap) return -1;
    memcpy(line, r->p, i); line[i] = '\0';
    r->p += i + 1; r->left -= i + 1;
    return 1;
}

static int words(char *line, char **w, int max)
{
    int n = 0;
    char *s = line;
    while (1) {
        if (n >= max) return -1;
        w[n++] = s;
        s = strchr(s, ' ');
        if (s == NULL) break;
        *s++ = '\0';
        if (*s == '\0') return -1;           /* empty trailing word */
    }
    return n;
}

static int pul(const char *s, unsigned long *out)
{
    unsigned long v = 0;
    size_t n = strlen(s);
    if (n == 0 || n > 10 || (n > 1 && s[0] == '0')) return 0;
    for (; *s; s++) {
        unsigned long digit;
        if (*s < '0' || *s > '9') return 0;
        digit = (unsigned long)(*s - '0');
        if (digit > 0xFFFFFFFFUL || v > (0xFFFFFFFFUL - digit) / 10UL) return 0;
        v = v * 10UL + digit;
    }
    *out = v;
    return 1;
}

static int undash(const char *s, char *dst, size_t cap, int isref)
{
    if (strcmp(s, "-") == 0) { dst[0] = '\0'; return 1; }
    if (isref ? !pc_refs_valid_token(s, cap) : !sha_ok(s)) return 0;
    strcpy(dst, s);
    return 1;
}

pc_ckpt_status pc_ckpt_parse(const char *buf, size_t len, pc_ckpt_payload *out)
{
    pc_ckpt_payload *p;
    rd r;
    char line[PC_CKPT_REF_MAX * 2 + 300], *w[8];
    int st, nw;
    size_t body_len;
    unsigned long v, want_crc = 0, got_crc;
    pc_ckpt_status fail = PC_CKPT_E_MALFORMED;
    size_t i;
    if (out != NULL) memset(out, 0, sizeof(*out));
    if (buf == NULL || out == NULL) return PC_CKPT_E_ARG;
    if (len == 0) return PC_CKPT_E_TRUNCATED;
    if (len > PC_CKPT_MAX_BYTES) return PC_CKPT_E_MALFORMED;
    p = (pc_ckpt_payload *)calloc(1, sizeof(*p));
    if (p == NULL) return PC_CKPT_E_IO;
    r.p = buf; r.left = len;
#define NEXT(expect_end) do { st = next_line(&r, line, sizeof(line), NULL); if (st == -2 || (st == 0 && (expect_end))) { fail = PC_CKPT_E_TRUNCATED; goto bad; } if (st != 1) goto bad; } while (0)
    NEXT(1);
    if (strncmp(line, "PCK", 3) == 0 && strcmp(line, "PCK2") != 0) {
        for (i = 3; line[i]; i++) if (line[i] < '0' || line[i] > '9') goto bad;
        if (i > 3) { fail = PC_CKPT_E_VERSION; goto bad; }
    }
    if (strcmp(line, "PCK2") != 0) goto bad;
    NEXT(1); nw = words(line, w, 8); if (nw != 2 || strcmp(w[0], "inv") != 0 || !pc_refs_valid_token(w[1], PC_CKPT_ID_MAX)) goto bad; strcpy(p->investigation_id, w[1]);
    NEXT(1); nw = words(line, w, 8); if (nw != 2 || strcmp(w[0], "decisions") != 0 || !pul(w[1], &p->decision_count)) goto bad;
    NEXT(1); nw = words(line, w, 8); if (nw != 2 || strcmp(w[0], "turn") != 0 || !pul(w[1], &p->committed_turn)) goto bad;
    NEXT(1); nw = words(line, w, 8);
    if (nw != 3 || strcmp(w[0], "commission") != 0 || strcmp(w[1], "-") == 0 || !undash(w[1], p->commission.ref, PC_CKPT_REF_MAX, 1) || !undash(w[2], p->commission.sha256, PC_CKPT_SHA_MAX, 0)) goto bad;
    /* revisions: zero or more, then the brief line */
    while (1) {
        NEXT(1); nw = words(line, w, 8);
        if (nw >= 1 && strcmp(w[0], "revision") == 0) {
            if (nw != 2 || p->n_revisions >= PC_CKPT_MAX_REVISIONS || !pc_refs_valid_token(w[1], PC_CKPT_REF_MAX)) goto bad;
            strcpy(p->revisions[p->n_revisions++], w[1]);
        } else break;
    }
    {
        if (nw!=2 || strcmp(w[0],"revision_total")!=0) goto bad;
        if (strcmp(w[1],"-")!=0) { if (!pul(w[1],&p->revision_total) || p->revision_total < p->n_revisions) goto bad; p->revision_total_known=1; }
        NEXT(1); nw=words(line,w,8);
    }
    if (nw != 3 || strcmp(w[0], "brief") != 0 || !undash(w[1], p->brief.ref, PC_CKPT_REF_MAX, 1) || !undash(w[2], p->brief.sha256, PC_CKPT_SHA_MAX, 0)) goto bad;
    if ((p->brief.ref[0] == '\0') != (p->brief.sha256[0] == '\0' && p->brief.ref[0] == '\0')) goto bad;
    {
        NEXT(1);nw=words(line,w,8);
        if (nw!=2 || strcmp(w[0],"brief_source")!=0 || !source_parse(w[1],&p->brief_source) ||
            (p->brief_source!=PC_CKPT_SOURCE_UNKNOWN && p->brief_source!=PC_CKPT_SOURCE_UNAVAILABLE && p->brief_source!=PC_CKPT_SOURCE_PRESENT) ||
            (p->brief_source==PC_CKPT_SOURCE_PRESENT && (!p->brief.ref[0] || !p->brief.sha256[0]))) goto bad;
    }
    while (1) {
        NEXT(1); nw = words(line, w, 8);
        if (nw >= 1 && strcmp(w[0], "retrieval") == 0) {
            if (nw != 2 || p->n_retrieval >= PC_CKPT_MAX_RETRIEVAL || !pc_refs_valid_token(w[1], PC_CKPT_REF_MAX)) goto bad;
            strcpy(p->retrieval[p->n_retrieval++], w[1]);
        } else break;
    }
    while (nw >= 1 && strcmp(w[0], "sci") == 0) {
        if (nw != 2 || p->n_sci >= PC_CKPT_MAX_SCI || !pc_refs_valid_token(w[1], PC_CKPT_REF_MAX)) goto bad;
        strcpy(p->sci[p->n_sci++], w[1]);
        NEXT(1); nw = words(line, w, 8);
    }
    {
        if (nw!=2 || strcmp(w[0],"hypothesis_revision_total")!=0) goto bad;
        if (strcmp(w[1],"-")!=0) { if (!pul(w[1],&p->hypothesis_revision_total) || p->hypothesis_revision_total < p->n_sci) goto bad; p->hypothesis_revision_total_known=1; }
        NEXT(1); nw=words(line,w,8);
    }
    if (nw != 7 || strcmp(w[0], "refs") != 0 || !pul(w[1], &p->refs_processed_seq) || !pul(w[2], &p->open_questions) || !pul(w[3], &p->open_requirements) ||
        !pul(w[4], &p->open_dependencies) || !pul(w[5], &p->open_contradictions) || !undash(w[6], p->refs_handle, PC_CKPT_REF_MAX, 1)) goto bad;
    { NEXT(1);nw=words(line,w,8);if (nw!=2 || strcmp(w[0],"refs_source")!=0 || !source_parse(w[1],&p->refs_source) || p->refs_source==PC_CKPT_SOURCE_PRESENT) goto bad; }
    while (1) {
        NEXT(1); nw = words(line, w, 8);
        if (nw >= 1 && strcmp(w[0], "unassimilated") == 0) {
            if (nw != 3 || p->n_unassimilated >= PC_CKPT_MAX_UNASSIMILATED || strcmp(w[1], "-") == 0 ||
                !undash(w[1], p->unassimilated[p->n_unassimilated].ref, PC_CKPT_REF_MAX, 1) || !undash(w[2], p->unassimilated[p->n_unassimilated].sha256, PC_CKPT_SHA_MAX, 0)) goto bad;
            p->n_unassimilated++;
        } else break;
    }
    if (nw != 2 || strcmp(w[0], "repetition") != 0 || !undash(w[1], p->repetition_ref, PC_CKPT_REF_MAX, 1)) goto bad;
    NEXT(1); nw = words(line, w, 8); if (nw != 2 || strcmp(w[0], "intervention") != 0 || !undash(w[1], p->intervention_ref, PC_CKPT_REF_MAX, 1)) goto bad;
    NEXT(1); nw = words(line, w, 8); if (nw != 2 || strcmp(w[0], "accounting") != 0 || strcmp(w[1], "-") == 0 || !undash(w[1], p->accounting_ref, PC_CKPT_REF_MAX, 1)) goto bad;
    body_len = (size_t)(r.p - buf);
    NEXT(1); nw = words(line, w, 8);
    if (nw != 2 || strcmp(w[0], "crc") != 0 || strlen(w[1]) != 8) goto bad;
    for (i = 0; i < 8; i++) {
        char c = w[1][i];
        unsigned long d;
        if (c >= '0' && c <= '9') d = (unsigned long)(c - '0'); else if (c >= 'a' && c <= 'f') d = (unsigned long)(c - 'a' + 10); else goto bad;
        want_crc = (want_crc << 4) | d;
    }
    NEXT(1); if (strcmp(line, "end") != 0) goto bad;
    if (r.left != 0) goto bad;                                   /* nothing after the completeness marker */
    got_crc = pc_crc32(0, buf, body_len) & 0xFFFFFFFFUL;
    if (got_crc != want_crc) { fail = PC_CKPT_E_CHECKSUM; goto bad; }
    (void)v;
    memcpy(out, p, sizeof(*out));
    free(p);
    return PC_CKPT_OK;
bad:
    free(p);
    memset(out, 0, sizeof(*out));
    return fail;
#undef NEXT
}


pc_ckpt_status pc_ckpt_read_file(const char *path, pc_ckpt_payload *p)
{
    char *buf;
    size_t len;
    int rc;
    pc_ckpt_status st;
    if (path == NULL || p == NULL) return PC_CKPT_E_ARG;
    memset(p, 0, sizeof(*p));
    rc = pc_fs_read_bounded(path, PC_CKPT_MAX_BYTES, &buf, &len);
    if (rc == 1) return PC_CKPT_E_MISSING;
    if (rc == 2) return PC_CKPT_E_MALFORMED;
    if (rc != 0) return PC_CKPT_E_IO;
    st = pc_ckpt_parse(buf, len, p);
    free(buf);
    return st;
}
