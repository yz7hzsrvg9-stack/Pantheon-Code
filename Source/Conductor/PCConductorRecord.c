/*
 * PCConductorRecord.c -- durable, strict read/write of the investigation record.  See PCConductorCore.h.
 */
#include "PCConductorCore.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ------------------------------------------------------------ durable file helpers ------------------------------------ */

static int pc_flush_fd(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;   /* Mac OS X: fsync alone does not reach the platter */
#endif
    return fsync(fd);
}

static int pc_flush_parent(const char *path)
{
    char dir[PC_COND_TEXT_MAX];
    const char *slash = strrchr(path, '/');
    int fd, rc;
    if (slash == NULL) strcpy(dir, ".");
    else if (slash == path) strcpy(dir, "/");
    else {
        size_t n = (size_t)(slash - path);
        if (n >= sizeof(dir)) return -1;
        memcpy(dir, path, n);
        dir[n] = '\0';
    }
    fd = open(dir, O_RDONLY);
    if (fd < 0) return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

static int pc_write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t w = write(fd, buf, len);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        buf += w;
        len -= (size_t)w;
    }
    return 0;
}

/* ------------------------------------------------------------ text buffer --------------------------------------------- */

typedef struct { char *p; size_t len, cap; int failed; } pc_buf;

static void pc_buf_put(pc_buf *b, const char *s, size_t n)
{
    if (b->failed) return;
    if (b->len + n + 1 > b->cap) {
        size_t cap = (b->cap ? b->cap * 2 : 4096);
        char *np;
        while (cap < b->len + n + 1) cap *= 2;
        np = (char *)realloc(b->p, cap);
        if (np == NULL) { b->failed = 1; return; }
        b->p = np;
        b->cap = cap;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void pc_buf_str(pc_buf *b, const char *s) { pc_buf_put(b, s, strlen(s)); }

static void pc_buf_escaped(pc_buf *b, const char *s)
{
    for (; *s; s++) {
        if (*s == '\\') pc_buf_put(b, "\\\\", 2);
        else if (*s == '\n') pc_buf_put(b, "\\n", 2);
        else if (*s == '\r') pc_buf_put(b, "\\r", 2);
        else pc_buf_put(b, s, 1);
    }
}

static void pc_kv_str(pc_buf *b, const char *key, const char *value)
{
    pc_buf_str(b, key);
    pc_buf_put(b, "=", 1);
    pc_buf_escaped(b, value);
    pc_buf_put(b, "\n", 1);
}

static void pc_kv_ul(pc_buf *b, const char *key, unsigned long v)
{
    char num[32];
    sprintf(num, "%lu", v);
    pc_kv_str(b, key, num);
}

/* ------------------------------------------------------------ write --------------------------------------------------- */

static const char *pc_stage_name(pc_cond_wait_stage s)
{
    return s == PC_STAGE_PREPARING ? "PREPARING" : (s == PC_STAGE_ISSUED ? "ISSUED" : "NONE");
}

/* Fields of one supervision line are joined with the unit separator 0x1f; all stored text is already single-line
 * (control characters were replaced when it entered the supervisor), so the encoding is unambiguous. */
#define PC_FS "\x1f"

static void pc_sup_put_hash(pc_buf *b, pc_sup_hash h)
{
    char t[32];
    sprintf(t, "%u" PC_FS "%u", h.hi, h.lo);
    pc_buf_str(b, t);
}

static void pc_sup_put_u(pc_buf *b, unsigned int v)
{
    char t[16];
    sprintf(t, "%u", v);
    pc_buf_str(b, t);
}

static void pc_sup_serialize(pc_buf *b, const pc_sup *s)
{
    unsigned int i, k;
    pc_buf line = { NULL, 0, 0, 0 };
    char key[24];
#define SEP pc_buf_str(&line, PC_FS)
#define NUM(v) pc_sup_put_u(&line, (v))
#define FLUSH(k) do { if (line.failed) b->failed = 1; if (line.p != NULL) pc_kv_str(b, (k), line.p); free(line.p); line.p = NULL; line.len = 0; line.cap = 0; } while (0)
#define START() do { free(line.p); line.p = NULL; line.len = 0; line.cap = 0; pc_buf_str(&line, ""); } while (0)
    pc_kv_ul(b, "sup_total", s->total);
    START(); for (i = 0; i < 4; i++) { if (i) SEP; NUM(s->nondecisions[i]); } FLUSH("sup_nd");
    START(); NUM(s->checkpoint_pending); SEP; NUM(s->checkpoints_taken); SEP; NUM(s->checkpoints_missed); SEP; NUM(s->last_checkpoint); SEP;
    pc_buf_str(&line, s->checkpoint_ref); FLUSH("sup_ckpt");
    START(); NUM(s->broad_age); SEP; NUM(s->broad_unknown); SEP; NUM(s->broad_execution); FLUSH("sup_broad");
    pc_kv_ul(b, "sup_enf", s->enforce_from);
    START(); NUM(s->next_episode); SEP; NUM(s->next_notice); SEP; NUM(s->audit_seq); FLUSH("sup_ids");
    START(); for (i = 0; i < 6; i++) { if (i) SEP; NUM(s->event_count[i]); } FLUSH("sup_evc");
    START(); NUM(s->overflow); SEP; NUM(s->resumes); SEP; NUM(s->audit_total); FLUSH("sup_misc");
    pc_kv_ul(b, "sup_ring_n", s->ring_n);
    pc_kv_ul(b, "sup_ep_n", s->ep_n);
    pc_kv_ul(b, "sup_au_n", s->audit_n);
    START(); NUM(s->notice_id); SEP; NUM(s->notice_n);
    for (i = 0; i < s->notice_n; i++) { SEP; NUM(s->notice[i].episode); SEP; NUM(s->notice[i].phase); }
    FLUSH("sup_notice");
    START(); NUM(s->pause_pending); SEP; NUM(s->pause_fast ? 1U : 0U); SEP; pc_buf_str(&line, s->pause_text); FLUSH("sup_pause");
    for (i = 0; i < s->ring_n; i++) {
        const pc_sup_ring_entry *e = &s->ring[i];
        START(); NUM(e->seq); SEP; pc_sup_put_hash(&line, e->op); SEP; pc_sup_put_hash(&line, e->result); SEP;
        pc_sup_put_hash(&line, e->precond); SEP; pc_sup_put_hash(&line, e->fail); SEP; NUM(e->flags); SEP; pc_sup_put_hash(&line, e->fail_owner);
        sprintf(key, "sup_r%u", i); FLUSH(key);
    }
    for (i = 0; i < s->ep_n; i++) {
        const pc_sup_episode *e = &s->ep[i];
        START();
        NUM(e->id); SEP; NUM(e->linked_from); SEP; NUM((unsigned int)e->kind); SEP; NUM((unsigned int)e->state); SEP; NUM((unsigned int)e->phase); SEP;
        NUM((unsigned int)e->history_phase); SEP; NUM((unsigned int)e->established); SEP; NUM((unsigned int)e->advisory_only); SEP;
        NUM((unsigned int)e->pause_capable); SEP; NUM((unsigned int)e->commit_kind); SEP; NUM((unsigned int)e->final_named); SEP;
        pc_buf_str(&line, e->key); SEP; pc_buf_str(&line, e->text); SEP; pc_buf_str(&line, e->condition); SEP; pc_buf_str(&line, e->recovery); SEP;
        pc_buf_str(&line, e->resp_words); SEP; NUM(e->opened_at); SEP; NUM(e->age); SEP; NUM(e->recurrences); SEP; NUM(e->rec_since_final); SEP;
        NUM(e->pending_phase);
        for (k = 0; k < 5; k++) { SEP; NUM(e->delivered_at[k]); }
        SEP; NUM(e->explanations); SEP; NUM(e->engagements); SEP; NUM(e->repeat_promises); SEP; NUM(e->resumed); SEP; NUM(e->obstruct); SEP;
        NUM(e->period); SEP; NUM((unsigned int)e->responded); SEP; NUM((unsigned int)e->uncertain); SEP; NUM((unsigned int)e->flagged); SEP;
        NUM((unsigned int)e->advisory_noted); SEP; NUM((unsigned int)e->review_noted); SEP; pc_sup_put_hash(&line, e->fp); SEP; pc_sup_put_hash(&line, e->failure_owner);
        sprintf(key, "sup_ep%u", i); FLUSH(key);
    }
    for (i = 0; i < s->audit_n; i++) {
        const pc_sup_audit_entry *e = &s->audit[i];
        START(); NUM(e->seq); SEP; NUM(e->decision); SEP; NUM((unsigned int)e->kind); SEP; NUM(e->episode); SEP; NUM(e->a); SEP; NUM(e->b); SEP;
        pc_buf_str(&line, e->text);
        sprintf(key, "sup_au%u", i); FLUSH(key);
    }
    free(line.p);
    if (line.failed) b->failed = 1;
#undef SEP
#undef NUM
#undef FLUSH
#undef START
}

/* The exact canonical record bytes are shared by native callers and portable tests.
 * Native conductor publication belongs to PCLineageOwner, not to an unfenced
 * POSIX rename after a one-time lease check.  The caller owns *out on success. */
pc_cond_io pc_cond_record_serialize(const pc_cond_record *r, char **out, size_t *len)
{
    pc_buf b = { NULL, 0, 0, 0 };
    if (r == NULL || out == NULL || len == NULL) return PC_IO_WRITE_FAILED;
    *out = NULL; *len = 0U;
    pc_kv_ul(&b, "version", (unsigned long)PC_COND_RECORD_VERSION);
    pc_kv_str(&b, "investigation_id", r->investigation_id);
    pc_kv_str(&b, "objective", r->objective);
    pc_kv_str(&b, "workspace", r->workspace);
    pc_kv_ul(&b, "permissions", r->permissions);
    pc_kv_str(&b, "state", pc_cond_state_name(r->state) ? pc_cond_state_name(r->state) : "?");
    pc_kv_str(&b, "wait_kind", pc_cond_wait_name(r->wait_kind) ? pc_cond_wait_name(r->wait_kind) : "?");
    pc_kv_str(&b, "wait_stage", pc_stage_name(r->wait_stage));
    pc_kv_str(&b, "wait_id", r->wait_id);
    pc_kv_str(&b, "wait_detail", r->wait_detail);
    pc_kv_str(&b, "pause_reason", pc_cond_pause_name(r->pause_reason) ? pc_cond_pause_name(r->pause_reason) : "?");
    pc_kv_str(&b, "pause_detail", r->pause_detail);
    pc_kv_str(&b, "end_reason", pc_cond_end_name(r->end_reason) ? pc_cond_end_name(r->end_reason) : "?");
    pc_kv_str(&b, "note_for_model", "");   /* obsolete v3 key, retained for older readers */
    if (r->end_receipt[0] != '\0') pc_kv_str(&b, "end_receipt", r->end_receipt);   /* optional key: absent when empty (older version 3 records stay readable) */
    if (r->last_reentry_uin != 0U) pc_kv_ul(&b, "last_reentry_uin", r->last_reentry_uin);
    pc_kv_ul(&b, "generation", r->generation);
    pc_kv_ul(&b, "limit_turns", r->limit_turns);
    pc_kv_ul(&b, "turns_used", r->turns_used);
    pc_sup_serialize(&b, &r->sup);
    pc_kv_str(&b, "end", "1");   /* completeness marker: a file without it was cut short */
    if (b.failed) { free(b.p); return PC_IO_WRITE_FAILED; }
    *out = b.p;
    *len = b.len;
    return PC_IO_OK;
}

/* Portable standalone record I/O still uses the same canonical encoder. */
pc_cond_io pc_cond_record_write(const char *path, const pc_cond_record *r)
{
    char tmp[PC_COND_TEXT_MAX + 8];
    char *data = NULL;
    size_t len = 0U;
    int fd;
    if (path == NULL || r == NULL || strlen(path) + 5 > PC_COND_TEXT_MAX) return PC_IO_WRITE_FAILED;
    if (pc_cond_record_serialize(r, &data, &len) != PC_IO_OK) return PC_IO_WRITE_FAILED;
    strcpy(tmp, path);
    strcat(tmp, ".tmp");
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { free(data); return PC_IO_WRITE_FAILED; }
    if (pc_write_all(fd, data, len) != 0 || pc_flush_fd(fd) != 0) {
        close(fd); unlink(tmp); free(data); return PC_IO_WRITE_FAILED;
    }
    free(data);
    if (close(fd) != 0) { unlink(tmp); return PC_IO_WRITE_FAILED; }
    if (rename(tmp, path) != 0) { unlink(tmp); return PC_IO_WRITE_FAILED; }
    if (pc_flush_parent(path) != 0) return PC_IO_WRITE_FAILED;
    return PC_IO_OK;
}

/* ------------------------------------------------------------ read ---------------------------------------------------- */

static int pc_unescape(const char *s, char *out, size_t cap)
{
    size_t n = 0;
    for (; *s; s++) {
        char c = *s;
        if (c == '\\') {
            s++;
            if (*s == '\\') c = '\\';
            else if (*s == 'n') c = '\n';
            else if (*s == 'r') c = '\r';
            else return -1;
        }
        if (n + 1 >= cap) return -1;
        out[n++] = c;
    }
    out[n] = '\0';
    return 0;
}

static int pc_parse_ul(const char *s, unsigned long max, unsigned long *out)
{
    unsigned long v = 0;
    if (*s == '\0') return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        if (v > (max - (unsigned long)(*s - '0')) / 10UL) return -1;
        v = v * 10UL + (unsigned long)(*s - '0');
    }
    *out = v;
    return 0;
}

/* Current record keys: 1 required, 2 optional. */
typedef struct { const char *name; int required; } pc_key_def;
static const pc_key_def pc_key_defs[] = {
    {"version", 1}, {"investigation_id", 1}, {"objective", 1}, {"workspace", 1}, {"permissions", 1}, {"state", 1},
    {"wait_kind", 1}, {"wait_stage", 1}, {"wait_id", 1}, {"wait_detail", 1}, {"pause_reason", 1}, {"pause_detail", 1},
    {"end_reason", 1}, {"note_for_model", 1}, {"end_receipt", 2}, {"last_reentry_uin", 2}, {"generation", 1}, {"limit_turns", 1}, {"turns_used", 1}, {"end", 1},
    {"sup_total", 1}, {"sup_nd", 1}, {"sup_ckpt", 1}, {"sup_broad", 1}, {"sup_enf", 1}, {"sup_ids", 1},
    {"sup_evc", 1}, {"sup_misc", 1}, {"sup_ring_n", 1}, {"sup_ep_n", 1}, {"sup_au_n", 1}, {"sup_notice", 1},
    {"sup_pause", 1}, {NULL, 0}
};
#define PC_MAX_KEYS 64

static int pc_enum_lookup(const char *value, const char *(*namer)(int), int lo, int hi, int *out)
{
    int i;
    for (i = lo; i <= hi; i++) {
        const char *n = namer(i);
        if (n != NULL && strcmp(n, value) == 0) { *out = i; return 0; }
    }
    return -1;
}

static const char *pc_state_namer(int i) { return pc_cond_state_name((pc_cond_state)i); }
static const char *pc_wait_namer(int i) { return pc_cond_wait_name((pc_cond_wait_kind)i); }
static const char *pc_pause_namer(int i) { return pc_cond_pause_name((pc_cond_pause_reason)i); }
static const char *pc_end_namer(int i) { return pc_cond_end_name((pc_cond_end_reason)i); }
static const char *pc_stage_namer(int i) { return pc_stage_name((pc_cond_wait_stage)i); }

/* ---- supervision lines ---- */

static int pc_split(char *v, char **f, int max)
{
    int n = 0;
    char *p = v;
    for (;;) {
        char *q;
        if (n >= max) return -1;
        f[n++] = p;
        q = strchr(p, '\x1f');
        if (q == NULL) break;
        *q = '\0';
        p = q + 1;
    }
    return n;
}

#define PC_UL(dst, str, max) do { unsigned long u_; if (pc_parse_ul((str), (max), &u_)) return -1; (dst) = (unsigned int)u_; } while (0)

static int pc_parse_hash(char **f, pc_sup_hash *h)
{
    unsigned long a, b;
    if (pc_parse_ul(f[0], 0xFFFFFFFFUL, &a) || pc_parse_ul(f[1], 0xFFFFFFFFUL, &b)) return -1;
    h->hi = (unsigned int)a; h->lo = (unsigned int)b;
    return 0;
}

static int pc_parse_ring(pc_sup *s, unsigned int idx, char *v)
{
    char *f[12]; int n;
    pc_sup_ring_entry *e = &s->ring[idx];
    n = pc_split(v, f, 12); if (n != 10 && n != 12) return -1;
    PC_UL(e->seq, f[0], 0xFFFFFFFFUL);
    if (pc_parse_hash(f + 1, &e->op) || pc_parse_hash(f + 3, &e->result) || pc_parse_hash(f + 5, &e->precond) || pc_parse_hash(f + 7, &e->fail)) return -1;
    PC_UL(e->flags, f[9], 3UL);
    if (n == 12 && pc_parse_hash(f + 10, &e->fail_owner)) return -1;
    return 0;
}

static int pc_parse_text(char *dst, size_t cap, const char *src)
{
    if (strlen(src) >= cap) return -1;
    strcpy(dst, src);
    return 0;
}

static int pc_parse_ep(pc_sup *s, unsigned int idx, char *v)
{
    char *f[41]; int n;
    pc_sup_episode *e = &s->ep[idx];
    unsigned int t, k;
    n = pc_split(v, f, 41); if (n != 39 && n != 41) return -1;
    PC_UL(e->id, f[0], 0xFFFFFFFFUL);
    PC_UL(e->linked_from, f[1], 0xFFFFFFFFUL);
    PC_UL(t, f[2], 100UL); e->kind = (pc_sup_kind)t;
    PC_UL(t, f[3], 100UL); e->state = (pc_sup_state)t;
    PC_UL(t, f[4], 3UL); e->phase = (int)t;
    PC_UL(t, f[5], 3UL); e->history_phase = (int)t;
    PC_UL(t, f[6], 1UL); e->established = (int)t;
    PC_UL(t, f[7], 1UL); e->advisory_only = (int)t;
    PC_UL(t, f[8], 1UL); e->pause_capable = (int)t;
    PC_UL(t, f[9], 100UL); e->commit_kind = (pc_sup_commit_kind)t;
    PC_UL(t, f[10], 1UL); e->final_named = (int)t;
    if (pc_parse_text(e->key, sizeof(e->key), f[11]) || pc_parse_text(e->text, sizeof(e->text), f[12]) ||
        pc_parse_text(e->condition, sizeof(e->condition), f[13]) || pc_parse_text(e->recovery, sizeof(e->recovery), f[14]) ||
        pc_parse_text(e->resp_words, sizeof(e->resp_words), f[15])) return -1;
    PC_UL(e->opened_at, f[16], 0xFFFFFFFFUL);
    PC_UL(e->age, f[17], 0xFFFFFFFFUL);
    PC_UL(e->recurrences, f[18], 0xFFFFFFFFUL);
    PC_UL(e->rec_since_final, f[19], 0xFFFFFFFFUL);
    PC_UL(e->pending_phase, f[20], 100UL);
    for (k = 0; k < 5; k++) PC_UL(e->delivered_at[k], f[21 + k], 0xFFFFFFFFUL);
    PC_UL(e->explanations, f[26], 0xFFFFFFFFUL);
    PC_UL(e->engagements, f[27], 0xFFFFFFFFUL);
    PC_UL(e->repeat_promises, f[28], 0xFFFFFFFFUL);
    PC_UL(e->resumed, f[29], 0xFFFFFFFFUL);
    PC_UL(e->obstruct, f[30], 15UL);
    PC_UL(e->period, f[31], 100UL);
    PC_UL(t, f[32], 1UL); e->responded = (int)t;
    PC_UL(t, f[33], 1UL); e->uncertain = (int)t;
    PC_UL(t, f[34], 1UL); e->flagged = (int)t;
    PC_UL(t, f[35], 1UL); e->advisory_noted = (int)t;
    PC_UL(t, f[36], 100UL); e->review_noted = (int)t;
    if (pc_parse_hash(f + 37, &e->fp)) return -1;
    if (n == 41 && pc_parse_hash(f + 39, &e->failure_owner)) return -1;
    return 0;
}

static int pc_parse_audit(pc_sup *s, unsigned int idx, char *v)
{
    char *f[7];
    pc_sup_audit_entry *e = &s->audit[idx];
    unsigned int t;
    if (pc_split(v, f, 7) != 7) return -1;
    PC_UL(e->seq, f[0], 0xFFFFFFFFUL);
    PC_UL(e->decision, f[1], 0xFFFFFFFFUL);
    PC_UL(t, f[2], 100UL); e->kind = (pc_sup_audit_kind)t;
    PC_UL(e->episode, f[3], 0xFFFFFFFFUL);
    PC_UL(e->a, f[4], 0xFFFFFFFFUL);
    PC_UL(e->b, f[5], 0xFFFFFFFFUL);
    return pc_parse_text(e->text, sizeof(e->text), f[6]);
}

/* Parse one scalar supervision line.  Returns 0 or -1 (malformed). */
static int pc_parse_sup_scalar(pc_sup *s, const char *key, char *value)
{
    char *f[PC_SUP_NOTICE_ITEMS * 2 + 2];
    int n, i;
    unsigned long u;
    if (strcmp(key, "sup_total") == 0) { PC_UL(s->total, value, 0xFFFFFFFFUL); return 0; }
    if (strcmp(key, "sup_enf") == 0) { PC_UL(s->enforce_from, value, 0xFFFFFFFFUL); return 0; }
    if (strcmp(key, "sup_ring_n") == 0) { PC_UL(s->ring_n, value, PC_SUP_RING); return 0; }
    if (strcmp(key, "sup_ep_n") == 0) { PC_UL(s->ep_n, value, PC_SUP_EPISODES); return 0; }
    if (strcmp(key, "sup_au_n") == 0) { PC_UL(s->audit_n, value, PC_SUP_AUDIT); return 0; }
    if (strcmp(key, "sup_nd") == 0) {
        if (pc_split(value, f, 4) != 4) return -1;
        for (i = 0; i < 4; i++) PC_UL(s->nondecisions[i], f[i], 0xFFFFFFFFUL);
        return 0;
    }
    if (strcmp(key, "sup_ckpt") == 0) {
        if (pc_split(value, f, 5) != 5) return -1;
        PC_UL(s->checkpoint_pending, f[0], 0xFFFFFFFFUL); PC_UL(s->checkpoints_taken, f[1], 0xFFFFFFFFUL);
        PC_UL(s->checkpoints_missed, f[2], 0xFFFFFFFFUL); PC_UL(s->last_checkpoint, f[3], 0xFFFFFFFFUL);
        return pc_parse_text(s->checkpoint_ref, sizeof(s->checkpoint_ref), f[4]);
    }
    if (strcmp(key, "sup_broad") == 0) {
        if (pc_split(value, f, 3) != 3) return -1;
        PC_UL(s->broad_age, f[0], 0xFFFFFFFFUL); PC_UL(s->broad_unknown, f[1], 0xFFFFFFFFUL); PC_UL(s->broad_execution, f[2], 0xFFFFFFFFUL);
        return 0;
    }
    if (strcmp(key, "sup_ids") == 0) {
        if (pc_split(value, f, 3) != 3) return -1;
        PC_UL(s->next_episode, f[0], 0xFFFFFFFFUL); PC_UL(s->next_notice, f[1], 0xFFFFFFFFUL); PC_UL(s->audit_seq, f[2], 0xFFFFFFFFUL);
        return 0;
    }
    if (strcmp(key, "sup_evc") == 0) {
        if (pc_split(value, f, 6) != 6) return -1;
        for (i = 0; i < 6; i++) PC_UL(s->event_count[i], f[i], 0xFFFFFFFFUL);
        return 0;
    }
    if (strcmp(key, "sup_misc") == 0) {
        if (pc_split(value, f, 3) != 3) return -1;
        PC_UL(s->overflow, f[0], 0xFFFFFFFFUL); PC_UL(s->resumes, f[1], 0xFFFFFFFFUL); PC_UL(s->audit_total, f[2], 0xFFFFFFFFUL);
        return 0;
    }
    if (strcmp(key, "sup_notice") == 0) {
        n = pc_split(value, f, PC_SUP_NOTICE_ITEMS * 2 + 2);
        if (n < 2) return -1;
        PC_UL(s->notice_id, f[0], 0xFFFFFFFFUL);
        if (pc_parse_ul(f[1], PC_SUP_NOTICE_ITEMS, &u)) return -1;
        s->notice_n = (unsigned int)u;
        if (n != 2 + 2 * (int)s->notice_n) return -1;
        for (i = 0; i < (int)s->notice_n; i++) {
            PC_UL(s->notice[i].episode, f[2 + 2 * i], 0xFFFFFFFFUL);
            PC_UL(s->notice[i].phase, f[3 + 2 * i], 100UL);
        }
        return 0;
    }
    if (strcmp(key, "sup_pause") == 0) {
        char *g[3];
        if (pc_split(value, g, 3) != 3) return -1;
        PC_UL(s->pause_pending, g[0], 0xFFFFFFFFUL);
        if (pc_parse_ul(g[1], 1UL, &u)) return -1;
        s->pause_fast = (int)u;
        return pc_parse_text(s->pause_text, sizeof(s->pause_text), g[2]);
    }
    return -1;
}

static int pc_sup_closed_state(pc_sup_state st) { return st == PC_SUP_S_RESOLVED || st == PC_SUP_S_SUPERSEDED; }

/* Whole-supervisor consistency.  Anything contradictory fails closed. */
static int pc_sup_consistent(const pc_cond_record *r)
{
    const pc_sup *s = &r->sup;
    unsigned int i, j, pending = 0U;
    if (s->next_episode == 0U || s->next_notice == 0U) return 0;
    if (r->turns_used != s->total) return 0;
    if (s->checkpoint_pending != 0U && (s->checkpoint_pending > s->total || s->checkpoint_pending % PC_SUP_CHECKPOINT != 0U)) return 0;
    if (s->last_checkpoint > s->total || s->enforce_from > s->total) return 0;
    if (s->audit_total < s->audit_n || s->audit_seq < s->audit_n) return 0;
    for (i = 0; i < s->ring_n; i++) {
        if (s->ring[i].seq == 0U || s->ring[i].seq > s->total) return 0;
        if (i > 0 && s->ring[i].seq <= s->ring[i - 1].seq) return 0;
    }
    for (i = 0; i < s->audit_n; i++) {
        if (s->audit[i].seq == 0U || s->audit[i].seq > s->audit_seq) return 0;
        if (i > 0 && s->audit[i].seq <= s->audit[i - 1].seq) return 0;
        if (s->audit[i].kind < PC_SUP_A_CHECKPOINT || s->audit[i].kind > PC_SUP_A_BROAD) return 0;
    }
    if (s->audit_n > 0 && s->audit[s->audit_n - 1].seq != s->audit_seq) return 0;
    for (i = 0; i < s->ep_n; i++) {
        const pc_sup_episode *e = &s->ep[i];
        if (e->id == 0U || e->id >= s->next_episode || e->linked_from >= e->id) return 0;
        if (e->kind < PC_SUP_K_BROAD || e->kind > PC_SUP_K_INTENT) return 0;
        if (e->state < PC_SUP_S_TRACKING || e->state > PC_SUP_S_SUPERSEDED) return 0;
        if (e->history_phase < e->phase || e->key[0] == '\0') return 0;
        if (e->pending_phase > PC_SUP_PHASE_FAST || e->commit_kind > PC_SUP_COMMIT_OTHER) return 0;
        if (e->kind == PC_SUP_K_INTENT && e->commit_kind == PC_SUP_COMMIT_NONE) return 0;
        for (j = 0; j < 5; j++) if (e->delivered_at[j] > s->total) return 0;
        if (e->delivered_at[0] != 0U) return 0;
        if (e->opened_at > s->total) return 0;
        for (j = 0; j < i; j++) if (s->ep[j].id == e->id) return 0;
        if (e->state == PC_SUP_S_PAUSED && !(r->state == PC_ST_PAUSED && (r->pause_reason == PC_PAUSE_REPETITION || r->pause_reason == PC_PAUSE_TRAJECTORY))) return 0;
        if (pc_sup_closed_state(e->state) && e->pending_phase != 0U) return 0;
        if (e->pending_phase != 0U) pending++;
    }
    if ((s->notice_id == 0U) != (s->notice_n == 0U)) return 0;
    if (s->notice_id != 0U && s->notice_id >= s->next_notice) return 0;
    if (pending != s->notice_n) return 0;
    for (i = 0; i < s->notice_n; i++) {
        const pc_sup_episode *e = pc_sup_find_episode(r, s->notice[i].episode);
        if (e == NULL || e->pending_phase != s->notice[i].phase) return 0;
    }
    if (s->pause_pending != 0U) {
        if (pc_sup_find_episode(r, s->pause_pending) == NULL || r->state != PC_ST_ACTIVE || s->pause_text[0] == '\0') return 0;
    } else if (s->pause_text[0] != '\0') return 0;
    return 1;
}

static int pc_record_consistent(const pc_cond_record *r)
{
    int waiting = (r->wait_kind != PC_WAIT_NONE), paused = (r->pause_reason != PC_PAUSE_NONE), ended = (r->end_reason != PC_END_NONE);
    if (r->investigation_id[0] == '\0') return 0;
    if (waiting != (r->wait_stage != PC_STAGE_NONE) || waiting != (r->wait_id[0] != '\0')) return 0;
    if (r->wait_kind != PC_WAIT_ACQUISITION && r->wait_stage == PC_STAGE_PREPARING) return 0;
    switch (r->state) {
    case PC_ST_ACTIVE:  if (waiting || paused || ended) return 0; break;
    case PC_ST_WAITING: if (!waiting || paused || ended) return 0; break;
    case PC_ST_PAUSED:  if (waiting || !paused || ended) return 0; break;
    case PC_ST_ENDED:   if (waiting || paused || !ended) return 0; break;
    default: return 0;
    }
    if (r->last_reentry_uin > 9999U) return 0;
    if (r->end_receipt[0] != '\0' && !(r->state == PC_ST_ENDED && (r->end_reason == PC_END_CONCLUDED || r->end_reason == PC_END_RESERVED))) return 0;
    return pc_sup_consistent(r);
}

pc_cond_io pc_cond_record_read(const char *path, pc_cond_record *r)
{
    FILE *f;
    char line[8192 * 2 + 64];  /* read the largest previously shipped v3 note */
    char value[8192];
    unsigned char seen[PC_MAX_KEYS];
    unsigned char ring_seen[PC_SUP_RING], ep_seen[PC_SUP_EPISODES], au_seen[PC_SUP_AUDIT];
    unsigned long ul;
    int e, version = 0, first = 1;
    pc_cond_record work;

    memset(&work, 0, sizeof(work));
    memset(seen, 0, sizeof(seen));
    memset(ring_seen, 0, sizeof(ring_seen));
    memset(ep_seen, 0, sizeof(ep_seen));
    memset(au_seen, 0, sizeof(au_seen));
    pc_sup_init(&work.sup);
    f = fopen(path, "r");
    if (f == NULL) return (errno == ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE);
    while (fgets(line, sizeof(line), f) != NULL) {
        size_t len = strlen(line);
        char *eq;
        const char *key, *raw;
        int k;
        if (len == 0 || line[len - 1] != '\n') { fclose(f); return PC_IO_MALFORMED; }   /* overlong or cut short */
        line[len - 1] = '\0';
        eq = strchr(line, '=');
        if (eq == NULL) { fclose(f); return PC_IO_MALFORMED; }
        *eq = '\0';
        key = line;
        if (strcmp(key, "note_for_luna") == 0) { fclose(f); return PC_IO_VERSION; }
        raw = eq + 1;
        if (strcmp(key, "note_for_model") != 0 && len >= PC_COND_TEXT_MAX * 2 + 64) { fclose(f); return PC_IO_MALFORMED; }
        if (pc_unescape(raw, value, strcmp(key, "note_for_model") == 0 ? sizeof(value) : PC_COND_TEXT_MAX) != 0) { fclose(f); return PC_IO_MALFORMED; }
        if (first) {   /* the format version decides which keys are legal at all */
            if (strcmp(key, "version") != 0 || pc_parse_ul(value, 1000UL, &ul)) { fclose(f); return PC_IO_MALFORMED; }
            if (ul != (unsigned long)PC_COND_RECORD_VERSION) { fclose(f); return PC_IO_VERSION; }
            version = (int)ul;
            first = 0;
        }

#define BAD do { fclose(f); return PC_IO_MALFORMED; } while (0)
        /* indexed families */
        if ((strncmp(key, "sup_r", 5) == 0 || strncmp(key, "sup_ep", 6) == 0 || strncmp(key, "sup_au", 6) == 0) &&
            strchr("0123456789", key[strlen(key) - 1]) != NULL && strcmp(key, "sup_ring_n") != 0 && strcmp(key, "sup_ep_n") != 0 && strcmp(key, "sup_au_n") != 0) {
            const char *num;
            unsigned long idx;
            int fam = (key[4] == 'r') ? 0 : (key[5] == 'p' ? 1 : 2);
            num = key + (fam == 0 ? 5 : (fam == 1 ? 6 : 6));
            if (pc_parse_ul(num, 1000UL, &idx)) BAD;
            if (fam == 0) {
                if (idx >= work.sup.ring_n || ring_seen[idx]) BAD;
                ring_seen[idx] = 1;
                if (pc_parse_ring(&work.sup, (unsigned int)idx, value)) BAD;
            } else if (fam == 1) {
                if (idx >= work.sup.ep_n || ep_seen[idx]) BAD;
                ep_seen[idx] = 1;
                if (pc_parse_ep(&work.sup, (unsigned int)idx, value)) BAD;
            } else {
                if (idx >= work.sup.audit_n || au_seen[idx]) BAD;
                au_seen[idx] = 1;
                if (pc_parse_audit(&work.sup, (unsigned int)idx, value)) BAD;
            }
            continue;
        }
        for (k = 0; pc_key_defs[k].name != NULL; k++) if (strcmp(pc_key_defs[k].name, key) == 0) break;
        if (pc_key_defs[k].name == NULL || !pc_key_defs[k].required || seen[k]) BAD;   /* unknown, wrong-version or repeated key */
        seen[k] = 1;

#define PC_STR(field) do { if (strlen(value) >= sizeof(work.field)) BAD; strcpy(work.field, value); } while (0)
#define PC_NUM(field, max) do { if (pc_parse_ul(value, (max), &ul)) BAD; work.field = ul; } while (0)
#define PC_ENUM(field, type, namer, lo, hi) do { if (pc_enum_lookup(value, namer, lo, hi, &e)) BAD; work.field = (type)e; } while (0)
        if (strcmp(key, "version") == 0) work.version = PC_COND_RECORD_VERSION;
        else if (strcmp(key, "investigation_id") == 0) PC_STR(investigation_id);
        else if (strcmp(key, "objective") == 0) PC_STR(objective);
        else if (strcmp(key, "workspace") == 0) PC_STR(workspace);
        else if (strcmp(key, "permissions") == 0) PC_NUM(permissions, 0xFFFFFFFFUL);
        else if (strcmp(key, "state") == 0) PC_ENUM(state, pc_cond_state, pc_state_namer, PC_ST_ACTIVE, PC_ST_ENDED);
        else if (strcmp(key, "wait_kind") == 0) PC_ENUM(wait_kind, pc_cond_wait_kind, pc_wait_namer, PC_WAIT_NONE, PC_WAIT_QUESTION);
        else if (strcmp(key, "wait_stage") == 0) PC_ENUM(wait_stage, pc_cond_wait_stage, pc_stage_namer, PC_STAGE_NONE, PC_STAGE_ISSUED);
        else if (strcmp(key, "wait_id") == 0) PC_STR(wait_id);
        else if (strcmp(key, "wait_detail") == 0) PC_STR(wait_detail);
        else if (strcmp(key, "pause_reason") == 0) PC_ENUM(pause_reason, pc_cond_pause_reason, pc_pause_namer, PC_PAUSE_NONE, PC_PAUSE_TRAJECTORY);
        else if (strcmp(key, "pause_detail") == 0) PC_STR(pause_detail);
        else if (strcmp(key, "end_reason") == 0) PC_ENUM(end_reason, pc_cond_end_reason, pc_end_namer, PC_END_NONE, PC_END_USER);
        else if (strcmp(key, "note_for_model") == 0) { /* obsolete legacy field; intentionally ignored */ }
        else if (strcmp(key, "end_receipt") == 0) { if (value[0] == '\0') BAD; PC_STR(end_receipt); }
        else if (strcmp(key, "last_reentry_uin") == 0) { if(value[0]=='0') BAD; PC_NUM(last_reentry_uin, 9999UL); if (work.last_reentry_uin==0U) BAD; }
        else if (strcmp(key, "generation") == 0) PC_NUM(generation, 0xFFFFFFFFUL);
        else if (strcmp(key, "limit_turns") == 0) PC_NUM(limit_turns, 0xFFFFFFFFUL);
        else if (strcmp(key, "turns_used") == 0) PC_NUM(turns_used, 0xFFFFFFFFUL);
        else if (strcmp(key, "end") == 0) { if (strcmp(value, "1") != 0) BAD; }
        else if (strncmp(key, "sup_", 4) == 0) { if (pc_parse_sup_scalar(&work.sup, key, value)) BAD; }
        else BAD;
#undef PC_STR
#undef PC_NUM
#undef PC_ENUM
    }
    if (ferror(f)) { fclose(f); return PC_IO_UNREADABLE; }
    fclose(f);
    if (version == 0) return PC_IO_MALFORMED;
    {   /* every key exactly once, every family member present, and the fields agree with the state */
        int k;
        unsigned int i;
        for (k = 0; pc_key_defs[k].name != NULL; k++)
            if (pc_key_defs[k].required == 1 && !seen[k]) return PC_IO_MALFORMED;
        for (i = 0; i < work.sup.ring_n; i++) if (!ring_seen[i]) return PC_IO_MALFORMED;
        for (i = 0; i < work.sup.ep_n; i++) if (!ep_seen[i]) return PC_IO_MALFORMED;
        for (i = 0; i < work.sup.audit_n; i++) if (!au_seen[i]) return PC_IO_MALFORMED;
    }
    if (!pc_record_consistent(&work)) return PC_IO_MALFORMED;
    *r = work;
    return PC_IO_OK;
}
#undef BAD

const char *pc_cond_io_name(pc_cond_io s)
{
    switch (s) {
    case PC_IO_OK: return "OK";
    case PC_IO_MISSING: return "MISSING";
    case PC_IO_UNREADABLE: return "UNREADABLE";
    case PC_IO_MALFORMED: return "MALFORMED";
    case PC_IO_VERSION: return "VERSION";
    case PC_IO_WRITE_FAILED: return "WRITE_FAILED";
    case PC_IO_INCOMPLETE: return "INCOMPLETE";
    }
    return "?";
}
