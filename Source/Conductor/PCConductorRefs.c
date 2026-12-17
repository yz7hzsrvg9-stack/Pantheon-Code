/*
 * PCConductorRefs.c -- see PCConductorRefs.h.  C89 (GCC 4.0).
 */
#include "PCConductorRefs.h"
#include "PCConductorPaging.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REC_LEN 384          /* every record is exactly this many bytes, '\n'-terminated, space padded */
#define NKIND (PC_REF_KIND_LAST + 1)

typedef struct {
    unsigned long seq_added, seq_last;
    unsigned char kind, link;
    char id[PC_REF_ID_MAX];
    char origin[PC_REF_ORIGIN_MAX];
    char link_ref[PC_REF_ORIGIN_MAX];
} item_t;

struct pc_refs {
    char inv[PC_REF_ID_MAX];
    char items_path[1100], cursor_path[1100];
    pc_refs_state state;
    pc_refs_rebuild_reason why;
    item_t *items;
    size_t n, cap;
    size_t *act[NKIND];
    size_t nact[NKIND], capact[NKIND];
    unsigned long total_of_kind[NKIND];
    size_t *hash;
    size_t hcap;
    unsigned long processed_seq, applied_seq, records_in_file;
    unsigned long content_seq;        /* seq of the last applied event: changes only when projected content changes */
    unsigned long content_digest;     /* CRC of every item in ordinal order, cached; changes when any item changes (SCI-01) */
    int content_digest_ok;            /* 0 after any model change: recomputed when the next cursor is made or checked */
    int fd;                           /* append descriptor; -1 when read-only/in-memory */
    int tail_repaired;
    pc_refs_counters ctr;
    pc_ref_source src[NKIND];         /* what the last owner read of each kind established (in memory; zero = NOT_READ) */
};

/* ------------------------------------------------------------------------------------------------------------ helpers */

int pc_refs_valid_token(const char *s, size_t max)
{
    size_t i, n;
    if (s == NULL) return 0;
    n = strlen(s);
    if (n == 0 || n >= max || (n == 1 && s[0] == '-')) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '#' || c == '/' || c == '@' || c == '-')) return 0;
    }
    return 1;
}

const char *pc_refs_status_name(pc_refs_status s)
{
    switch (s) {
    case PC_REFS_OK: return "OK";
    case PC_REFS_ALREADY_APPLIED: return "ALREADY_APPLIED";
    case PC_REFS_REBUILD_NEEDED: return "REBUILD_NEEDED";
    case PC_REFS_E_ARG: return "E_ARG";
    case PC_REFS_E_UNKNOWN_ID: return "E_UNKNOWN_ID";
    case PC_REFS_E_DUPLICATE: return "E_DUPLICATE";
    case PC_REFS_E_ORDER: return "E_ORDER";
    case PC_REFS_E_FULL: return "E_FULL";
    case PC_REFS_E_IO: return "E_IO";
    case PC_REFS_E_CURSOR: return "E_CURSOR";
    }
    return "?";
}

const char *pc_refs_rebuild_reason_name(pc_refs_rebuild_reason why)
{
    switch (why) {
    case PC_REBUILD_NONE: return "none";
    case PC_REBUILD_MISSING: return "projection missing";
    case PC_REBUILD_CORRUPT: return "projection corrupt";
    case PC_REBUILD_FOREIGN: return "projection belongs to another investigation";
    case PC_REBUILD_VERSION: return "projection version unsupported";
    case PC_REBUILD_IO: return "projection I/O failure";
    }
    return "?";
}

static unsigned long hash_str(const char *s)
{
    unsigned long h = 5381UL;
    while (*s) h = ((h << 5) + h + (unsigned char)*s++) & 0xFFFFFFFFUL;
    return h;
}

static pc_refs *refs_alloc(const char *dir, const char *inv)
{
    pc_refs *r;
    if (dir == NULL || !pc_refs_valid_token(inv, PC_REF_ID_MAX) || strlen(dir) + strlen(inv) + 32 >= sizeof(r->items_path)) return NULL;
    r = (pc_refs *)calloc(1, sizeof(*r));
    if (r == NULL) return NULL;
    strcpy(r->inv, inv);
    sprintf(r->items_path, "%s/refs-%s.items", dir, inv);
    sprintf(r->cursor_path, "%s/refs-%s.cursor", dir, inv);
    r->fd = -1;
    return r;
}

static void model_free(pc_refs *r)
{
    int k;
    free(r->items); r->items = NULL; r->n = r->cap = 0; r->content_digest_ok = 0;
    for (k = 0; k < NKIND; k++) { free(r->act[k]); r->act[k] = NULL; r->nact[k] = r->capact[k] = 0; r->total_of_kind[k] = 0; }
    free(r->hash); r->hash = NULL; r->hcap = 0;
}

void pc_refs_close(pc_refs *r)
{
    if (r == NULL) return;
    if (r->fd >= 0) close(r->fd);
    model_free(r);
    free(r);
}

/* ------------------------------------------------------------------------------------------------------- in-memory model */

static int hash_insert(pc_refs *r, size_t ord);

static int hash_grow(pc_refs *r)
{
    size_t newcap = (r->hcap == 0) ? 1024 : r->hcap * 2, i;
    size_t *old = r->hash, oldcap = r->hcap;
    size_t *nh = (size_t *)calloc(newcap, sizeof(size_t));
    if (nh == NULL) return 0;
    r->hash = nh; r->hcap = newcap;
    for (i = 0; i < oldcap; i++) if (old[i] != 0) hash_insert(r, old[i] - 1);
    free(old);
    return 1;
}

static int hash_insert(pc_refs *r, size_t ord)
{
    size_t at = (size_t)(hash_str(r->items[ord].id) % (unsigned long)r->hcap);
    while (r->hash[at] != 0) at = (at + 1) % r->hcap;
    r->hash[at] = ord + 1;
    return 1;
}

static long find_id(const pc_refs *r, const char *id)
{
    size_t at;
    if (r->hcap == 0) return -1;
    at = (size_t)(hash_str(id) % (unsigned long)r->hcap);
    while (r->hash[at] != 0) {
        if (strcmp(r->items[r->hash[at] - 1].id, id) == 0) return (long)(r->hash[at] - 1);
        at = (at + 1) % r->hcap;
    }
    return -1;
}

static size_t act_lower_bound(const pc_refs *r, int k, unsigned long ord)
{
    size_t lo = 0, hi = r->nact[k];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r->act[k][mid] < ord) lo = mid + 1; else hi = mid;
    }
    return lo;
}

static int act_insert(pc_refs *r, int k, size_t ord)
{
    size_t at;
    if (r->nact[k] == r->capact[k]) {
        size_t nc = r->capact[k] ? r->capact[k] * 2 : 64;
        size_t *p = (size_t *)realloc(r->act[k], nc * sizeof(size_t));
        if (p == NULL) return 0;
        r->act[k] = p; r->capact[k] = nc;
    }
    at = act_lower_bound(r, k, ord);
    memmove(r->act[k] + at + 1, r->act[k] + at, (r->nact[k] - at) * sizeof(size_t));
    r->act[k][at] = ord;
    r->nact[k]++;
    return 1;
}

static void act_remove(pc_refs *r, int k, size_t ord)
{
    size_t at = act_lower_bound(r, k, ord);
    if (at < r->nact[k] && r->act[k][at] == ord) {
        memmove(r->act[k] + at, r->act[k] + at + 1, (r->nact[k] - at - 1) * sizeof(size_t));
        r->nact[k]--;
    }
}

/* the projected content a page cursor is bound to: one CRC over every item in ordinal order (SCI-01, 16 Dec).
 * Cached until the model next changes; the cache is the only field written through a const projection. */
static unsigned long projection_digest(const pc_refs *r)
{
    char head[96];
    unsigned long crc = 0;
    size_t ord;
    if (r->content_digest_ok) return r->content_digest;
    for (ord = 0; ord < r->n; ord++) {
        const item_t *it = &r->items[ord];
        sprintf(head, "%u.%u.%lu.%lu.", (unsigned int)it->kind, (unsigned int)it->link, it->seq_added, it->seq_last);
        crc = pc_crc32(crc, head, strlen(head));
        crc = pc_crc32(crc, it->id, strlen(it->id) + 1U);
        crc = pc_crc32(crc, it->origin, strlen(it->origin) + 1U);
        crc = pc_crc32(crc, it->link_ref, strlen(it->link_ref) + 1U);
    }
    ((pc_refs *)r)->content_digest = crc & 0xFFFFFFFFUL; ((pc_refs *)r)->content_digest_ok = 1;
    return r->content_digest;
}

/* install a brand-new item at ordinal r->n */
static int model_add(pc_refs *r, const item_t *it)
{
    if (r->n == r->cap) {
        size_t nc = r->cap ? r->cap * 2 : 256;
        item_t *p = (item_t *)realloc(r->items, nc * sizeof(item_t));
        if (p == NULL) return 0;
        r->items = p; r->cap = nc;
    }
    if (r->hcap == 0 || (r->n + 1) * 2 > r->hcap) { if (!hash_grow(r)) return 0; }
    r->items[r->n] = *it;
    if (it->link != PC_REF_LINK_SUPERSEDED && !act_insert(r, it->kind, r->n)) return 0;
    hash_insert(r, r->n);
    r->total_of_kind[it->kind]++;
    r->content_digest_ok = 0;
    r->n++;
    return 1;
}

/* replace the state of an existing item, keeping the active lists consistent */
static int model_update(pc_refs *r, size_t ord, const item_t *it)
{
    int was_open = (r->items[ord].link != PC_REF_LINK_SUPERSEDED), now_open = (it->link != PC_REF_LINK_SUPERSEDED);
    if (!was_open && now_open) { if (!act_insert(r, it->kind, ord)) return 0; }
    else if (was_open && !now_open) act_remove(r, it->kind, ord);
    r->content_digest_ok = 0;
    r->items[ord] = *it;
    return 1;
}

/* ----------------------------------------------------------------------------------------------------- record encoding */

static int encode_record(char *rec, unsigned long ord, const item_t *it)
{
    char body[REC_LEN];
    int n, written;
    n=snprintf(body,sizeof(body),"R %lu %lu %lu %u %u %s %s %s", ord, it->seq_added, it->seq_last, (unsigned int)it->kind, (unsigned int)it->link,
               it->id, it->origin, it->link_ref[0] ? it->link_ref : "-");
    if (n < 0 || (size_t)n >= sizeof(body)) return 0;
    written=snprintf(rec,REC_LEN,"%s %08lx",body,pc_crc32(0, body, (size_t)n) & 0xFFFFFFFFUL);
    if (written < 0 || written >= REC_LEN - 1) return 0;
    memset(rec + written, ' ', (size_t)(REC_LEN - 1 - written));
    rec[REC_LEN - 1] = '\n';
    return 1;
}

static void encode_header(char *rec, const char *inv)
{
    char body[REC_LEN];
    size_t n;
    sprintf(body, "H PCRH1 %s %d", inv, REC_LEN);
    n = strlen(body);
    sprintf(rec, "%s %08lx", body, pc_crc32(0, body, n) & 0xFFFFFFFFUL);
    n = strlen(rec);
    memset(rec + n, ' ', REC_LEN - 1 - n);
    rec[REC_LEN - 1] = '\n';
}

/* verify trailing "<body> <crc8>" and return the body length; 0 on a bad record */
static size_t check_record(char *rec)
{
    size_t n = REC_LEN - 1, i, body;
    unsigned long want = 0, got;
    if (rec[REC_LEN - 1] != '\n') return 0;
    while (n > 0 && rec[n - 1] == ' ') n--;
    if (n < 10 || rec[n - 9] != ' ') return 0;
    for (i = n - 8; i < n; i++) {
        char c = rec[i];
        unsigned long d;
        if (c >= '0' && c <= '9') d = (unsigned long)(c - '0'); else if (c >= 'a' && c <= 'f') d = (unsigned long)(c - 'a' + 10); else return 0;
        want = (want << 4) | d;
    }
    body = n - 9;
    got = pc_crc32(0, rec, body) & 0xFFFFFFFFUL;
    if (got != want) return 0;
    rec[body] = '\0';
    return body;
}

static int next_tok(char **p, char **tok)
{
    char *s = *p;
    if (s == NULL || *s == '\0') return 0;
    *tok = s;
    s = strchr(s, ' ');
    if (s == NULL) *p = NULL; else { *s = '\0'; *p = s + 1; }
    return 1;
}

static int parse_ul(const char *s, unsigned long *out)
{
    unsigned long v = 0;
    if (*s == '\0') return 0;
    for (; *s; s++) { if (*s < '0' || *s > '9' || v > 0x0FFFFFFFUL) return 0; v = v * 10UL + (unsigned long)(*s - '0'); }
    *out = v;
    return 1;
}

/* parse a record body into (ordinal,item); returns 0 on any shape violation */
static int decode_record(char *body, unsigned long *ord, item_t *it)
{
    char *p = body, *t, *f[9];
    int i;
    unsigned long kind, link;
    memset(it, 0, sizeof(*it));
    for (i = 0; i < 9; i++) { if (!next_tok(&p, &t)) return 0; f[i] = t; }
    if (p != NULL) return 0;                            /* trailing tokens */
    if (strcmp(f[0], "R") != 0 || !parse_ul(f[1], ord) || !parse_ul(f[2], &it->seq_added) || !parse_ul(f[3], &it->seq_last) ||
        !parse_ul(f[4], &kind) || !parse_ul(f[5], &link)) return 0;
    if (kind < PC_REF_QUESTION || kind > PC_REF_KIND_LAST || link > PC_REF_LINK_REOPENED || it->seq_last < it->seq_added) return 0;
    if (!pc_refs_valid_token(f[6], PC_REF_ID_MAX) || !pc_refs_valid_token(f[7], PC_REF_ORIGIN_MAX)) return 0;
    if (strcmp(f[8], "-") == 0) { if (link != PC_REF_LINK_NONE) return 0; it->link_ref[0] = '\0'; }
    else { if (link == PC_REF_LINK_NONE || !pc_refs_valid_token(f[8], PC_REF_ORIGIN_MAX)) return 0; strcpy(it->link_ref, f[8]); }
    it->kind = (unsigned char)kind; it->link = (unsigned char)link;
    strcpy(it->id, f[6]); strcpy(it->origin, f[7]);
    return 1;
}

/* ------------------------------------------------------------------------------------------------------ cursor file */

static void write_cursor_text(char *out, const char *inv, unsigned long processed, unsigned long nrec)
{
    char body[256];
    sprintf(body, "PCRC1 %s %lu %lu", inv, processed, nrec);
    sprintf(out, "%s %08lx\n", body, pc_crc32(0, body, strlen(body)) & 0xFFFFFFFFUL);
}

static int write_cursor(const pc_refs *r, unsigned long processed, unsigned long nrec)
{
    char text[300];
    write_cursor_text(text, r->inv, processed, nrec);
    return pc_fs_atomic_replace(r->cursor_path, text, strlen(text));
}

/* 0 ok; 1 missing; 2 corrupt/foreign/version (reason in *why) */
static int read_cursor(pc_refs *r, unsigned long *processed, unsigned long *nrec, pc_refs_rebuild_reason *why)
{
    char *buf, *p, *toks[5], *t;
    size_t len, i;
    int rc, nt = 0;
    unsigned long want = 0, got;
    rc = pc_fs_read_bounded(r->cursor_path, 1024, &buf, &len);
    if (rc == 1) { *why = PC_REBUILD_MISSING; return 1; }
    if (rc != 0) { *why = (rc == 2 ? PC_REBUILD_CORRUPT : PC_REBUILD_IO); return 2; }
    r->ctr.bytes_read += (unsigned long)len;
    if (len < 12 || buf[len - 1] != '\n') { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
    buf[len - 1] = '\0';
    p = buf;
    while (nt < 5 && next_tok(&p, &t)) toks[nt++] = t;
    if (nt != 5 || p != NULL || strlen(toks[4]) != 8) { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
    for (i = 0; i < 8; i++) {
        char c = toks[4][i];
        unsigned long d;
        if (c >= '0' && c <= '9') d = (unsigned long)(c - '0'); else if (c >= 'a' && c <= 'f') d = (unsigned long)(c - 'a' + 10); else { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
        want = (want << 4) | d;
    }
    {
        char body[256];
        if (strlen(toks[0]) + strlen(toks[1]) + strlen(toks[2]) + strlen(toks[3]) + 4 >= sizeof(body)) { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
        sprintf(body, "%s %s %s %s", toks[0], toks[1], toks[2], toks[3]);
        got = pc_crc32(0, body, strlen(body)) & 0xFFFFFFFFUL;
    }
    if (got != want) { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
    if (strcmp(toks[0], "PCRC1") != 0) { free(buf); *why = PC_REBUILD_VERSION; return 2; }
    if (strcmp(toks[1], r->inv) != 0) { free(buf); *why = PC_REBUILD_FOREIGN; return 2; }
    if (!parse_ul(toks[2], processed) || !parse_ul(toks[3], nrec)) { free(buf); *why = PC_REBUILD_CORRUPT; return 2; }
    free(buf);
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- open */

static void set_rebuild(pc_refs *r, pc_refs_rebuild_reason why)
{
    model_free(r);
    if (r->fd >= 0) { close(r->fd); r->fd = -1; }
    r->state = PC_REFS_STATE_REBUILD_NEEDED;
    r->why = why;
}

pc_refs_status pc_refs_open(const char *dir, const char *investigation_id, pc_refs **out)
{
    pc_refs *r;
    FILE *f;
    struct stat st;
    unsigned long cur_processed = 0, cur_nrec = 0, nrec = 0, maxseq = 0;
    pc_refs_rebuild_reason why = PC_REBUILD_NONE;
    char rec[REC_LEN];
    int rc, saw_header = 0, clean_tail = 0;
    if (out == NULL) return PC_REFS_E_ARG;
    *out = NULL;
    r = refs_alloc(dir, investigation_id);
    if (r == NULL) return PC_REFS_E_ARG;
    *out = r;
    rc = read_cursor(r, &cur_processed, &cur_nrec, &why);
    if (rc != 0) { set_rebuild(r, why); return PC_REFS_REBUILD_NEEDED; }
    if (stat(r->items_path, &st) != 0) { set_rebuild(r, errno == ENOENT ? PC_REBUILD_MISSING : PC_REBUILD_IO); return PC_REFS_REBUILD_NEEDED; }
    if (!S_ISREG(st.st_mode)) { set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
    f = fopen(r->items_path, "rb");
    if (f == NULL) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_REBUILD_NEEDED; }
    while (1) {
        size_t got = fread(rec, 1, REC_LEN, f);
        size_t body;
        if (got < REC_LEN && ferror(f)) { fclose(f); set_rebuild(r, PC_REBUILD_IO); return PC_REFS_REBUILD_NEEDED; }
        if (got == 0) break;
        if (got < REC_LEN) {                                   /* torn tail: a crash during an append.  Dropped; the tail is replayable. */
            clean_tail = 1;
            break;
        }
        r->ctr.records_read++; r->ctr.bytes_read += REC_LEN;
        body = check_record(rec);
        if (body == 0) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
        if (!saw_header) {
            char *p = rec, *t, *tk[4];
            int i;
            for (i = 0; i < 4; i++) { if (!next_tok(&p, &t)) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; } tk[i] = t; }
            if (p != NULL || strcmp(tk[0], "H") != 0) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
            if (strcmp(tk[1], "PCRH1") != 0) { fclose(f); set_rebuild(r, PC_REBUILD_VERSION); return PC_REFS_REBUILD_NEEDED; }
            if (strcmp(tk[2], r->inv) != 0) { fclose(f); set_rebuild(r, PC_REBUILD_FOREIGN); return PC_REFS_REBUILD_NEEDED; }
            if (strcmp(tk[3], "384") != 0) { fclose(f); set_rebuild(r, PC_REBUILD_VERSION); return PC_REFS_REBUILD_NEEDED; }
            saw_header = 1; nrec = 1;
            continue;
        } else {
            unsigned long ord;
            item_t it;
            if (!decode_record(rec, &ord, &it)) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
            if (ord == r->n) {
                if (r->n >= PC_REFS_MAX_ITEMS || !model_add(r, &it)) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
            } else if (ord < r->n) {
                item_t *old = &r->items[ord];
                if (old->kind != it.kind || strcmp(old->id, it.id) != 0 || strcmp(old->origin, it.origin) != 0 || old->seq_added != it.seq_added ||
                    it.seq_last < old->seq_last || it.link == PC_REF_LINK_NONE || !model_update(r, ord, &it)) { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
            } else { fclose(f); set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }
            if (it.seq_last > maxseq) maxseq = it.seq_last;
            nrec++;
        }
    }
    fclose(f);
    if (!saw_header || nrec < cur_nrec) { set_rebuild(r, PC_REBUILD_CORRUPT); return PC_REFS_REBUILD_NEEDED; }   /* records the cursor vouched for are gone */
    if (clean_tail) {
        if (truncate(r->items_path, (off_t)(nrec * REC_LEN)) != 0) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_REBUILD_NEEDED; }
        r->tail_repaired = 1;
    }
    r->fd = open(r->items_path, O_WRONLY | O_APPEND);
    if (r->fd < 0) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_REBUILD_NEEDED; }
    r->records_in_file = nrec;
    r->processed_seq = cur_processed;
    r->applied_seq = (maxseq > cur_processed) ? maxseq : cur_processed;
    r->content_seq = maxseq;
    r->state = PC_REFS_READY;
    return PC_REFS_OK;
}

static pc_refs_status create_files(const char *dir, const char *inv, pc_refs **out, int failIfExists)
{
    pc_refs *r;
    char rec[REC_LEN];
    struct stat st;
    (void)failIfExists;
    if (out == NULL) return PC_REFS_E_ARG;
    *out = NULL;
    r = refs_alloc(dir, inv);
    if (r == NULL) return PC_REFS_E_ARG;
    if (stat(r->items_path, &st) == 0 || stat(r->cursor_path, &st) == 0) { pc_refs_close(r); return PC_REFS_E_IO; }
    encode_header(rec, r->inv);
    if (pc_fs_atomic_replace(r->items_path, rec, REC_LEN) != 0) { pc_refs_close(r); return PC_REFS_E_IO; }
    if (write_cursor(r, 0, 1) != 0) { pc_refs_close(r); return PC_REFS_E_IO; }
    pc_refs_close(r);
    return pc_refs_open(dir, inv, out);
}

pc_refs_status pc_refs_initialize_new(const char *dir, const char *investigation_id, pc_refs **out)
{
    return create_files(dir, investigation_id, out, 1);
}

pc_refs_state pc_refs_get_state(const pc_refs *r) { return r->state; }
pc_refs_rebuild_reason pc_refs_rebuild_reason_of(const pc_refs *r) { return r->why; }
unsigned long pc_refs_processed_seq(const pc_refs *r) { return r->processed_seq; }
unsigned long pc_refs_applied_seq(const pc_refs *r) { return r->applied_seq; }

/* ------------------------------------------------------------------------------------------------------------- apply */

static pc_refs_status apply_core(pc_refs *r, const pc_ref_event *ev, int persist)
{
    long idx;
    item_t it;
    if (ev == NULL) return PC_REFS_E_ARG;
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    if (ev->seq == 0 || !pc_refs_valid_token(ev->id, PC_REF_ID_MAX) || !pc_refs_valid_token(ev->ref, PC_REF_ORIGIN_MAX)) return PC_REFS_E_ARG;
    idx = find_id(r, ev->id);
    if (ev->type == PC_REF_EV_ADD) {
        if (ev->kind < PC_REF_QUESTION || ev->kind > PC_REF_KIND_LAST) return PC_REFS_E_ARG;
        if (idx >= 0) {
            const item_t *o = &r->items[idx];
            if (o->seq_added == ev->seq && o->kind == (unsigned char)ev->kind && strcmp(o->origin, ev->ref) == 0) return PC_REFS_ALREADY_APPLIED;
            return PC_REFS_E_DUPLICATE;
        }
        if (ev->seq <= r->applied_seq) return PC_REFS_E_ORDER;
        if (r->n >= PC_REFS_MAX_ITEMS) return PC_REFS_E_FULL;
        memset(&it, 0, sizeof(it));
        it.seq_added = it.seq_last = ev->seq; it.kind = (unsigned char)ev->kind; it.link = PC_REF_LINK_NONE;
        strcpy(it.id, ev->id); strcpy(it.origin, ev->ref);
        if (persist) {
            char rec[REC_LEN];
            if (!encode_record(rec, (unsigned long)r->n, &it)) return PC_REFS_E_FULL;
            if (write(r->fd, rec, REC_LEN) != REC_LEN) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_E_IO; }
            r->ctr.records_written++; r->ctr.bytes_written += REC_LEN; r->records_in_file++;
        }
        if (!model_add(r, &it)) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_E_IO; }
    } else if (ev->type == PC_REF_EV_SUPERSEDE || ev->type == PC_REF_EV_REOPEN) {
        if (idx < 0) return PC_REFS_E_UNKNOWN_ID;
        it = r->items[idx];
        if (ev->seq <= it.seq_last) return PC_REFS_ALREADY_APPLIED;       /* tail replay of an event the log already holds */
        if (ev->seq <= r->applied_seq) return PC_REFS_E_ORDER;
        it.seq_last = ev->seq;
        it.link = (unsigned char)(ev->type == PC_REF_EV_SUPERSEDE ? PC_REF_LINK_SUPERSEDED : PC_REF_LINK_REOPENED);
        strcpy(it.link_ref, ev->ref);
        if (persist) {
            char rec[REC_LEN];
            if (!encode_record(rec, (unsigned long)idx, &it)) return PC_REFS_E_FULL;
            if (write(r->fd, rec, REC_LEN) != REC_LEN) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_E_IO; }
            r->ctr.records_written++; r->ctr.bytes_written += REC_LEN; r->records_in_file++;
        }
        if (!model_update(r, (size_t)idx, &it)) { set_rebuild(r, PC_REBUILD_IO); return PC_REFS_E_IO; }
    } else return PC_REFS_E_ARG;
    r->applied_seq = ev->seq;
    r->content_seq = ev->seq;
    r->ctr.events_applied++;
    return PC_REFS_OK;
}

pc_refs_status pc_refs_apply(pc_refs *r, const pc_ref_event *ev)
{
    if (r == NULL) return PC_REFS_E_ARG;
    return apply_core(r, ev, 1);
}

pc_refs_status pc_refs_checkpoint(pc_refs *r, unsigned long processed_seq)
{
    if (r == NULL) return PC_REFS_E_ARG;
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    if (processed_seq < r->processed_seq || processed_seq < r->applied_seq) return PC_REFS_E_ARG;   /* never behind what is in the log; never backwards */
#ifdef F_FULLFSYNC
    if (fcntl(r->fd, F_FULLFSYNC) != 0 && fsync(r->fd) != 0) return PC_REFS_E_IO;
#else
    if (fsync(r->fd) != 0) return PC_REFS_E_IO;
#endif
    if (write_cursor(r, processed_seq, r->records_in_file) != 0) return PC_REFS_E_IO;      /* order: items durable, THEN the cursor */
    r->processed_seq = processed_seq;
    r->applied_seq = processed_seq;
    return PC_REFS_OK;
}

/* ------------------------------------------------------------------------------------------------------------ queries */

pc_refs_status pc_refs_counts(const pc_refs *r, unsigned int kind_mask, size_t *open_out, size_t *total_out)
{
    int k;
    size_t o = 0, t = 0;
    if (r == NULL) return PC_REFS_E_ARG;
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    for (k = 1; k < NKIND; k++) if (kind_mask & PC_REF_BIT(k)) { o += r->nact[k]; t += (size_t)r->total_of_kind[k]; }
    if (open_out) *open_out = o;
    if (total_out) *total_out = t;
    return PC_REFS_OK;
}

static void export_item(const pc_refs *r, size_t ord, pc_ref_item *o)
{
    const item_t *it = &r->items[ord];
    o->ordinal = (unsigned long)ord; o->kind = (pc_ref_kind)it->kind; o->link = (pc_ref_link)it->link; o->open = (it->link != PC_REF_LINK_SUPERSEDED);
    o->seq_added = it->seq_added; o->seq_last = it->seq_last;
    strcpy(o->id, it->id); strcpy(o->origin, it->origin); strcpy(o->link_ref, it->link_ref);
}

pc_refs_status pc_refs_lookup(pc_refs *r, const char *id, pc_ref_item *out)
{
    long idx;
    if (r == NULL || id == NULL || out == NULL) return PC_REFS_E_ARG;
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    idx = find_id(r, id);
    if (idx < 0) return PC_REFS_E_UNKNOWN_ID;
    export_item(r, (size_t)idx, out);
    r->ctr.items_touched++;
    return PC_REFS_OK;
}

static void make_cursor(const pc_refs *r, unsigned int mask, unsigned long ord, char *out)
{
    char body[64], crcs[16], seq[3U * sizeof(unsigned long) + 16U];
    unsigned long crc;
    sprintf(body, "RF1.%u.%lu.%08lx", mask, ord, pc_crc32(0, r->inv, strlen(r->inv)) & 0xFFFFFFFFUL);
    /* an empty-turn checkpoint does not stale a page cursor; a reconstruction that changes any item does, even when
     * it reuses the same sequence (SCI-01, 16 Dec) */
    sprintf(seq, "%lu.%08lx", r->content_seq, projection_digest(r));
    crc=pc_crc32(0,seq,strlen(seq));
    sprintf(crcs, ".%08lx", pc_crc32(crc, body, strlen(body)) & 0xFFFFFFFFUL);
    strcpy(out, body); strcat(out, crcs);
}

static pc_refs_status parse_cursor(const pc_refs *r, unsigned int mask, const char *cur, unsigned long *ord)
{
    char want[PC_REFS_CURSOR_MAX];
    unsigned long m = 0, o = 0;
    const char *p = cur, *q; size_t bodyLen, i;
    if (strlen(cur) >= PC_REFS_CURSOR_MAX || strncmp(cur, "RF1.", 4) != 0) return PC_REFS_E_ARG;
    p += 4;
    for (q = p; *q >= '0' && *q <= '9'; q++) { unsigned long d=(unsigned long)(*q-'0'); if (m>(ULONG_MAX-d)/10UL) return PC_REFS_E_ARG; m=m*10UL+d; }
    if (q == p || *q != '.' || m != (unsigned long)mask) return PC_REFS_E_ARG;
    p = q + 1;
    for (q = p; *q >= '0' && *q <= '9'; q++) { unsigned long d=(unsigned long)(*q-'0'); if (o>(ULONG_MAX-d)/10UL) return PC_REFS_E_ARG; o=o*10UL+d; }
    if (q == p || *q != '.' || strlen(q)!=18U || q[9]!='.') return PC_REFS_E_ARG;
    for (i=1U;i<=17U;i++) if (i!=9U && !((q[i]>='0' && q[i]<='9') || (q[i]>='a' && q[i]<='f'))) return PC_REFS_E_ARG;
    make_cursor(r, mask, o, want);
    bodyLen=strlen(want)-9U;
    if (strlen(cur)!=strlen(want) || memcmp(want,cur,bodyLen)!=0) return PC_REFS_E_ARG;
    if (strcmp(want+bodyLen,cur+bodyLen)!=0) return PC_REFS_E_CURSOR;
    *ord = o;
    return PC_REFS_OK;
}

pc_refs_status pc_refs_page_open(pc_refs *r, unsigned int kind_mask, const char *cursor, size_t max_items, pc_ref_item *out, size_t out_cap, pc_refs_page *page)
{
    size_t idx[NKIND], got = 0;
    unsigned long start = 0;
    int k;
    if (r == NULL || out == NULL || page == NULL || kind_mask == 0 || (kind_mask & ~((1U << NKIND) - 2U)) != 0 || max_items == 0) return PC_REFS_E_ARG;
    memset(page, 0, sizeof(*page));
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    if (max_items > PC_REFS_PAGE_MAX) max_items = PC_REFS_PAGE_MAX;
    if (max_items > out_cap) max_items = out_cap;
    if (max_items == 0) return PC_REFS_E_ARG;
    if (cursor != NULL && cursor[0] != '\0') { pc_refs_status st=parse_cursor(r,kind_mask,cursor,&start); if (st!=PC_REFS_OK) return st; }
    pc_refs_counts(r, kind_mask, &page->total_open, &page->total_items);
    for (k = 1; k < NKIND; k++) idx[k] = (kind_mask & PC_REF_BIT(k)) ? act_lower_bound(r, k, start) : (size_t)-1;
    while (got < max_items) {
        int best = 0;
        size_t bestord = 0;
        for (k = 1; k < NKIND; k++) {
            if (idx[k] == (size_t)-1 || idx[k] >= r->nact[k]) continue;
            if (best == 0 || r->act[k][idx[k]] < bestord) { best = k; bestord = r->act[k][idx[k]]; }
        }
        if (best == 0) break;
        export_item(r, bestord, &out[got++]);
        idx[best]++;
    }
    page->returned = got;
    r->ctr.items_touched += (unsigned long)got;
    {   /* more? the next smallest ordinal across the mask */
        int best = 0;
        size_t bestord = 0;
        for (k = 1; k < NKIND; k++) {
            if (idx[k] == (size_t)-1 || idx[k] >= r->nact[k]) continue;
            if (best == 0 || r->act[k][idx[k]] < bestord) { best = k; bestord = r->act[k][idx[k]]; }
        }
        if (best != 0) { page->has_more = 1; make_cursor(r, kind_mask, (unsigned long)bestord, page->next_cursor); }
    }
    return PC_REFS_OK;
}

static const char *kind_name(pc_ref_kind k)
{
    switch (k) {
    case PC_REF_QUESTION: return "QUESTION";
    case PC_REF_REQUIREMENT: return "REQUIREMENT";
    case PC_REF_DEPENDENCY: return "DEPENDENCY";
    case PC_REF_CONTRADICTION: return "CONTRADICTION";
    case PC_REF_RESULT: return "RESULT";
    case PC_REF_BRIEF: return "BRIEF";
    case PC_REF_SCI_REVISION: return "SCI_REVISION";
    }
    return "?";
}

const char *pc_ref_source_name(pc_ref_source_state st)
{
    switch (st) {
    case PC_REF_SRC_NOT_READ: return "NOT_READ";
    case PC_REF_SRC_VERIFIED: return "VERIFIED";
    case PC_REF_SRC_UNAVAILABLE: return "UNAVAILABLE";
    case PC_REF_SRC_HOST_DEFECT: return "HOST_DEFECT";
    }
    return "?";
}

static int unresolved_kind(pc_ref_kind k)
{
    return k == PC_REF_QUESTION || k == PC_REF_REQUIREMENT || k == PC_REF_DEPENDENCY || k == PC_REF_CONTRADICTION;
}

pc_refs_status pc_refs_set_source(pc_refs *r, pc_ref_kind kind, pc_ref_source_state state, const char *reason, const char *owner_ref)
{
    pc_ref_source *d;
    if (r == NULL || !unresolved_kind(kind) || state < PC_REF_SRC_NOT_READ || state > PC_REF_SRC_HOST_DEFECT) return PC_REFS_E_ARG;
    if (reason != NULL && reason[0] != '\0' && !pc_refs_valid_token(reason, PC_REF_ID_MAX)) return PC_REFS_E_ARG;
    if (owner_ref != NULL && owner_ref[0] != '\0' && !pc_refs_valid_token(owner_ref, PC_REF_ORIGIN_MAX)) return PC_REFS_E_ARG;
    /* a non-VERIFIED receipt must say why: an unexplained UNAVAILABLE / HOST_DEFECT is itself an error */
    if ((state == PC_REF_SRC_UNAVAILABLE || state == PC_REF_SRC_HOST_DEFECT) && (reason == NULL || reason[0] == '\0')) return PC_REFS_E_ARG;
    d = &r->src[kind];
    memset(d, 0, sizeof(*d));
    d->state = state;
    if (state != PC_REF_SRC_VERIFIED && state != PC_REF_SRC_NOT_READ && reason != NULL) strcpy(d->reason, reason);
    if (owner_ref != NULL) strcpy(d->owner_ref, owner_ref);
    return PC_REFS_OK;
}

pc_refs_status pc_refs_get_source(const pc_refs *r, pc_ref_kind kind, pc_ref_source *out)
{
    if (r == NULL || out == NULL || !unresolved_kind(kind)) return PC_REFS_E_ARG;
    *out = r->src[kind];
    return PC_REFS_OK;
}

pc_refs_status pc_refs_plan_owner_facts(pc_refs *r, pc_ref_kind kind, pc_ref_source_state source, const char *reason, const char *owner_ref,
                                        const pc_ref_owner_fact *facts, size_t nfacts, unsigned long seq_first,
                                        pc_ref_event *out, size_t cap, size_t *nout)
{
    size_t i, j, n = 0;
    pc_refs_status st;
    if (nout != NULL) *nout = 0;
    if (r == NULL || nout == NULL || !unresolved_kind(kind) || (nfacts > 0 && facts == NULL) || (cap > 0 && out == NULL) ||
        source == PC_REF_SRC_NOT_READ || seq_first == 0) return PC_REFS_E_ARG;
    if (r->state != PC_REFS_READY) return PC_REFS_REBUILD_NEEDED;
    if (source == PC_REF_SRC_HOST_DEFECT) return pc_refs_set_source(r, kind, source, reason, owner_ref);   /* facts of a failed read are not used */
    if (source != PC_REF_SRC_VERIFIED && source != PC_REF_SRC_UNAVAILABLE) return PC_REFS_E_ARG;
    if (source == PC_REF_SRC_UNAVAILABLE && (reason == NULL || reason[0] == '\0')) return PC_REFS_E_ARG;
    if (seq_first <= r->applied_seq) return PC_REFS_E_ORDER;
    for (i = 0; i < nfacts; i++) {
        long idx;
        const pc_ref_owner_fact *f = &facts[i];
        if (!pc_refs_valid_token(f->id, PC_REF_ID_MAX) || (f->state != PC_REF_FACT_LIVE && f->state != PC_REF_FACT_CLOSED)) return PC_REFS_E_ARG;
        if (f->state == PC_REF_FACT_LIVE && !pc_refs_valid_token(f->ref, PC_REF_ORIGIN_MAX)) return PC_REFS_E_ARG;
        if (f->state == PC_REF_FACT_CLOSED && !pc_refs_valid_token(f->link_ref, PC_REF_ORIGIN_MAX)) return PC_REFS_E_ARG;
        for (j = 0; j < i; j++) if (strcmp(facts[j].id, f->id) == 0) return PC_REFS_E_ARG;   /* two facts about one id in one read */
        idx = find_id(r, f->id);
        if (idx >= 0 && r->items[idx].kind != (unsigned char)kind) return PC_REFS_E_DUPLICATE;
        if (idx < 0 && f->state == PC_REF_FACT_CLOSED) continue;
        if (idx < 0 || (idx >= 0 && r->items[idx].link == PC_REF_LINK_SUPERSEDED && f->state == PC_REF_FACT_LIVE) ||
            (idx >= 0 && r->items[idx].link != PC_REF_LINK_SUPERSEDED && f->state == PC_REF_FACT_CLOSED)) {
            pc_ref_event *e;
            if (n >= cap) return PC_REFS_E_FULL;     /* nothing is silently dropped: the caller must split or declare a defect */
            e = &out[n++];
            memset(e, 0, sizeof(*e));
            e->seq = seq_first + (unsigned long)(n - 1);
            strcpy(e->id, f->id);
            if (idx < 0) { e->type = PC_REF_EV_ADD; e->kind = kind; strcpy(e->ref, f->ref); }
            else if (f->state == PC_REF_FACT_CLOSED) { e->type = PC_REF_EV_SUPERSEDE; strcpy(e->ref, f->link_ref); }
            else { e->type = PC_REF_EV_REOPEN; strcpy(e->ref, f->ref); }
        }
    }
    st = pc_refs_set_source(r, kind, source, reason, owner_ref);
    if (st != PC_REFS_OK) return st;
    *nout = n;
    return PC_REFS_OK;
}

static void source_line(const pc_refs *r, int k, char *line, size_t cap)
{
    const pc_ref_source *s = &r->src[k];
    char buf[400];
    switch (s->state) {
    case PC_REF_SRC_VERIFIED:
        sprintf(buf, "  source %s: VERIFIED at the owner%s%s\n", kind_name((pc_ref_kind)k), s->owner_ref[0] ? " " : "", s->owner_ref);
        break;
    case PC_REF_SRC_UNAVAILABLE:
        sprintf(buf, "  source %s: UNAVAILABLE (%s)\n", kind_name((pc_ref_kind)k), s->reason);
        break;
    case PC_REF_SRC_HOST_DEFECT:
        sprintf(buf, "  source %s: HOST DEFECT (%s)\n", kind_name((pc_ref_kind)k), s->reason);
        break;
    default:
        sprintf(buf, "  source %s: NOT READ\n", kind_name((pc_ref_kind)k));
        break;
    }
    strncpy(line, buf, cap - 1); line[cap - 1] = '\0';
}

size_t pc_refs_render_context(pc_refs *r, unsigned int kind_mask, const char *cursor, size_t max_items, char *out, size_t cap)
{
    pc_ref_item items[PC_REFS_PAGE_MAX];
    pc_refs_page page;
    pc_refs_status st;
    char line[512], head[400], tail[200], srcs[1700];
    size_t at = 0, shown = 0, i, reserve = 220;
    int k, all_verified = 1;
    if (r == NULL || out == NULL || cap < 64) return 0;
    out[0] = '\0';
    st = pc_refs_page_open(r, kind_mask, cursor, max_items, items, PC_REFS_PAGE_MAX, &page);
    if (st == PC_REFS_REBUILD_NEEDED) {
        sprintf(line, "REFERENCE PROJECTION UNAVAILABLE: REBUILD NEEDED (%s). Unresolved questions, requirements, dependencies and contradictions cannot be listed from it; this is NOT an empty list. The owner attempts recovery automatically.\n",
                pc_refs_rebuild_reason_name(r->why));
        if (strlen(line) + 1 > cap) return 0;
        strcpy(out, line);
        return strlen(out);
    }
    if (st != PC_REFS_OK) {
        sprintf(line, "REFERENCE PAGE REFUSED (%s).\n", pc_refs_status_name(st));
        if (strlen(line) + 1 > cap) return 0;
        strcpy(out, line);
        return strlen(out);
    }
    sprintf(head, "UNRESOLVED REFERENCES: %lu open", (unsigned long)page.total_open);
    {
        char part[64];
        int first = 1;
        strcat(head, " (");
        for (k = 1; k < PC_REF_KIND_LAST + 1; k++) {
            if (!(kind_mask & PC_REF_BIT(k))) continue;
            sprintf(part, "%s%s %lu", first ? "" : ", ", kind_name((pc_ref_kind)k), (unsigned long)r->nact[k]);
            if (strlen(head) + strlen(part) + 4 < sizeof(head)) strcat(head, part);
            first = 0;
        }
        strcat(head, ")");
    }
    strcat(head, ". Navigation references to durable originals, not statuses; read the original before relying on one.\n");
    /* what each owner read established, per kind: absence of an item is never presented as 'verified none' without a VERIFIED receipt */
    srcs[0] = '\0';
    for (k = 1; k < PC_REF_KIND_LAST + 1; k++) {
        if (!(kind_mask & PC_REF_BIT(k)) || !unresolved_kind((pc_ref_kind)k)) continue;
        if (r->src[k].state != PC_REF_SRC_VERIFIED) all_verified = 0;
        source_line(r, k, line, sizeof(line));
        if (strlen(srcs) + strlen(line) + 1 < sizeof(srcs)) strcat(srcs, line);
    }
    if (!all_verified) strcat(srcs, "  A kind not VERIFIED has no 'none': an empty list for it means the owner has not said (UNAVAILABLE/NOT READ) or its read failed (HOST DEFECT).\n");
    if (strlen(head) + strlen(srcs) + reserve + 1 > cap) return 0;
    strcpy(out, head); strcat(out, srcs); at = strlen(out);
    for (i = 0; i < page.returned; i++) {
        size_t n;
        sprintf(line, "  [%s] %s origin=%s%s%s%s\n", kind_name(items[i].kind), items[i].id, items[i].origin,
                items[i].link == PC_REF_LINK_REOPENED ? " reopened-by=" : "", items[i].link == PC_REF_LINK_REOPENED ? items[i].link_ref : "", "");
        n = strlen(line);
        if (at + n + reserve + 1 > cap) break;
        memcpy(out + at, line, n + 1); at += n; shown++;
    }
    if (shown < page.returned) {      /* the buffer, not the data, ended the page: continue at the first item not shown */
        page.has_more = 1;
        make_cursor(r, kind_mask, items[shown].ordinal, page.next_cursor);
    }
    if (page.has_more) {
        unsigned long remaining = (unsigned long)page.total_open;
        /* items before this page are not counted here; the handle is authoritative */
        sprintf(tail, "MORE UNRESOLVED REFERENCES NOT SHOWN (%lu shown this page of %lu open); continue with handle %s\n", (unsigned long)shown, remaining, page.next_cursor);
        strcpy(out + at, tail);
    } else if (page.total_open == 0) {
        strcpy(out + at, all_verified ? "  (none open)\n" : "  (no open item is recorded; for a kind whose source is not VERIFIED that is NOT 'none')\n");
    }
    return strlen(out);
}

/* ------------------------------------------------------------------------------------------------------------ rebuild */

pc_refs_status pc_refs_rebuild(const char *dir, const char *investigation_id, pc_refs_enum_fn next, void *context, pc_refs **out)
{
    pc_refs *m;
    pc_ref_event ev;
    unsigned long events = 0, last = 0;
    char tmp_path[1200];
    FILE *f;
    char rec[REC_LEN];
    size_t i;
    int er;
    pc_refs_status st;
    pc_refs *opened = NULL;
    if (out == NULL || next == NULL) return PC_REFS_E_ARG;
    *out = NULL;
    m = refs_alloc(dir, investigation_id);
    if (m == NULL) return PC_REFS_E_ARG;
    m->state = PC_REFS_READY;
    while ((er = next(context, &ev)) == 1) {
        st = apply_core(m, &ev, 0);
        events++;
        if (st != PC_REFS_OK && st != PC_REFS_ALREADY_APPLIED) { pc_refs_close(m); return (st == PC_REFS_E_ORDER || st == PC_REFS_E_DUPLICATE || st == PC_REFS_E_UNKNOWN_ID) ? st : PC_REFS_E_ARG; }
        if (ev.seq > last) last = ev.seq;
    }
    if (er != 0) { pc_refs_close(m); return PC_REFS_E_IO; }
    sprintf(tmp_path, "%s.new", m->items_path);
    f = fopen(tmp_path, "wb");
    if (f == NULL) { pc_refs_close(m); return PC_REFS_E_IO; }
    encode_header(rec, m->inv);
    if (fwrite(rec, 1, REC_LEN, f) != REC_LEN) { fclose(f); unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_IO; }
    for (i = 0; i < m->n; i++) {
        if (!encode_record(rec, (unsigned long)i, &m->items[i])) { fclose(f); unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_FULL; }
        if (fwrite(rec, 1, REC_LEN, f) != REC_LEN) { fclose(f); unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_IO; }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0 || fclose(f) != 0) { unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_IO; }
    /* an interrupted rebuild must still read as REBUILD_NEEDED: remove the cursor FIRST, install items, then write the cursor */
    if (unlink(m->cursor_path) != 0 && errno != ENOENT) { unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_IO; }
    if (rename(tmp_path, m->items_path) != 0) { unlink(tmp_path); pc_refs_close(m); return PC_REFS_E_IO; }
    if (write_cursor(m, last, (unsigned long)m->n + 1UL) != 0) { pc_refs_close(m); return PC_REFS_E_IO; }
    pc_refs_close(m);
    st = pc_refs_open(dir, investigation_id, &opened);
    if (st != PC_REFS_OK) { *out = opened; return st; }
    opened->ctr.rebuild_events = events;
    *out = opened;
    return PC_REFS_OK;
}
