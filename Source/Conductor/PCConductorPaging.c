/*
 * PCConductorPaging.c -- see PCConductorPaging.h.  C89 (GCC 4.0): no VLAs, no stdint, no long long.
 */
#include "PCConductorPaging.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

pc_io_counters pc_io_stats;
#ifdef PC_CONDUCTOR_TESTING
int pc_fs_test_crash_stage = 0;
#endif

/* ------------------------------------------------------------------------------------------------------------ SHA-256 */

#define M32 0xFFFFFFFFUL
typedef struct { unsigned long h[8]; unsigned char buf[64]; size_t used; unsigned long len_lo, len_hi; } sha_ctx;
static const unsigned long K256[64] = {
 0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
 0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
 0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
 0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
 0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
 0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
 0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
 0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL };
#define ROR(x, n) ((((x) >> (n)) | ((x) << (32 - (n)))) & M32)

static void sha_block(sha_ctx *c, const unsigned char *p)
{
    unsigned long w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = ((unsigned long)p[i*4] << 24) | ((unsigned long)p[i*4+1] << 16) | ((unsigned long)p[i*4+2] << 8) | (unsigned long)p[i*4+3];
    for (i = 16; i < 64; i++) {
        unsigned long s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        unsigned long s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & M32;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        unsigned long S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        unsigned long ch = (e & f) ^ ((~e & M32) & g);
        unsigned long S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        unsigned long mj = (a & b) ^ (a & cc) ^ (b & cc);
        t1 = (h + S1 + ch + K256[i] + w[i]) & M32;
        t2 = (S0 + mj) & M32;
        h = g; g = f; f = e; e = (d + t1) & M32; d = cc; cc = b; b = a; a = (t1 + t2) & M32;
    }
    c->h[0] = (c->h[0] + a) & M32; c->h[1] = (c->h[1] + b) & M32; c->h[2] = (c->h[2] + cc) & M32; c->h[3] = (c->h[3] + d) & M32;
    c->h[4] = (c->h[4] + e) & M32; c->h[5] = (c->h[5] + f) & M32; c->h[6] = (c->h[6] + g) & M32; c->h[7] = (c->h[7] + h) & M32;
}

static void sha_init(sha_ctx *c)
{
    static const unsigned long iv[8] = { 0x6a09e667UL,0xbb67ae85UL,0x3c6ef372UL,0xa54ff53aUL,0x510e527fUL,0x9b05688cUL,0x1f83d9abUL,0x5be0cd19UL };
    memcpy(c->h, iv, sizeof(iv)); c->used = 0; c->len_lo = 0; c->len_hi = 0;
}

static void sha_update(sha_ctx *c, const unsigned char *p, size_t n)
{
    unsigned long add_lo = (unsigned long)n & M32;
    c->len_lo = (c->len_lo + add_lo) & M32;
    if (c->len_lo < add_lo) c->len_hi++;
    while (n > 0) {
        size_t take = 64 - c->used;
        if (take > n) take = n;
        memcpy(c->buf + c->used, p, take);
        c->used += take; p += take; n -= take;
        if (c->used == 64) { sha_block(c, c->buf); c->used = 0; }
    }
}

static void sha_final(sha_ctx *c, char out[PC_SHA256_HEX])
{
    unsigned char pad[72], lenb[8];
    size_t padn;
    unsigned long bits_lo = (c->len_lo << 3) & M32, bits_hi = ((c->len_hi << 3) | (c->len_lo >> 29)) & M32;
    int i;
    static const char hex[] = "0123456789abcdef";
    memset(pad, 0, sizeof(pad)); pad[0] = 0x80;
    padn = (c->used < 56) ? (56 - c->used) : (120 - c->used);
    lenb[0] = (unsigned char)(bits_hi >> 24); lenb[1] = (unsigned char)(bits_hi >> 16); lenb[2] = (unsigned char)(bits_hi >> 8); lenb[3] = (unsigned char)bits_hi;
    lenb[4] = (unsigned char)(bits_lo >> 24); lenb[5] = (unsigned char)(bits_lo >> 16); lenb[6] = (unsigned char)(bits_lo >> 8); lenb[7] = (unsigned char)bits_lo;
    sha_update(c, pad, padn);
    sha_update(c, lenb, 8);
    for (i = 0; i < 8; i++) {
        int s;
        for (s = 0; s < 8; s++) out[i * 8 + s] = hex[(c->h[i] >> (28 - 4 * s)) & 0xF];
    }
    out[64] = '\0';
}

void pc_sha256_hex(const void *data, size_t len, char out[PC_SHA256_HEX])
{
    sha_ctx c;
    sha_init(&c); sha_update(&c, (const unsigned char *)data, len); sha_final(&c, out);
}

/* ------------------------------------------------------------------------------------------------------------- CRC-32 */

unsigned long pc_crc32(unsigned long crc, const void *data, size_t len)
{
    static unsigned long table[256];
    static int ready = 0;
    const unsigned char *p = (const unsigned char *)data;
    if (!ready) {
        unsigned long i, k, c;
        for (i = 0; i < 256; i++) { c = i; for (k = 0; k < 8; k++) c = (c & 1UL) ? (0xEDB88320UL ^ (c >> 1)) : (c >> 1); table[i] = c; }
        ready = 1;
    }
    crc = (crc ^ M32) & M32;
    while (len--) crc = table[(crc ^ *p++) & 0xFFUL] ^ (crc >> 8);
    return (crc ^ M32) & M32;
}

/* ------------------------------------------------------------------------------------------------------ file primitives */

static int fsync_dir_of(const char *path)
{
    char dir[1024];
    const char *slash = strrchr(path, '/');
    int fd, rc;
    if (slash == NULL) strcpy(dir, ".");
    else if (slash == path) strcpy(dir, "/");
    else { size_t n = (size_t)(slash - path); if (n >= sizeof(dir)) return -1; memcpy(dir, path, n); dir[n] = '\0'; }
    fd = open(dir, O_RDONLY);
    if (fd < 0) return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

static int flush_fd(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
    return fsync(fd);
}

static int write_all(int fd, const unsigned char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        if (w == 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

int pc_fs_atomic_replace(const char *path, const void *data, size_t len)
{
    char tmp[1100];
    int fd;
    if (path == NULL || (data == NULL && len > 0) || strlen(path) + 5 > sizeof(tmp)) return -1;
    strcpy(tmp, path); strcat(tmp, ".tmp");
    unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return -1;
#ifdef PC_CONDUCTOR_TESTING
    if (pc_fs_test_crash_stage == 2) { if (len > 1) (void)write_all(fd, (const unsigned char *)data, len / 2); close(fd); return -1; }
#endif
    if (write_all(fd, (const unsigned char *)data, len) != 0 || flush_fd(fd) != 0) { close(fd); unlink(tmp); return -1; }
    pc_io_stats.bytes_written += (unsigned long)len;
    if (close(fd) != 0) { unlink(tmp); return -1; }
#ifdef PC_CONDUCTOR_TESTING
    if (pc_fs_test_crash_stage == 1) return -1;
#endif
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
#ifdef PC_CONDUCTOR_TESTING
    if (pc_fs_test_crash_stage == 3) return -1;
#endif
    if (fsync_dir_of(path) != 0) return -1;
    return 0;
}

/* open a regular, single-link, non-symlink file; fills st (from fstat of the opened descriptor). -1 missing, -2 other */
static int open_plain(const char *path, int *fd_out, struct stat *st)
{
    struct stat before;
    int fd, flags = O_RDONLY;
    if (lstat(path, &before) != 0) return (errno == ENOENT ? -1 : -2);
    if (!S_ISREG(before.st_mode) || before.st_nlink != 1) return -2;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    fd = open(path, flags);
    if (fd < 0) return (errno == ENOENT ? -1 : -2);
    if (fstat(fd, st) != 0 || st->st_dev != before.st_dev || st->st_ino != before.st_ino || !S_ISREG(st->st_mode) || st->st_nlink != 1) { close(fd); return -2; }
    pc_io_stats.files_opened++;
    *fd_out = fd;
    return 0;
}

static int read_all_fd(int fd, unsigned char *p, size_t n)
{
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) return -1;
        p += r; n -= (size_t)r; pc_io_stats.bytes_read += (unsigned long)r;
    }
    return 0;
}

static int bounded_size_status(off_t size, size_t max, size_t *len)
{
    if (size < 0) return 3;
    if ((off_t)(size_t)size != size || (size_t)size == (size_t)-1) { *len=(size_t)-1; return 2; }
    *len=(size_t)size;
    return (*len>max ? 2 : 0);
}

int pc_fs_read_bounded(const char *path, size_t max, char **buf, size_t *len)
{
    struct stat st, after;
    int fd, rc;
    char *b;
    if (path == NULL || buf == NULL || len == NULL) return 3;
    *buf = NULL; *len = 0;
    rc = open_plain(path, &fd, &st);
    if (rc == -1) return 1;
    if (rc != 0) return 3;
    rc=bounded_size_status(st.st_size,max,len);
    if (rc!=0) { close(fd); return rc; }
    b = (char *)malloc((size_t)st.st_size + 1);
    if (b == NULL) { close(fd); return 3; }
    if (read_all_fd(fd, (unsigned char *)b, (size_t)st.st_size) != 0 || fstat(fd, &after) != 0 || after.st_size != st.st_size ||
        after.st_mtime != st.st_mtime || after.st_ino != st.st_ino) { free(b); close(fd); return 3; }
    close(fd);
    b[st.st_size] = '\0';
    *buf = b; *len = (size_t)st.st_size;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- UTF-8 */

#define CONT(b) (((b) & 0xC0) == 0x80)

/* Length of the unit at p (avail >= 1 bytes readable; the caller guarantees avail >= 4 unless at end of data).  *valid = 1 for a
 * strictly valid multibyte or ASCII sequence, 0 for a lone invalid byte (length 1). */
static size_t utf8_unit(const unsigned char *p, size_t avail, int *valid)
{
    unsigned char b = p[0], lo = 0x80, hi = 0xBF;
    size_t need, i;
    *valid = 1;
    if (b < 0x80) return 1;
    if (b >= 0xC2 && b <= 0xDF) need = 1;
    else if (b >= 0xE0 && b <= 0xEF) { need = 2; if (b == 0xE0) lo = 0xA0; if (b == 0xED) hi = 0x9F; }
    else if (b >= 0xF0 && b <= 0xF4) { need = 3; if (b == 0xF0) lo = 0x90; if (b == 0xF4) hi = 0x8F; }
    else { *valid = 0; return 1; }
    if (avail < need + 1) { *valid = 0; return 1; }
    if (p[1] < lo || p[1] > hi) { *valid = 0; return 1; }
    for (i = 2; i <= need; i++) if (!CONT(p[i])) { *valid = 0; return 1; }
    return need + 1;
}

int pc_utf8_valid(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t at = 0;
    while (at < n) {
        int v;
        size_t u = utf8_unit(p + at, n - at, &v);
        if (!v) return 0;
        at += u;
    }
    return 1;
}

/* ------------------------------------------------------------------------------------------------------------- paging */

const char *pc_page_status_name(pc_page_status s)
{
    switch (s) {
    case PC_PAGE_OK: return "OK";
    case PC_PAGE_E_ARG: return "ARG";
    case PC_PAGE_E_OPEN: return "OPEN";
    case PC_PAGE_E_TOO_LARGE: return "TOO_LARGE";
    case PC_PAGE_E_RACE: return "RACE";
    case PC_PAGE_E_DIGEST_MISMATCH: return "DIGEST_MISMATCH";
    case PC_PAGE_E_CURSOR_INVALID: return "CURSOR_INVALID";
    case PC_PAGE_E_CURSOR_STALE: return "CURSOR_STALE";
    case PC_PAGE_E_IO: return "IO";
    }
    return "?";
}

static int hex64_ok(const char *s)
{
    size_t i;
    if (s == NULL || strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

static int parse_cursor(const char *cur, unsigned long *off, unsigned long *total, char dig16[17])
{
    unsigned long o = 0, t = 0, crc, want;
    const char *p = cur, *q;
    size_t i;
    char body[PC_PAGE_CURSOR_MAX];
    if (strncmp(p, "PG1.", 4) != 0) return 0;
    p += 4;
    for (q = p; *q >= '0' && *q <= '9'; q++) { unsigned long digit=(unsigned long)(*q-'0'); if (o > (ULONG_MAX-digit)/10UL) return 0; o = o*10UL+digit; }
    if (q == p || *q != '.') return 0;
    p = q + 1;
    for (q = p; *q >= '0' && *q <= '9'; q++) { unsigned long digit=(unsigned long)(*q-'0'); if (t > (ULONG_MAX-digit)/10UL) return 0; t = t*10UL+digit; }
    if (q == p || *q != '.') return 0;
    p = q + 1;
    if (strlen(p) != 25U) return 0; /* sixteen hex digits, a separator, and eight checksum digits */
    for (i = 0; i < 16; i++) if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'))) return 0;
    memcpy(dig16, p, 16); dig16[16] = '\0';
    p += 16;
    if (*p != '.') return 0;
    p++;
    if (strlen(p) != 8) return 0;
    crc = 0;
    for (i = 0; i < 8; i++) {
        char c = p[i];
        unsigned long d;
        if (c >= '0' && c <= '9') d = (unsigned long)(c - '0'); else if (c >= 'a' && c <= 'f') d = (unsigned long)(c - 'a' + 10); else return 0;
        crc = (crc << 4) | d;
    }
    i = (size_t)(p - cur) - 1;           /* the checksum covers everything before the last '.' */
    if (i >= sizeof(body)) return 0;
    memcpy(body, cur, i); body[i] = '\0';
    want = pc_crc32(0, body, i);
    if (want != crc || o > t) return 0;
    *off = o; *total = t;
    return 1;
}

typedef struct {
    unsigned char chunk[65536 + 8];
    size_t have;
} chunk_buf;

static pc_page_status pc_page_read_source(const char *path, const void *memory, size_t memory_len, const char *expected_sha256, const char *cursor, size_t max_bytes,
                            char *out, size_t out_cap, pc_page_info *info)
{
    struct stat st, after;
    sha_ctx sc;
    chunk_buf *cb;
    int fd = -1, rc, eof = 0, page_open = 0, page_closed = 0, boundary = 0, have_cursor = 0;
    size_t memory_pos = 0U;
    unsigned long source_len = 0UL;
    unsigned long want_off = 0, cur_total = 0, pos = 0, page_len = 0, invalid_total = 0, next_off = 0, page_start = 0;
    unsigned int flags = 0;
    char dig16[17], hex[PC_SHA256_HEX], body[PC_PAGE_CURSOR_MAX];
    size_t used = 0;
    pc_page_status result = PC_PAGE_OK;
    if (info != NULL) memset(info, 0, sizeof(*info));
    if (out != NULL && out_cap > 0) out[0] = '\0';
    if ((path == NULL && memory == NULL && memory_len != 0U) || out == NULL || info == NULL || max_bytes < PC_PAGE_MIN_BYTES || out_cap < PC_PAGE_MIN_BYTES + 1) return PC_PAGE_E_ARG;
    if (expected_sha256 != NULL && !hex64_ok(expected_sha256)) return PC_PAGE_E_ARG;
    if (max_bytes > PC_PAGE_MAX_BYTES) { max_bytes = PC_PAGE_MAX_BYTES; flags |= PC_PAGE_F_CLAMPED; }
    if (max_bytes > out_cap - 1) { max_bytes = out_cap - 1; flags |= PC_PAGE_F_CLAMPED; }
    if (cursor != NULL && cursor[0] != '\0') {
        if (strlen(cursor) >= PC_PAGE_CURSOR_MAX || !parse_cursor(cursor, &want_off, &cur_total, dig16)) return PC_PAGE_E_CURSOR_INVALID;
        have_cursor = 1;
    }
    if (path != NULL) {
        rc = open_plain(path, &fd, &st);
        if (rc != 0) return PC_PAGE_E_OPEN;
        if (st.st_size < 0) { close(fd); return PC_PAGE_E_OPEN; }
        if ((off_t)(unsigned long)st.st_size != st.st_size) { close(fd); return PC_PAGE_E_TOO_LARGE; }
        source_len=(unsigned long)st.st_size;
    } else {
        if ((size_t)(unsigned long)memory_len != memory_len) return PC_PAGE_E_TOO_LARGE;
        source_len=(unsigned long)memory_len;
    }
    info->total_bytes = source_len;
    cb = (chunk_buf *)malloc(sizeof(*cb));
    if (cb == NULL) { if (fd>=0) close(fd); return PC_PAGE_E_IO; }
    cb->have = 0;
    sha_init(&sc);
    if (!have_cursor) want_off = 0;
    while (1) {
        /* top up the buffer */
        while (!eof && cb->have < 65536) {
            ssize_t r;
            if (fd>=0) r=read(fd, cb->chunk + cb->have, 65536 - cb->have);
            else {
                size_t remaining=memory_len-memory_pos, take=65536U-cb->have;
                if (take>remaining) take=remaining;
                if (take>0U) memcpy(cb->chunk+cb->have,(const unsigned char *)memory+memory_pos,take);
                memory_pos+=take; r=(ssize_t)take;
            }
            if (r < 0) { if (errno == EINTR) continue; result = PC_PAGE_E_IO; goto done; }
            if (r == 0) { eof = 1; break; }
            sha_update(&sc, cb->chunk + cb->have, (size_t)r);
            if (fd >= 0) pc_io_stats.bytes_read += (unsigned long)r;
            pc_io_stats.bytes_hashed += (unsigned long)r;
            cb->have += (size_t)r;
            if (pos > info->total_bytes || (unsigned long)(cb->have - used) > info->total_bytes - pos) { result = PC_PAGE_E_RACE; goto done; }
        }
        /* decode complete units */
        while (used < cb->have && (cb->have - used >= 4 || eof)) {
            int v;
            size_t u = utf8_unit(cb->chunk + used, cb->have - used, &v);
            if (pos == want_off) { boundary = 1; page_open = 1; page_start = pos; }
            if (!v) invalid_total++;
            if (page_open && !page_closed) {
                if (page_len + (unsigned long)u <= (unsigned long)max_bytes) {
                    memcpy(out + page_len, cb->chunk + used, u);
                    page_len += (unsigned long)u;
                    if (!v) flags |= PC_PAGE_F_INVALID_UTF8_IN_PAGE; else if (u > 1) flags |= PC_PAGE_F_MULTIBYTE_IN_PAGE;
                } else { page_closed = 1; next_off = pos; }
            }
            used += u; pos += (unsigned long)u;
        }
        if (eof && used >= cb->have) break;
        if (used > 0) { memmove(cb->chunk, cb->chunk + used, cb->have - used); cb->have -= used; used = 0; }
    }
    if (pos == want_off) boundary = 1;       /* offset at end of data: valid only for an empty payload or as a no-op position */
    if (pos != source_len) { result = PC_PAGE_E_RACE; goto done; }
    if (fd>=0 && (fstat(fd, &after) != 0 || after.st_size != st.st_size || after.st_mtime != st.st_mtime || after.st_ino != st.st_ino)) { result = PC_PAGE_E_RACE; goto done; }
    sha_final(&sc, hex);
    memcpy(info->sha256, hex, PC_SHA256_HEX);
    if (expected_sha256 != NULL) {
        if (strcmp(expected_sha256, hex) != 0) { result = PC_PAGE_E_DIGEST_MISMATCH; goto done; }
        info->digest_status = PC_DIGEST_VERIFIED;
    } else info->digest_status = PC_DIGEST_UNBOUND_LEGACY;
    if (have_cursor) {
        if (cur_total != source_len || strncmp(dig16, hex, 16) != 0) { result = PC_PAGE_E_CURSOR_STALE; goto done; }
        if (!boundary || (want_off == pos && pos != 0)) { result = PC_PAGE_E_CURSOR_INVALID; goto done; }   /* mid-unit, or nothing left */
    }
    if (!page_closed) next_off = pos;
    if (invalid_total > 0) flags |= PC_PAGE_F_PAYLOAD_INVALID_UTF8;
    info->offset = page_start;
    info->length = page_len;
    info->next_offset = next_off;
    info->has_more = (next_off < source_len);
    info->complete = (page_start == 0UL && !info->has_more);
    info->flags = flags;
    out[page_len] = '\0';
    if (info->has_more) {
        sprintf(body, "PG1.%lu.%lu.%.16s", next_off, source_len, hex);
        {
            char crcs[16];
            sprintf(crcs, ".%08lx", pc_crc32(0, body, strlen(body)) & 0xFFFFFFFFUL);
            strcpy(info->next_cursor, body);          /* body is at most ~45 bytes, so this always fits */
            strcat(info->next_cursor, crcs);
        }
    } else info->next_cursor[0] = '\0';
done:
    if (fd>=0) close(fd);
    free(cb);
    if (result != PC_PAGE_OK) {
        unsigned long total = info->total_bytes;
        char saved[PC_SHA256_HEX];
        memcpy(saved, info->sha256, sizeof(saved));
        memset(info, 0, sizeof(*info));
        info->total_bytes = total;
        if (result == PC_PAGE_E_DIGEST_MISMATCH || result == PC_PAGE_E_CURSOR_STALE) memcpy(info->sha256, saved, sizeof(saved));   /* the digest actually computed, for the report */
        out[0] = '\0';
    }
    return result;
}

pc_page_status pc_page_read(const char *path, const char *expected_sha256, const char *cursor, size_t max_bytes,
                            char *out, size_t out_cap, pc_page_info *info)
{
    if (path==NULL) return PC_PAGE_E_ARG;
    return pc_page_read_source(path,NULL,0U,expected_sha256,cursor,max_bytes,out,out_cap,info);
}

pc_page_status pc_page_read_memory(const void *data, size_t length, const char *expected_sha256, const char *cursor, size_t max_bytes,
                                   char *out, size_t out_cap, pc_page_info *info)
{
    return pc_page_read_source(NULL,data,length,expected_sha256,cursor,max_bytes,out,out_cap,info);
}

size_t pc_page_describe(const char *handle, const pc_page_info *info, char *out, size_t cap)
{
    char tmp[640];
    size_t n;
    if (handle == NULL || info == NULL || out == NULL || cap == 0 || strlen(handle) > 96) return 0;
    sprintf(tmp, "RETAINED RESULT %s: total %lu bytes, sha256 %s (%s). Showing bytes %lu-%lu. %s%s%s",
            handle, info->total_bytes, info->sha256[0] ? info->sha256 : "(not computed)",
            info->digest_status == PC_DIGEST_VERIFIED ? "digest verified against the committed record" : "LEGACY record: digest NOT verified against any committed record",
            info->offset, info->next_offset,
            info->complete ? "This is the COMPLETE payload." : "This is NOT the complete payload.",
            info->has_more ? " Continue with cursor " : "", info->has_more ? info->next_cursor : "");
    if ((info->flags & PC_PAGE_F_INVALID_UTF8_IN_PAGE) != 0) strcat(tmp, " [page contains bytes that are not valid UTF-8, returned verbatim]");
    n = strlen(tmp);
    if (n + 1 > cap) { out[0] = '\0'; return 0; }
    memcpy(out, tmp, n + 1);
    return n;
}

/* Selective, bounded legacy-refusal reader. This is not a general JSON API.
 * It checks the complete grammar and digest while retaining only selected
 * top-level/result scalar fields. Incomplete strings are disclosed. */
#define RF_N 25
#define RF_CAP 1152
#define RF_DEPTH 96
static const char *rf_names[RF_N] = {"ok","action","capability","code","message","error","outcomeClass","outcome_class","replayed","replay_origin","mutation","provenance","disposition","invariant","emitter","complete","truncated","has_more","byte_limited","warning","limit_reason","limitation","status","failure","scope"};
typedef struct {
    int fd, have, at, io_error, look, has_look;
    unsigned char buf[32768]; sha_ctx sha; unsigned long read_len;
    char value[2][RF_N][RF_CAP]; unsigned char present[2][RF_N], clipped[2][RF_N];
    int omitted, saw_result;
} rf_reader;
static int rf_get_raw(rf_reader *r)
{
    if (r->at==r->have) {
        ssize_t n;
        do { n=read(r->fd,r->buf,sizeof(r->buf)); } while(n<0 && errno==EINTR);
        if(n<0) { r->io_error=1; return -1; }
        if(n==0) return -1;
        if (r->read_len>ULONG_MAX-(unsigned long)n) { r->io_error=1; return -1; }
        r->read_len+=(unsigned long)n; pc_io_stats.bytes_read+=(unsigned long)n; pc_io_stats.bytes_hashed+=(unsigned long)n;
        sha_update(&r->sha,r->buf,(size_t)n); r->at=0; r->have=(int)n;
    }
    return r->buf[r->at++];
}
static int rf_peek(rf_reader *r) { if(!r->has_look) {r->look=rf_get_raw(r);r->has_look=1;} return r->look; }
static int rf_get(rf_reader *r) { int c=rf_peek(r);r->has_look=0;return c; }
static void rf_ws(rf_reader *r) { int c; while((c=rf_peek(r))==' ' || c=='\t' || c=='\r' || c=='\n') (void)rf_get(r); }
static int rf_hex(int c) { return (c>='0'&&c<='9') || (c>='a'&&c<='f') || (c>='A'&&c<='F'); }
static unsigned int rf_hexval(int c) { return (unsigned int)(c<='9'?c-'0':(c<='F'?c-'A'+10:c-'a'+10)); }
static int rf_append(char *out,size_t *n,const unsigned char *v,size_t count,int *clip)
{
    if(out==NULL || *clip) return 1;
    if(*n+count>=RF_CAP-48U) { *clip=1; return 1; }
    memcpy(out+*n,v,count);*n+=count;return 1;
}
/* Values are digest-bound to a preceding full pager validation of UTF-8. */
static int rf_string(rf_reader *r,char *out,int *clipped,int key)
{
    size_t n=0; int clip=0,c; unsigned char unit[16];
    if(rf_get(r)!='"') return 0;
    if(out && !key) rf_append(out,&n,(const unsigned char *)"\"",1,&clip);
    while((c=rf_get(r))>=0 && c!='"') {
        size_t count=1,i; unit[0]=(unsigned char)c;
        if(c<0x20) return 0;
        if(c=='\\') {
            c=rf_get(r); if(c<0) return 0; unit[1]=(unsigned char)c;count=2;
            if(c=='u') {
                unsigned int cp=0,low=0;
                for(i=0;i<4;i++) { c=rf_get(r);if(!rf_hex(c)) return 0;cp=(cp<<4)|rf_hexval(c);unit[count++]=(unsigned char)c; }
                if(cp>=0xdc00U && cp<=0xdfffU) return 0;
                if(cp>=0xd800U && cp<=0xdbffU) {
                    if(rf_get(r)!='\\' || rf_get(r)!='u') return 0;
                    unit[count++]='\\';unit[count++]='u';
                    for(i=0;i<4;i++){c=rf_get(r);if(!rf_hex(c))return 0;low=(low<<4)|rf_hexval(c);unit[count++]=(unsigned char)c;}
                    if(low<0xdc00U || low>0xdfffU)return 0;
                }
            }
            else if(c!='"' && c!='\\' && c!='/' && c!='b' && c!='f' && c!='n' && c!='r' && c!='t') return 0;
            /* Root/result keys are compared without decoding. Refuse escaped
             * spellings there rather than misidentify a key or duplicate. */
            if(key) return 0;
        } else if(c>=0x80) {
            if(key) return 0;
            count=(c>=0xf0?4:(c>=0xe0?3:(c>=0xc2?2:1)));
            for(i=1;i<count;i++) { c=rf_get(r);if(c<0) return 0;unit[i]=(unsigned char)c; }
        }
        rf_append(out,&n,unit,count,&clip);
    }
    if(c!='"') return 0;
    if(out) {
        if(key) { if(clip) return 0;out[n]='\0'; }
        else { if(clip) { static const char suffix[]="... [diagnostic truncated; retrieve original]";memcpy(out+n,suffix,sizeof(suffix)-1);n+=sizeof(suffix)-1; } out[n++]='"';out[n]='\0'; }
    }
    if(clipped) *clipped=clip;
    return 1;
}
static int rf_value(rf_reader *r,int depth,int mode,int slot);
static int rf_object(rf_reader *r,int depth,int mode)
{
    int c,slot,i; char key[RF_CAP];
    if(rf_get(r)!='{' || depth>RF_DEPTH) return 0;
    rf_ws(r); if(rf_peek(r)=='}') {rf_get(r);return 1;}
    for(;;) {
        if(!rf_string(r,mode?key:NULL,NULL,mode!=0)) return 0;
        rf_ws(r);if(rf_get(r)!=':') return 0;rf_ws(r);
        slot=-1; if(mode) for(i=0;i<RF_N;i++) if(strcmp(key,rf_names[i])==0) {slot=i;break;}
        if(mode==1 && strcmp(key,"result")==0) {if(r->saw_result)return 0;r->saw_result=1;}
        if(slot>=0) { if(r->present[mode-1][slot]) return 0;r->present[mode-1][slot]=1; }
        if(!rf_value(r,depth+1,(mode==1 && strcmp(key,"result")==0)?2:0,slot<0?-1:(mode-1)*RF_N+slot)) return 0;
        rf_ws(r);c=rf_get(r);if(c=='}') return 1;if(c!=',') return 0;rf_ws(r);
    }
}
static int rf_array(rf_reader *r,int depth)
{
    int c;if(rf_get(r)!='[' || depth>RF_DEPTH) return 0;rf_ws(r);if(rf_peek(r)==']'){rf_get(r);return 1;}
    for(;;) {if(!rf_value(r,depth+1,0,-1))return 0;rf_ws(r);c=rf_get(r);if(c==']')return 1;if(c!=',')return 0;rf_ws(r);}
}
static int rf_digit(int c) {return c>='0'&&c<='9';}
static int rf_value(rf_reader *r,int depth,int mode,int slot)
{
    int c=rf_peek(r), clip=0;size_t n=0;char *out=slot>=0?r->value[slot/RF_N][slot%RF_N]:NULL;
    if(depth>RF_DEPTH) return 0;
    if(c=='{') {if(slot>=0)r->omitted=1;return rf_object(r,depth,mode);}
    if(c=='[') {if(slot>=0)r->omitted=1;return rf_array(r,depth);}
    if(c=='"') {
        int ok=rf_string(r,out,&clip,0);
        if(slot>=0) {
            int field=slot%RF_N;
            r->clipped[slot/RF_N][field]=(unsigned char)clip;
            /* Never turn a clipped machine identity/status into a purported
             * exact value. Only human-readable diagnostics may be excerpted. */
            if(clip && field!=4 && field!=5 && field!=19 && field!=21) return 0;
        }
        return ok;
    }
    if(c=='t'||c=='f'||c=='n') {
        const char *lit=(c=='t'?"true":(c=='f'?"false":"null")),*p=lit;
        while(*p) {c=rf_get(r);if(c!=*p++)return 0;{unsigned char b=(unsigned char)c;rf_append(out,&n,&b,1,&clip);}}
    } else {
        if(c=='-') {unsigned char b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);c=rf_peek(r);}
        if(c=='0') {unsigned char b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);if(rf_digit(rf_peek(r)))return 0;}
        else if(c>='1'&&c<='9') {do {unsigned char b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);}while(rf_digit(rf_peek(r)));}
        else return 0;
        if(rf_peek(r)=='.') {unsigned char b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);if(!rf_digit(rf_peek(r)))return 0;do {b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);}while(rf_digit(rf_peek(r)));}
        c=rf_peek(r);if(c=='e'||c=='E') {unsigned char b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);c=rf_peek(r);if(c=='+'||c=='-'){b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);}if(!rf_digit(rf_peek(r)))return 0;do{b=(unsigned char)rf_get(r);rf_append(out,&n,&b,1,&clip);}while(rf_digit(rf_peek(r)));}
    }
    if(clip)return 0;if(out)out[n]='\0';return 1;
}
static int rf_write(char *out,size_t cap,size_t *used,const char *s)
{
    size_t n=strlen(s);if(n>=cap-*used)return 0;memcpy(out+*used,s,n);*used+=n;out[*used]='\0';return 1;
}
pc_page_status pc_page_legacy_refusal(const char *path,const char *expected,unsigned long length,char *out,size_t cap)
{
    rf_reader *r;struct stat before,after;int fd,rc,ok,i,j,comma;size_t used=0;char hex[PC_SHA256_HEX];pc_page_status status=PC_PAGE_E_IO;
    if(out && cap)out[0]='\0';if(!path||!hex64_ok(expected)||!out||cap==0)return PC_PAGE_E_ARG;
    rc=open_plain(path,&fd,&before);if(rc!=0)return PC_PAGE_E_OPEN;
    if(before.st_size<0 || (off_t)(unsigned long)before.st_size!=before.st_size) {close(fd);return PC_PAGE_E_TOO_LARGE;}
    if((unsigned long)before.st_size!=length){close(fd);return PC_PAGE_E_RACE;}
    r=(rf_reader *)calloc(1,sizeof(*r));if(!r){close(fd);return PC_PAGE_E_IO;}r->fd=fd;sha_init(&r->sha);
    rf_ws(r);ok=rf_object(r,1,1);rf_ws(r);if(rf_get(r)!=-1 || r->io_error)ok=0;
    if(fstat(fd,&after)!=0 || after.st_size!=before.st_size || after.st_mtime!=before.st_mtime || after.st_ino!=before.st_ino || r->read_len!=length) {status=PC_PAGE_E_RACE;goto finish;}
    sha_final(&r->sha,hex);if(strcmp(hex,expected)!=0){status=PC_PAGE_E_DIGEST_MISMATCH;goto finish;}
    if(!ok || !r->present[0][0] || strcmp(r->value[0][0],"false")!=0)goto finish;
    if(!rf_write(out,cap,&used,"{"))goto finish;
    for(j=0;j<2;j++) {
        if(j && !rf_write(out,cap,&used,",\"result\":{"))goto finish;
        comma=0;
        for(i=0;i<RF_N;i++) if(r->present[j][i] && r->value[j][i][0]) {
            if(comma++ && !rf_write(out,cap,&used,","))goto finish;
            if(!rf_write(out,cap,&used,"\"") || !rf_write(out,cap,&used,rf_names[i]) || !rf_write(out,cap,&used,"\":") || !rf_write(out,cap,&used,r->value[j][i]))goto finish;
        }
        if(j && !rf_write(out,cap,&used,"}"))goto finish;
    }
    if(!rf_write(out,cap,&used,"}"))goto finish;
    status=PC_PAGE_OK;
finish:
    if(status!=PC_PAGE_OK)out[0]='\0';free(r);close(fd);return status;
}
