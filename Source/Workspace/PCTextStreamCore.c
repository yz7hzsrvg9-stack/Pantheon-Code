/* IR1 T-02 / T-01 — see PCTextStreamCore.h. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "PCTextStreamCore.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pthread.h>
#include <time.h>
#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

size_t pc_ts_utf8_safe_prefix_length(const unsigned char *bytes, size_t length)
{
    size_t lead, back=0U, need;
    if (bytes==NULL || length==0U) return length;
    lead=length;
    while (lead>0U && back<4U && (bytes[lead-1U]&0xc0U)==0x80U) { lead--; back++; }
    if (lead==0U) return length;
    lead--;
    if (bytes[lead]<0x80U) return length;
    if (bytes[lead]>=0xc2U && bytes[lead]<=0xdfU) need=2U;
    else if (bytes[lead]>=0xe0U && bytes[lead]<=0xefU) need=3U;
    else if (bytes[lead]>=0xf0U && bytes[lead]<=0xf4U) need=4U;
    else return length;
    if (length-lead>1U && ((bytes[lead]==0xe0U && bytes[lead+1U]<0xa0U) ||
        (bytes[lead]==0xedU && bytes[lead+1U]>=0xa0U) ||
        (bytes[lead]==0xf0U && bytes[lead+1U]<0x90U) ||
        (bytes[lead]==0xf4U && bytes[lead+1U]>=0x90U))) return length;
    return length-lead>=need ? length : lead;
}

size_t pc_ts_utf8_safe_tail_start(const unsigned char *bytes, size_t length, size_t start)
{
    size_t lead, n, i; unsigned char c;
    if (bytes==NULL || start==0U || start>=length || (bytes[start]&0xc0U)!=0x80U) return start;
    lead=start;
    while (lead>0U && start-lead<3U && (bytes[lead]&0xc0U)==0x80U) lead--;
    c=bytes[lead];
    if (c>=0xc2U && c<=0xdfU) n=2U;
    else if (c>=0xe0U && c<=0xefU) n=3U;
    else if (c>=0xf0U && c<=0xf4U) n=4U;
    else return start;
    if (lead+n>length || lead+n<=start) return start;
    for (i=lead+1U; i<lead+n; i++) if ((bytes[i]&0xc0U)!=0x80U) return start;
    if ((c==0xe0U && bytes[lead+1U]<0xa0U) || (c==0xedU && bytes[lead+1U]>=0xa0U) ||
        (c==0xf0U && bytes[lead+1U]<0x90U) || (c==0xf4U && bytes[lead+1U]>=0x90U)) return start;
    return lead+n;
}

#define PC_TS_CACHE_SLOTS 4

typedef struct {
    int used;
    dev_t dev; ino_t ino; off_t size; time_t mtime; time_t ctime;
    time_t built;                   /* Rev5 closure (W1-29-003): wall-clock second the index was built (read began) */
    unsigned long total_lines;
    int ascii, logical_lines;
    unsigned long long *offsets;    /* offsets[k] = byte offset of line k*STRIDE+1 */
    size_t count;
    unsigned long stamp;
} pc_ts_index;

static pthread_mutex_t pc_ts_lock = PTHREAD_MUTEX_INITIALIZER;
static pc_ts_index pc_ts_cache[PC_TS_CACHE_SLOTS];
static unsigned long pc_ts_clock = 0UL;

static void pc_ts_err(char *err, size_t cap, const char *msg)
{
    if (err != NULL && cap > 0) { strncpy(err, msg, cap - 1); err[cap - 1] = '\0'; }
}


static ssize_t pc_ts_read_full(int fd, char *buf, size_t want)
{
    size_t got = 0;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static int pc_ts_open_regular(const char *path, struct stat *st)
{
    struct stat before;
    int fd;
    if (path == NULL || lstat(path, &before) != 0 || !S_ISREG(before.st_mode)) return -1;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_ino != before.st_ino || st->st_dev != before.st_dev) {
        (void)close(fd); return -1;
    }
    return fd;
}

int pc_ts_looks_binary(const char *path)
{
    struct stat st;
    char buf[8192];
    ssize_t n, i;
    int fd = pc_ts_open_regular(path, &st);
    if (fd < 0) return -1;
    n = pc_ts_read_full(fd, buf, sizeof(buf));
    (void)close(fd);
    if (n < 0) return -1;
    for (i = 0; i < n; i++) if (buf[i] == '\0') return 1;
    return 0;
}

/* Build the sparse index by one sequential pass.  Returns 0 or -1. */
static int pc_ts_build_index(int fd, pc_ts_index *ix)
{
    char *buf = (char *)malloc(PC_TS_CHUNK);
    unsigned long line = 1UL;
    unsigned long long pos = 0ULL;
    size_t cap = 64;
    ssize_t n, i;
    int pending_cr = 0;
    if (buf == NULL) return -1;
    ix->offsets = (unsigned long long *)malloc(cap * sizeof(unsigned long long));
    if (ix->offsets == NULL) { free(buf); return -1; }
    ix->offsets[0] = 0ULL; ix->count = 1;
    ix->ascii = 1; ix->logical_lines = 1;
    if (lseek(fd, 0, SEEK_SET) < 0) { free(buf); return -1; }
    while ((n = pc_ts_read_full(fd, buf, PC_TS_CHUNK)) > 0) {
        for (i = 0; i < n; i++) {
            unsigned char c = (unsigned char)buf[i];
            if (c == 0U || c >= 128U) ix->ascii = 0;
            if (pending_cr && c != '\n') ix->logical_lines = 0;
            pending_cr = (c == '\r');
            if (buf[i] != '\n') continue;
            line++;
            if ((line - 1UL) % PC_TS_INDEX_STRIDE == 0UL) {
                if (ix->count == cap) {
                    unsigned long long *g = (unsigned long long *)realloc(ix->offsets, cap * 2 * sizeof(unsigned long long));
                    if (g == NULL) { free(buf); return -1; }
                    ix->offsets = g; cap *= 2;
                }
                ix->offsets[ix->count++] = pos + (unsigned long long)i + 1ULL;
            }
        }
        pos += (unsigned long long)n;
    }
    free(buf);
    if (n < 0) return -1;
    if (pending_cr) ix->logical_lines = 0;
    ix->total_lines = line;
    return 0;
}

/* A cached index is reused only for the same (dev, inode, size, mtime, ctime) and only if a sampled checkpoint still
 * follows a '\n' (guards a same-size rewrite within one timestamp tick).  Any append changes size: rebuilt. */
static int pc_ts_index_still_valid(int fd, const pc_ts_index *ix)
{
    char c;
    size_t k = ix->count - 1;
    if (k == 0) return 1;
    if (pread(fd, &c, 1, (off_t)(ix->offsets[k] - 1ULL)) != 1) return 0;
    return c == '\n';
}

/* Copies the index for `st` into *out (caller frees out->offsets).  *reused reports a cache hit. */
static int pc_ts_get_index(int fd, const struct stat *st, pc_ts_index *out, int *reused)
{
    int i, victim = 0;
    pc_ts_index fresh;
    *reused = 0;
    pthread_mutex_lock(&pc_ts_lock);
    for (i = 0; i < PC_TS_CACHE_SLOTS; i++) {
        pc_ts_index *c = &pc_ts_cache[i];
        /* Rev5 closure (Haiku W1-29-003): the stat identity has one-second granularity (HFS+), so an index built in the same second
         * as the file's last change cannot tell a later same-second, same-size rewrite from the file it read ("racy" entry, as in
         * git's index).  Such an entry is never reused; it is rebuilt, and a rebuild in a later second is trusted.  ctime is used
         * because no user call can set it back. */
        if (c->used && c->dev == st->st_dev && c->ino == st->st_ino && c->size == st->st_size &&
            c->mtime == st->st_mtime && c->ctime == st->st_ctime && c->ctime < c->built && c->mtime < c->built &&
            pc_ts_index_still_valid(fd, c)) {
            *out = *c;
            out->offsets = (unsigned long long *)malloc(c->count * sizeof(unsigned long long));
            if (out->offsets == NULL) { pthread_mutex_unlock(&pc_ts_lock); return -1; }
            memcpy(out->offsets, c->offsets, c->count * sizeof(unsigned long long));
            c->stamp = ++pc_ts_clock;
            pthread_mutex_unlock(&pc_ts_lock);
            *reused = 1;
            return 0;
        }
    }
    pthread_mutex_unlock(&pc_ts_lock);
    memset(&fresh, 0, sizeof(fresh));
    fresh.built = time(NULL);   /* before the first byte is read */
    if (pc_ts_build_index(fd, &fresh) != 0) { free(fresh.offsets); return -1; }
    fresh.used = 1; fresh.dev = st->st_dev; fresh.ino = st->st_ino; fresh.size = st->st_size;
    fresh.mtime = st->st_mtime; fresh.ctime = st->st_ctime;
    *out = fresh;
    out->offsets = (unsigned long long *)malloc(fresh.count * sizeof(unsigned long long));
    if (out->offsets == NULL) { free(fresh.offsets); return -1; }
    memcpy(out->offsets, fresh.offsets, fresh.count * sizeof(unsigned long long));
    pthread_mutex_lock(&pc_ts_lock);
    for (i = 0; i < PC_TS_CACHE_SLOTS; i++) {
        if (!pc_ts_cache[i].used) { victim = i; break; }
        if (pc_ts_cache[i].stamp < pc_ts_cache[victim].stamp) victim = i;
    }
    free(pc_ts_cache[victim].offsets);
    fresh.stamp = ++pc_ts_clock;
    pc_ts_cache[victim] = fresh;
    pthread_mutex_unlock(&pc_ts_lock);
    return 0;
}

typedef struct { char *p; size_t len, cap, max; int full; } pc_ts_out;

static int pc_ts_out_append(pc_ts_out *o, const char *s, size_t n)
{
    if (o->len + n + 1 > o->max) { o->full = 1; return 0; }
    if (o->len + n + 1 > o->cap) {
        size_t nc = o->cap ? o->cap : 4096;
        char *g;
        while (nc < o->len + n + 1) nc *= 2;
        if (nc > o->max) nc = o->max;
        g = (char *)realloc(o->p, nc);
        if (g == NULL) return -1;
        o->p = g; o->cap = nc;
    }
    memcpy(o->p + o->len, s, n); o->len += n; o->p[o->len] = '\0';
    return 1;
}

/* Escape one byte as an indivisible display unit and charge rendered bytes. */
static int pc_ts_append_escaped(pc_ts_out *o, unsigned char c, size_t *linelen, int *skipping)
{
    static const char hex[] = "0123456789ABCDEF";
    static const char mark[] = " ...[line truncated]";
    char rendered[4]; size_t count=1U;
    if (*skipping) return 1;
    if (c==0U || c>=128U || c=='\r') {
        rendered[0]='\\'; rendered[1]='x'; rendered[2]=hex[c>>4]; rendered[3]=hex[c&15U]; count=4U;
    } else if (c=='\\') { rendered[0]='\\'; rendered[1]='\\'; count=2U; }
    else rendered[0]=(char)c;
    if (*linelen-1U+count>PC_TS_ROW_CAP) {
        int result=pc_ts_out_append(o,mark,sizeof(mark)-1U);
        if (result>0) *skipping=1;
        return result;
    }
    { int result=pc_ts_out_append(o,rendered,count); if (result>0) *linelen+=count; return result; }
}

static int pc_ts_read_range_opened(int fd, const struct stat *opened, unsigned long start_line, unsigned long line_count, int from_end,
                                   size_t max_bytes, pc_ts_range *out, char *err, size_t errcap, int *cause)
{
    pc_ts_index ix;
    pc_ts_out o;
    char *buf = NULL;
    char prefix[32];
    unsigned long line, end_line;
    size_t k, linelen = 0;
    int reused = 0, rc = -1, skipping_rest = 0, escaped = 0, pending_cr = 0;
    ssize_t n=0, i;

    if (out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ix, 0, sizeof(ix));
    memset(&o, 0, sizeof(o));
    if (line_count == 0UL) line_count = 1UL;
    if (max_bytes < 1024) max_bytes = 1024;
    o.max = max_bytes;
    if(cause)*cause=PC_TS_CAUSE_HOST;
    if (pc_ts_get_index(fd, opened, &ix, &reused) != 0) { pc_ts_err(err, errcap, "could not index the file"); goto done; }
    escaped = (!ix.ascii || !ix.logical_lines);
    if (escaped && (unsigned long long)opened->st_size <= PC_TS_RANGE_STREAM_THRESHOLD) { if(cause)*cause=PC_TS_CAUSE_INPUT; pc_ts_err(err,errcap,"streamed line interpretation is unavailable for this text"); goto done; }
    out->byte_lf_escaped = escaped;
    if (from_end) start_line = (ix.total_lines > line_count ? ix.total_lines - line_count + 1UL : 1UL);
    if (start_line == 0UL) start_line = 1UL;
    if (start_line > ix.total_lines) { if(cause)*cause=PC_TS_CAUSE_INPUT; pc_ts_err(err, errcap, "start_line is beyond the end of the file"); goto done; }
    end_line = start_line + line_count - 1UL;
    if (end_line > ix.total_lines || end_line < start_line) end_line = ix.total_lines;
    k = (size_t)((start_line - 1UL) / PC_TS_INDEX_STRIDE);
    if (k >= ix.count) k = ix.count - 1;
    line = (unsigned long)k * PC_TS_INDEX_STRIDE + 1UL;
    if (lseek(fd, (off_t)ix.offsets[k], SEEK_SET) < 0) { pc_ts_err(err, errcap, "seek failed"); goto done; }
    buf = (char *)malloc(PC_TS_CHUNK);
    if (buf == NULL) { pc_ts_err(err, errcap, "out of memory"); goto done; }
    out->start_line = start_line;
    out->end_line = start_line - 1UL;
    /* one pass from the checkpoint: skip to start_line, then emit rows until end_line or max_bytes */
    while (line <= end_line && !o.full && (n = pc_ts_read_full(fd, buf, PC_TS_CHUNK)) > 0) {
        for (i = 0; i < n && line <= end_line; i++) {
            char c = buf[i];
            if (line < start_line) { if (c == '\n') line++; continue; }
            if (linelen == 0 && !skipping_rest) {
                int pn = snprintf(prefix, sizeof(prefix), "%lu: ", line);
                if (pc_ts_out_append(&o, prefix, (size_t)pn) <= 0) { if (o.full) break; pc_ts_err(err, errcap, "out of memory"); goto done; }
                linelen = 1;   /* prefix written */
            }
            if (escaped && pending_cr) {
                pending_cr=0;
                if (c!='\n' && pc_ts_append_escaped(&o,'\r',&linelen,&skipping_rest)<=0) {
                    if (o.full) break; pc_ts_err(err,errcap,"out of memory"); goto done;
                }
            }
            if (c == '\n') {
                if (!escaped && o.len > 0 && o.p[o.len - 1] == '\r') { o.len--; o.p[o.len] = '\0'; }
                if (pc_ts_out_append(&o, "\n", 1) <= 0) { if (o.full) break; pc_ts_err(err, errcap, "out of memory"); goto done; }
                out->end_line = line;
                line++; linelen = 0; skipping_rest = 0;
                continue;
            }
            if (skipping_rest) continue;
            if (escaped) {
                if (c=='\r') { pending_cr=1; continue; }
                if (pc_ts_append_escaped(&o,(unsigned char)c,&linelen,&skipping_rest)<=0) {
                    if (o.full) break; pc_ts_err(err,errcap,"out of memory"); goto done;
                }
                continue;
            }
            if (++linelen > PC_TS_ROW_CAP + 1U) {
                static const char mark[] = " ...[line truncated]";
                unsigned char boundary[6]; size_t prior=(o.len<3U ? o.len : 3U);
                off_t current=lseek(fd,0,SEEK_CUR); ssize_t look;
                if (current<0 || current<(off_t)n) { pc_ts_err(err,errcap,"seek failed"); goto done; }
                memcpy(boundary,o.p+o.len-prior,prior);
                do { look=pread(fd,boundary+prior,3U,current-(off_t)n+(off_t)i); } while (look<0 && errno==EINTR);
                if (look<0) { pc_ts_err(err,errcap,"read failed"); goto done; }
                if (pc_ts_utf8_safe_tail_start(boundary,prior+(size_t)look,prior)>prior) {
                    size_t keep=pc_ts_utf8_safe_prefix_length(boundary,prior);
                    o.len-=prior-keep; o.p[o.len]='\0';
                }
                if (pc_ts_out_append(&o, mark, sizeof(mark) - 1) <= 0) { if (o.full) break; pc_ts_err(err, errcap, "out of memory"); goto done; }
                skipping_rest = 1;
                continue;
            }
            if (pc_ts_out_append(&o, &c, 1) <= 0) { if (o.full) break; pc_ts_err(err, errcap, "out of memory"); goto done; }
        }
    }
    if (n < 0) { pc_ts_err(err, errcap, "read failed"); goto done; }
    if (escaped && pending_cr && !o.full && line >= start_line && line <= end_line) {
        if (pc_ts_append_escaped(&o,'\r',&linelen,&skipping_rest)<=0 && !o.full) { pc_ts_err(err,errcap,"out of memory"); goto done; }
    }
    /* the final line has no '\n' terminator */
    if (!o.full && line >= start_line && line <= end_line && line == ix.total_lines) {
        if (linelen == 0) {            /* an empty final line (the file ends in '\n') is still a row */
            int pn = snprintf(prefix, sizeof(prefix), "%lu: ", line);
            if (pc_ts_out_append(&o, prefix, (size_t)pn) < 0) { pc_ts_err(err, errcap, "out of memory"); goto done; }
        } else if (!escaped && o.len > 0 && o.p[o.len - 1] == '\r') { o.len--; o.p[o.len] = '\0'; }
        if (pc_ts_out_append(&o, "\n", 1) > 0) out->end_line = line;
    }
    if (o.full && o.len > 0) {      /* drop a partial row: the output holds whole rows only */
        char *nl = NULL; size_t j = o.len;
        while (j > 0) { if (o.p[j - 1] == '\n') { nl = o.p + j - 1; break; } j--; }
        o.len = (nl != NULL ? (size_t)(nl - o.p) + 1 : 0); if (o.p) o.p[o.len] = '\0';
    }
    if (o.p == NULL) { o.p = (char *)malloc(1); if (o.p == NULL) goto done; o.p[0] = '\0'; }
    if (out->end_line < out->start_line && o.full) {
        if(cause)*cause=PC_TS_CAUSE_INPUT; pc_ts_err(err, errcap, "max_bytes is too small for one line"); free(o.p); o.p = NULL; goto done;
    }
    out->text = o.p; out->text_len = o.len; o.p = NULL;
    out->total_lines = ix.total_lines;
    out->has_more = (out->end_line < ix.total_lines);
    out->byte_limited = o.full;
    out->index_reused = reused;
    rc = 0;
done:
    free(o.p); free(buf); free(ix.offsets);
    return rc;
}


int pc_ts_read_range_checked(const char *path, const struct stat *before, unsigned long start_line,
                            unsigned long line_count, int from_end, size_t max_bytes, pc_ts_range *out,
                            char *err, size_t errcap, int *cause)
{
    struct stat opened, after, current; int fd, rc=-1, saved; char head[8192]; ssize_t n, i;
    if(cause)*cause=PC_TS_CAUSE_UNKNOWN;
    if(path==NULL || before==NULL || out==NULL) return -1;
    memset(out,0,sizeof(*out));
    fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0) { saved=errno; if(cause && (saved==EACCES || saved==EPERM))*cause=PC_TS_CAUSE_ENVIRONMENT; pc_ts_err(err,errcap,"not a readable regular file"); return -1; }
    if(fstat(fd,&opened)!=0) { if(cause)*cause=PC_TS_CAUSE_HOST; pc_ts_err(err,errcap,"could not inspect the open file"); goto done; }
    if(!S_ISREG(opened.st_mode) || before->st_dev!=opened.st_dev || before->st_ino!=opened.st_ino || before->st_size!=opened.st_size) { pc_ts_err(err,errcap,"file changed during inspection"); goto done; }
    n=pc_ts_read_full(fd,head,sizeof(head));
    if(n<0 || lseek(fd,0,SEEK_SET)<0) { if(cause)*cause=PC_TS_CAUSE_HOST; pc_ts_err(err,errcap,"read failed"); goto check; }
    for(i=0;(unsigned long long)opened.st_size <= PC_TS_RANGE_STREAM_THRESHOLD && i<n;i++) if(head[i]=='\0') { if(cause)*cause=PC_TS_CAUSE_INPUT; pc_ts_err(err,errcap,"binary content"); goto check; }
    rc=pc_ts_read_range_opened(fd,&opened,start_line,line_count,from_end,max_bytes,out,err,errcap,cause);
check:
    if(fstat(fd,&after)!=0) { if(cause)*cause=PC_TS_CAUSE_HOST; rc=-1; pc_ts_err(err,errcap,"could not inspect the open file"); }
    else if(lstat(path,&current)!=0 || !S_ISREG(after.st_mode) || !S_ISREG(current.st_mode) ||
            opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size ||
            opened.st_dev!=current.st_dev || opened.st_ino!=current.st_ino || opened.st_size!=current.st_size) {
        if(cause)*cause=PC_TS_CAUSE_UNKNOWN; rc=-1; pc_ts_err(err,errcap,"file changed during read");
    }
done:
    if(rc!=0) { free(out->text); out->text=NULL; out->text_len=0; }
    (void)close(fd); if(rc==0 && cause)*cause=PC_TS_CAUSE_UNKNOWN; return rc;
}

void pc_ts_range_free(pc_ts_range *r)
{
    if (r != NULL) { free(r->text); r->text = NULL; }
}

static int pc_ts_lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

static int pc_ts_contains(const char *h, size_t hl, const char *nd, size_t nl, int ci)
{
    size_t i, j;
    if (nl == 0) return 1;
    if (hl < nl) return 0;
    for (i = 0; i + nl <= hl; i++) {
        for (j = 0; j < nl; j++) {
            int a = (unsigned char)h[i + j], b = (unsigned char)nd[j];
            if (ci) { a = pc_ts_lower(a); b = pc_ts_lower(b); }
            if (a != b) break;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static int pc_ts_same_search_stat(const struct stat *a, const struct stat *b)
{
    if (!S_ISREG(b->st_mode) || a->st_dev!=b->st_dev || a->st_ino!=b->st_ino || a->st_size!=b->st_size ||
        a->st_mtime!=b->st_mtime || a->st_ctime!=b->st_ctime) return 0;
#if defined(__APPLE__)
    if (a->st_mtimespec.tv_nsec!=b->st_mtimespec.tv_nsec || a->st_ctimespec.tv_nsec!=b->st_ctimespec.tv_nsec) return 0;
#elif defined(__linux__)
    if (a->st_mtim.tv_nsec!=b->st_mtim.tv_nsec || a->st_ctim.tv_nsec!=b->st_ctim.tv_nsec) return 0;
#endif
    return 1;
}

int pc_ts_search(const char *path, const struct stat *selected, unsigned long long ceiling,
                 const char *needle, size_t needle_len, int ascii_ci,
                 pc_ts_match_fn fn, void *user, pc_ts_search_stats *stats)
{
    struct stat st, after, named;
    unsigned long long remaining;
    char *buf = NULL, *win = NULL;
    char display[PC_TS_DISPLAY_CAP+3];
    size_t wlen = 0, dlen = 0, keep;
    unsigned long line = 1UL;
    int fd, matched = 0, stop = 0, rc = -1, dtrunc = 0, saw_any = 0, pending_cr = 0;
    ssize_t n=0, i;
    pc_ts_search_stats local;

    if (stats == NULL) stats = &local;
    memset(stats, 0, sizeof(*stats));
    stats->ascii_compatible = 1; stats->logical_lines_compatible = 1;
    if (needle == NULL || needle_len == 0 || needle_len >= PC_TS_LINE_WINDOW || fn == NULL) return -1;
    for (i = 0; i < (ssize_t)needle_len; i++) if ((unsigned char)needle[i] >= 128U) stats->ascii_compatible = 0;
    fd = pc_ts_open_regular(path, &st);
    if (fd < 0) return -1;
    if (selected==NULL || st.st_size<0 || (unsigned long long)st.st_size>ceiling || !pc_ts_same_search_stat(selected,&st)) goto done;
    remaining=(unsigned long long)st.st_size;
    buf = (char *)malloc(PC_TS_CHUNK);
    win = (char *)malloc(PC_TS_LINE_WINDOW);
    if (buf == NULL || win == NULL) goto done;
    keep = needle_len - 1;
    while (!stop && remaining>0ULL) {
        size_t wanted=(remaining<PC_TS_CHUNK ? (size_t)remaining : PC_TS_CHUNK);
        n=pc_ts_read_full(fd,buf,wanted);
        if (n<0 || (size_t)n!=wanted) goto done;
        remaining-=(unsigned long long)n;
        stats->bytes_scanned += (unsigned long long)n;
        for (i = 0; i < n && !stop; i++) {
            char c = buf[i];
            if ((unsigned char)c >= 128U || c == '\0') stats->ascii_compatible = 0;
            if (pending_cr && c != '\n') stats->logical_lines_compatible = 0;
            pending_cr = (c == '\r');
            saw_any = 1;
            if (c != '\n') {
                if (dlen < PC_TS_DISPLAY_CAP+3U) display[dlen++] = c;
                if (dlen > PC_TS_DISPLAY_CAP) dtrunc = 1;
                if (wlen == PC_TS_LINE_WINDOW) {        /* overlong line: search this window, keep the overlap */
                    if (!matched && pc_ts_contains(win, wlen, needle, needle_len, ascii_ci)) matched = 1;
                    memmove(win, win + wlen - keep, keep); wlen = keep;
                }
                win[wlen++] = c;
                continue;
            }
            if (wlen > 0 && win[wlen - 1] == '\r') wlen--;
            if (!dtrunc && dlen > 0 && display[dlen - 1] == '\r') dlen--;
            if (!matched && pc_ts_contains(win, wlen, needle, needle_len, ascii_ci)) matched = 1;
            if (dlen>PC_TS_DISPLAY_CAP) {
                size_t cut=PC_TS_DISPLAY_CAP;
                if (pc_ts_utf8_safe_tail_start((const unsigned char *)display,dlen,cut)>cut)
                    cut=pc_ts_utf8_safe_prefix_length((const unsigned char *)display,cut);
                dlen=cut;
            }
            if (matched && !fn(user, line, display, dlen, dtrunc)) { stop = 1; stats->stopped_early = 1; }
            stats->lines_scanned++;
            line++; wlen = 0; dlen = 0; dtrunc = 0; matched = 0;
        }
    }
    if (!stop) {                                         /* the last line (no terminator) */
        if (pending_cr) stats->logical_lines_compatible = 0;
        if (wlen > 0 && win[wlen - 1] == '\r') wlen--;
        if (!dtrunc && dlen > 0 && display[dlen - 1] == '\r') dlen--;
        if (!matched && pc_ts_contains(win, wlen, needle, needle_len, ascii_ci)) matched = 1;
        if (dlen>PC_TS_DISPLAY_CAP) {
            size_t cut=PC_TS_DISPLAY_CAP;
            if (pc_ts_utf8_safe_tail_start((const unsigned char *)display,dlen,cut)>cut)
                cut=pc_ts_utf8_safe_prefix_length((const unsigned char *)display,cut);
            dlen=cut;
        }
        if (saw_any || line == 1UL) stats->lines_scanned++;
        if (matched && !fn(user, line, display, dlen, dtrunc)) stats->stopped_early = 1;
    }
    if (fstat(fd,&after)!=0 || lstat(path,&named)!=0 || !pc_ts_same_search_stat(&st,&after) || !pc_ts_same_search_stat(&st,&named)) goto done;
    rc = 0;
done:
    free(buf); free(win); if (close(fd)!=0) rc=-1;
    return rc;
}

static const char *const pc_ts_corpora[PC_TS_CORPUS_COUNT][2] = {
    { "SDK_10_5",       "/Developer/SDKs/MacOSX10.5.sdk" },
    { "SDK_10_4U",      "/Developer/SDKs/MacOSX10.4u.sdk" },
    { "MAN_PAGES",      "/usr/share/man" },
    { "DEVELOPER_DOCS", "/Developer/Documentation" }
};

const char *pc_ts_corpus_name(int index)
{
    return (index >= 0 && index < PC_TS_CORPUS_COUNT) ? pc_ts_corpora[index][0] : NULL;
}

const char *pc_ts_corpus_root(const char *name)
{
    int i;
    if (name == NULL) return NULL;
    for (i = 0; i < PC_TS_CORPUS_COUNT; i++) if (strcmp(name, pc_ts_corpora[i][0]) == 0) return pc_ts_corpora[i][1];
    return NULL;
}

int pc_ts_confine(const char *root, const char *relative, char *out, size_t cap)
{
    char rroot[PATH_MAX], joined[PATH_MAX], rpath[PATH_MAX];
    const char *p;
    struct stat st;
    size_t rl;
    int n;
    if (root == NULL || out == NULL || cap == 0) { errno=EINVAL; return PC_TS_CONFINE_ROOT_UNAVAILABLE; }
    if (realpath(root, rroot) == NULL) return PC_TS_CONFINE_ROOT_UNAVAILABLE;
    if (stat(rroot, &st) != 0) return PC_TS_CONFINE_ROOT_UNAVAILABLE;
    if (!S_ISDIR(st.st_mode)) { errno=ENOTDIR; return PC_TS_CONFINE_ROOT_UNAVAILABLE; }
    if (relative == NULL || *relative == '\0') relative = ".";
    if (relative[0] == '/') return PC_TS_CONFINE_ESCAPE;
    for (p = relative; *p != '\0'; ) {          /* reject any ".." path component before resolution */
        const char *e = strchr(p, '/');
        size_t len = (e != NULL ? (size_t)(e - p) : strlen(p));
        if (len == 2 && p[0] == '.' && p[1] == '.') return PC_TS_CONFINE_ESCAPE;
        if (e == NULL) break;
        p = e + 1;
    }
    n = snprintf(joined, sizeof(joined), "%s/%s", rroot, relative);
    if (n <= 0 || (size_t)n >= sizeof(joined)) return PC_TS_CONFINE_ESCAPE;
    if (realpath(joined, rpath) == NULL) return PC_TS_CONFINE_NOT_FOUND;
    rl = strlen(rroot);
    if (!(strncmp(rpath, rroot, rl) == 0 && (rpath[rl] == '\0' || rpath[rl] == '/' || (rl == 1 && rroot[0] == '/'))))
        return PC_TS_CONFINE_ESCAPE;              /* a symbolic link inside the corpus pointed outside it */
    if (strlen(rpath) + 1 > cap) return PC_TS_CONFINE_ESCAPE;
    strcpy(out, rpath);
    return PC_TS_CONFINE_OK;
}
