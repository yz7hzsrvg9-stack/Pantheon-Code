/*
 * PCLineageCore.c — . See PCLineageCore.h.
 * Portable C;
 */
#include "PCLineageCore.h"
#include "PCMutationJournal.h"   /* G5C16 RD-14: every durable write notes into the open model call's journal */
#include "PCFaultPoint.h"         /* REV6 V3: Debug-only fault points for the J-01/J-02 directory-flush obligations */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define PC_LN_RECORD_MAX 4096
#define PC_LN_INTENT_MAX (8UL * 1024UL * 1024UL)
#define PC_LN_HWM_DIR "hwm"

/* G5C9: owner stores born with a high-water mark (see PCLineageCore.h). */
static const char *const pc_ln_hwm_born[] = {
    PC_LN_HWM_RESOURCES, PC_LN_HWM_LIFECYCLE, PC_LN_HWM_HANDLES, PC_LN_HWM_FRESHNESS, NULL
};

#ifdef PC_LINEAGE_TESTING
static pc_ln_flock_fn pc_ln_flock_impl = flock;
void pc_ln_testing_set_flock(pc_ln_flock_fn fn)
{
    pc_ln_flock_impl = (fn != NULL ? fn : flock);
}
#define PC_LN_FLOCK(fd, op) pc_ln_flock_impl((fd), (op))
static char pc_ln_fail_dir_leaf[256];
static int pc_ln_fail_dir_count = 0;
void pc_ln_testing_fail_dir_sync(const char *leaf, int count)
{
    pc_ln_fail_dir_leaf[0] = '\0'; pc_ln_fail_dir_count = 0;
    if (leaf != NULL) { strncpy(pc_ln_fail_dir_leaf, leaf, sizeof pc_ln_fail_dir_leaf - 1u); pc_ln_fail_dir_leaf[sizeof pc_ln_fail_dir_leaf - 1u] = '\0'; pc_ln_fail_dir_count = count; }
}
static int pc_ln_testing_dir_sync_fails(const char *dir)
{
    const char *base = strrchr(dir, '/');
    if (pc_ln_fail_dir_leaf[0] == '\0' || pc_ln_fail_dir_count <= 0) return 0;
    if (strcmp(base != NULL ? base + 1 : dir, pc_ln_fail_dir_leaf) != 0) return 0;
    pc_ln_fail_dir_count--;
    return 1;
}
#else
#define PC_LN_FLOCK(fd, op) flock((fd), (op))
#define pc_ln_testing_dir_sync_fails(dir) 0
#endif

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

const char *pc_ln_status_name(pc_ln_status status)
{
    switch (status) {
    case PC_LN_OK: return "OK";
    case PC_LN_HELD: return "HELD";
    case PC_LN_UNSUPPORTED_VOLUME: return "UNSUPPORTED_VOLUME";
    case PC_LN_SCHEMA_REJECTED: return "SCHEMA_REJECTED";
    case PC_LN_STALE_EPOCH: return "STALE_EPOCH";
    case PC_LN_LOCK_ORDER: return "LOCK_ORDER";
    case PC_LN_NOT_HELD: return "NOT_HELD";
    case PC_LN_NOT_FOUND: return "NOT_FOUND";
    case PC_LN_EXISTS: return "EXISTS";
    case PC_LN_NON_MONOTONIC: return "NON_MONOTONIC";
    case PC_LN_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    case PC_LN_IO_ERROR: return "IO_ERROR";
    case PC_LN_IO_PUBLISHED: return "IO_PUBLISHED";
    case PC_LN_OPERATION_UNCERTAIN: return "OPERATION_UNCERTAIN";
    }
    return "UNKNOWN";
}

int pc_ln_identifier_valid(const char *identifier)
{
    size_t i, n;
    if (identifier == NULL) return 0;
    n = strlen(identifier);
    if (n == 0 || n > PC_LN_ID_MAX) return 0;
    for (i = 0; i < n; i++) {
        char c = identifier[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

typedef struct pc_ln_operation_guard {
    pthread_mutex_t mutex;
    pthread_cond_t idle;
    pc_ln_lease *lease;
    void *owner;
    void *engine;
    int engine_bootstrap;
    unsigned long long epoch;
    dev_t device;
    ino_t inode;
    pthread_t active_thread;
    unsigned long long active_generation;
    pthread_t release_thread;
    unsigned long long release_generation;
    int active, abandoned, closing, releasing, closed, references, teardown_used, active_teardown;
    struct pc_ln_operation_guard *next;
} pc_ln_operation_guard;

/* Protects the lease-to-guard link and guard references, not a workspace
 * activity count. Never held while an operation or callback executes. */
static pthread_mutex_t pc_ln_operation_links = PTHREAD_MUTEX_INITIALIZER;
/* Ticket identity only; never used to count or infer workspace activity. */
static unsigned long long pc_ln_release_generation = 0ULL;
static unsigned long long pc_ln_operation_generation = 0ULL;
static pc_ln_operation_guard *pc_ln_operation_guards = NULL;

typedef struct { pc_ln_operation_guard *guard; unsigned long long generation; } pc_ln_active_context;
static pthread_key_t pc_ln_active_key;
static pthread_once_t pc_ln_active_once = PTHREAD_ONCE_INIT;
static int pc_ln_active_key_status = -1;

typedef struct { pc_ln_operation_guard *guard; unsigned long long generation; } pc_ln_release_context;

static pthread_key_t pc_ln_release_ticket_key;
static pthread_once_t pc_ln_release_ticket_once = PTHREAD_ONCE_INIT;
static int pc_ln_release_ticket_key_status = -1;

static void pc_ln_operation_destroy_if_unreferenced(pc_ln_operation_guard *guard)
{
    if (guard->references==0) {
        pc_ln_operation_guard **cursor=&pc_ln_operation_guards;
        while (*cursor!=NULL && *cursor!=guard) cursor=&(*cursor)->next;
        if (*cursor==guard) *cursor=guard->next;
        (void)pthread_cond_destroy(&guard->idle);
        (void)pthread_mutex_destroy(&guard->mutex);
        free(guard);
    }
}

static void pc_ln_active_thread_exit(void *opaque)
{
    pc_ln_active_context *context=(pc_ln_active_context *)opaque;
    pc_ln_operation_guard *guard;
    if (context==NULL) return;
    guard=context->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    if (guard->active && guard->active_generation==context->generation && pthread_equal(guard->active_thread,pthread_self())) {
        guard->active=0; guard->abandoned=1; (void)pthread_cond_broadcast(&guard->idle);
    }
    guard->references--;
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    free(context);
}

static void pc_ln_active_key_init(void)
{
    pc_ln_active_key_status=pthread_key_create(&pc_ln_active_key,pc_ln_active_thread_exit);
}

static void pc_ln_release_ticket_thread_exit(void *opaque)
{
    pc_ln_release_context *context=(pc_ln_release_context *)opaque;
    pc_ln_operation_guard *guard;
    if (context==NULL) return;
    guard=context->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    if (!guard->closed && guard->releasing && guard->release_generation==context->generation && pthread_equal(guard->release_thread,pthread_self())) guard->releasing=0;
    guard->references--; /* the thread's ticket reference */
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    free(context);
}

static void pc_ln_release_ticket_key_init(void)
{
    pc_ln_release_ticket_key_status=pthread_key_create(&pc_ln_release_ticket_key,pc_ln_release_ticket_thread_exit);
}

/* Called with cancellation disabled after the key is initialized. A failed
 * TLS clear after an already completed release must not block this thread
 * forever once clearing becomes possible again. */
static pc_ln_status pc_ln_release_clear_closed_context(void)
{
    pc_ln_release_context *context=(pc_ln_release_context *)pthread_getspecific(pc_ln_release_ticket_key);
    pc_ln_operation_guard *guard; pc_ln_status st=PC_LN_HELD;
    if (context==NULL) return PC_LN_OK;
    guard=context->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    if (guard->closed || !guard->releasing || guard->release_generation!=context->generation) {
        if (pthread_setspecific(pc_ln_release_ticket_key,NULL)==0) { guard->references--; st=PC_LN_OK; }
        else st=PC_LN_IO_ERROR;
    }
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (st==PC_LN_OK) free(context);
    return st;
}

/* pthread_cond_wait reacquires this mutex before cancellation cleanup. The
 * thread-local ticket destructor then relinquishes the reservation. */
static void pc_ln_release_wait_cancelled(void *opaque)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque;
    (void)pthread_mutex_unlock(&guard->mutex);
}

void pc_ln_lease_init(pc_ln_lease *lease)
{
    if (lease == NULL) return;
    memset(lease, 0, sizeof(*lease));
    lease->fd = -1;
    lease->kind = PC_LN_LEASE_NONE;
    lease->canonical_storage=lease;
}

static int pc_ln_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return (n > 0 && (size_t)n < cap);
}

static pc_ln_status pc_ln_ensure_dir(const char *path)
{
    struct stat st;
    if (mkdir(path, 0755) == 0) return PC_LN_OK;
    if (errno != EEXIST) return PC_LN_IO_ERROR;
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return PC_LN_IO_ERROR;
    return PC_LN_OK;
}

static int pc_ln_is_regular(const char *path)
{
    struct stat st;
    return (lstat(path, &st) == 0 && S_ISREG(st.st_mode));
}

/* C15 PER-BL-01: any directory entry at all (including one lstat cannot classify). */
static int pc_ln_entry_present(const char *path)
{
    struct stat st;
    return (lstat(path, &st) == 0 || errno != ENOENT);
}

static pc_ln_status pc_ln_lineage_dir(const char *history_root,
                                      const char *lineage_id,
                                      char *out, size_t cap)
{
    if (history_root == NULL || !pc_ln_identifier_valid(lineage_id))
        return PC_LN_INVALID_ARGUMENT;
    {
        int n = snprintf(out, cap, "%s/Stage16/Lineages/%s",
                         history_root, lineage_id);
        if (n <= 0 || (size_t)n >= cap) return PC_LN_INVALID_ARGUMENT;
    }
    return PC_LN_OK;
}

/* Reads at most cap-1 bytes and NUL-terminates. */
static pc_ln_status pc_ln_read_small(const char *path, char *buf, size_t cap,
                                     size_t *out_len)
{
    int fd;
    ssize_t n;
    size_t total = 0;
    fd = open(path, O_RDONLY);
    if (fd < 0) return (errno == ENOENT ? PC_LN_NOT_FOUND : PC_LN_IO_ERROR);
    for (;;) {
        if (total >= cap - 1) { close(fd); return PC_LN_SCHEMA_REJECTED; }
        n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return PC_LN_IO_ERROR; }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    if (out_len != NULL) *out_len = total;
    return PC_LN_OK;
}

/* Finds "key=value\n" inside the header part of a record. */
static int pc_ln_kv(const char *record, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = record;
    while (p != NULL && *p != '\0' && *p != '\n') {
        const char *eol = strchr(p, '\n');
        if (eol == NULL) return 0;
        if ((size_t)(eol - p) > klen && strncmp(p, key, klen) == 0 &&
            p[klen] == '=') {
            size_t vlen = (size_t)(eol - p) - klen - 1;
            if (vlen >= cap) return 0;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
        p = eol + 1;
    }
    return 0;
}

static int pc_ln_parse_ull(const char *s, unsigned long long *out)
{
    unsigned long long v = 0;
    if (s == NULL || *s == '\0') return 0;
    while (*s != '\0') {
        if (*s < '0' || *s > '9') return 0;
        if (v > (~0ULL - 9ULL) / 10ULL) return 0;
        v = v * 10ULL + (unsigned long long)(*s - '0');
        s++;
    }
    *out = v;
    return 1;
}

static int pc_ln_schema_is(const char *record, const char *schema)
{
    char value[128];
    /* The schema line must be the first line of every record. */
    size_t n = strlen("schema_id=");
    if (strncmp(record, "schema_id=", n) != 0) return 0;
    if (!pc_ln_kv(record, "schema_id", value, sizeof(value))) return 0;
    return strcmp(value, schema) == 0;
}

/* IR1 R-07: durability-sync instrumentation.  Measurement only: a count and an accumulated wall time of every
 * pc_ln_durable_sync call, read by the PANTHEON_PERF report.  Nothing reads it for authority; it never changes a result. */
static pthread_mutex_t pc_ln_sync_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long pc_ln_sync_stats_count = 0UL;
static unsigned long long pc_ln_sync_stats_usec = 0ULL;

static int pc_ln_durable_sync_raw(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
    /* ENOTSUP/EINVAL: the volume has no full-sync; the ordinary flush is the strongest guarantee available. */
    if (errno != ENOTSUP && errno != EINVAL) return -1;
#endif
    return fsync(fd);
}

int pc_ln_durable_sync(int fd)
{
    struct timeval a, b;
    int rc, saved;
    long long d;
    (void)gettimeofday(&a, NULL);
    pc_mj_sync_observed();   /* G5C16 RD-14 backstop: outside a labelled primitive this is an unlabelled durable commit */
    rc = pc_ln_durable_sync_raw(fd);
    saved = errno;
    (void)gettimeofday(&b, NULL);
    d = ((long long)b.tv_sec - (long long)a.tv_sec) * 1000000LL + ((long long)b.tv_usec - (long long)a.tv_usec);
    if (d < 0) d = 0;
    pthread_mutex_lock(&pc_ln_sync_stats_lock);
    pc_ln_sync_stats_count++;
    pc_ln_sync_stats_usec += (unsigned long long)d;
    pthread_mutex_unlock(&pc_ln_sync_stats_lock);
    errno = saved;
    return rc;
}


/* C15 PER-MI-02: the directory flush that makes rename(2) durable is checked, never ignored. */
static pc_ln_status pc_ln_fsync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY);
    int rc;
    if (pc_ln_testing_dir_sync_fails(dir)) return PC_LN_IO_ERROR;
    if (fd < 0) return PC_LN_IO_ERROR;
    rc = pc_ln_durable_sync(fd);
    close(fd);
    return (rc == 0 ? PC_LN_OK : PC_LN_IO_ERROR);
}

/* J-01: the directory flush AFTER a publishing rename(2)/link(2).  The record is already visible, so a failed flush is
 * PC_LN_IO_PUBLISHED (published, durability not proven; Changes/PCDurableFile.h -2), never the IO_ERROR of "nothing changed". */
static pc_ln_status pc_ln_fsync_dir_published(const char *dir)
{
    return (pc_ln_fsync_dir(dir) == PC_LN_OK ? PC_LN_OK : PC_LN_IO_PUBLISHED);
}

/* temp-file + fsync + rename(2) + directory fsync.  `fail_flush` (REV6 V3, Debug fault points only; 0 in Release) reports the
 * directory flush after the rename as failed, i.e. the production PC_LN_IO_PUBLISHED path. */
static pc_ln_status pc_ln_write_atomic_body(const char *dir, const char *name,
                                            const void *data, size_t len, int fail_flush);
/* G5C16 RD-14 (amend-provenance §7.2 recording points): the labelled Stage-16 store writer.  The attempted write is noted
 * (PC_MJ_STORE_WRITE, dir/name) before any byte reaches the volume; its own syncs are labelled, not "unlabelled". */
static pc_ln_status pc_ln_write_atomic(const char *dir, const char *name,
                                       const void *data, size_t len)
{
    char noted[PC_LN_PATH_MAX];
    pc_ln_status st;
    pc_mj_labelled_enter();
    if (pc_ln_join(noted, sizeof(noted), dir, name)) pc_mj_note(PC_MJ_STORE_WRITE, noted);
    else pc_mj_note(PC_MJ_STORE_WRITE, dir);
    st = pc_ln_write_atomic_body(dir, name, data, len, 0);
    pc_mj_labelled_leave();
    return st;
}

/* REV6 V3 (native obligation R6-033): the TURN_COMMITTED writer, as pc_ln_write_atomic, with the Debug-only point
 * PANTHEON_FAULT_FAIL=REV6.LINEAGE.TURN_COMMIT_DIR_SYNC failing the lineage directory flush after the publishing rename. */
static pc_ln_status pc_ln_write_turn_committed(const char *dir, const void *data, size_t len)
{
    char noted[PC_LN_PATH_MAX];
    pc_ln_status st;
    pc_mj_labelled_enter();
    if (pc_ln_join(noted, sizeof(noted), dir, "TURN_COMMITTED")) pc_mj_note(PC_MJ_STORE_WRITE, noted);
    else pc_mj_note(PC_MJ_STORE_WRITE, dir);
    st = pc_ln_write_atomic_body(dir, "TURN_COMMITTED", data, len, PC_FAULT_FAILS("REV6.LINEAGE.TURN_COMMIT_DIR_SYNC"));
    pc_mj_labelled_leave();
    return st;
}

static pc_ln_status pc_ln_write_atomic_body(const char *dir, const char *name,
                                            const void *data, size_t len, int fail_flush)
{
    char final_path[PC_LN_PATH_MAX];
    char temp_path[PC_LN_PATH_MAX];
    const char *p = (const char *)data;
    size_t done = 0;
    int fd, n;

    if (!pc_ln_join(final_path, sizeof(final_path), dir, name))
        return PC_LN_INVALID_ARGUMENT;
    /* C15 PER-MI-03: the temporary is private to (process, thread), so two threads of one process writing the
     * same record never unlink or rename each other's temporary. */
    n = snprintf(temp_path, sizeof(temp_path), "%s/.%s.tmp.%ld.%lx",
                 dir, name, (long)getpid(), (unsigned long)pthread_self());
    if (n <= 0 || (size_t)n >= sizeof(temp_path)) return PC_LN_INVALID_ARGUMENT;
    (void)unlink(temp_path);
    fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return PC_LN_IO_ERROR;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd); unlink(temp_path); return PC_LN_IO_ERROR;
        }
        done += (size_t)w;
    }
    if (pc_ln_durable_sync(fd) != 0) { close(fd); unlink(temp_path); return PC_LN_IO_ERROR; }
    if (close(fd) != 0) { unlink(temp_path); return PC_LN_IO_ERROR; }
    if (rename(temp_path, final_path) != 0) { unlink(temp_path); return PC_LN_IO_ERROR; }
    if (fail_flush) return PC_LN_IO_PUBLISHED;   /* REV6 V3 Debug fault point only: the failed-flush outcome below */
    return pc_ln_fsync_dir_published(dir);
}

/* G5C9 CD-4/CD-20: the same durable protocol, published with link(2) so an existing record is never replaced. */
static pc_ln_status pc_ln_write_atomic_new_body(const char *dir, const char *name, const void *data, size_t len, mode_t mode);
static pc_ln_status pc_ln_write_atomic_new(const char *dir, const char *name, const void *data, size_t len, mode_t mode)
{   /* G5C16 RD-14: labelled, noted as PC_MJ_STORE_WRITE */
    char noted[PC_LN_PATH_MAX];
    pc_ln_status st;
    pc_mj_labelled_enter();
    if (pc_ln_join(noted, sizeof(noted), dir, name)) pc_mj_note(PC_MJ_STORE_WRITE, noted);
    else pc_mj_note(PC_MJ_STORE_WRITE, dir);
    st = pc_ln_write_atomic_new_body(dir, name, data, len, mode);
    pc_mj_labelled_leave();
    return st;
}

static pc_ln_status pc_ln_write_atomic_new_body(const char *dir, const char *name, const void *data, size_t len, mode_t mode)
{
    char final_path[PC_LN_PATH_MAX];
    char temp_path[PC_LN_PATH_MAX];
    const char *p = (const char *)data;
    size_t done = 0;
    int fd, n, err;

    if (!pc_ln_join(final_path, sizeof(final_path), dir, name)) return PC_LN_INVALID_ARGUMENT;
    /* The full investigation exporter excludes unfinished records ending in .tmp. */
    n = snprintf(temp_path, sizeof(temp_path), "%s/.%s.new.%ld.%lx%s", dir, name, (long)getpid(),
                 (unsigned long)pthread_self(), mode == 0600 ? ".tmp" : "");
    if (n <= 0 || (size_t)n >= sizeof(temp_path)) return PC_LN_INVALID_ARGUMENT;
    (void)unlink(temp_path);
    fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL, mode);
    if (fd < 0) return PC_LN_IO_ERROR;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w < 0) { if (errno == EINTR) continue; close(fd); unlink(temp_path); return PC_LN_IO_ERROR; }
        done += (size_t)w;
    }
    if (pc_ln_durable_sync(fd) != 0) { close(fd); unlink(temp_path); return PC_LN_IO_ERROR; }
    if (close(fd) != 0) { unlink(temp_path); return PC_LN_IO_ERROR; }
    if (link(temp_path, final_path) != 0) {
        err = errno; unlink(temp_path);
        return (err == EEXIST ? PC_LN_EXISTS : PC_LN_IO_ERROR);
    }
    (void)unlink(temp_path);
    return pc_ln_fsync_dir_published(dir);
}

/* ------------------------------------------------------------------ */
/* leases                                                              */
/* ------------------------------------------------------------------ */

/* The lock file keeps one inode for its whole life (flock is bound to
 * the open file description of that inode), so its epoch record is
 * rewritten in place at a fixed width. */
#define PC_LN_LEASE_FMT "schema_id=" PC_LN_SCHEMA_LEASE "\nepoch=%020llu\n"

/* C13 D-13: the epoch record is a sidecar "<lock>.epoch" replaced by temp + fsync + rename(2) + directory fsync, so a torn
 * write can never corrupt it; the lock file itself carries no data (flock binds to its inode, which never changes). */
static int pc_ln_epoch_path(const char *lock_path, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s.epoch", lock_path);
    return n > 0 && (size_t)n < cap;
}

static pc_ln_status pc_ln_read_epoch_path(const char *lock_path, unsigned long long *epoch)
{
    char path[PC_LN_PATH_MAX], buf[256], value[64];
    int fd; ssize_t n;
    if (!pc_ln_epoch_path(lock_path, path, sizeof path)) return PC_LN_INVALID_ARGUMENT;
    fd = open(path, O_RDONLY);
    if (fd < 0) { if (errno == ENOENT) { *epoch = 0ULL; return PC_LN_OK; } return PC_LN_IO_ERROR; }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return PC_LN_SCHEMA_REJECTED;
    buf[n] = '\0';
    if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_LEASE)) return PC_LN_SCHEMA_REJECTED;
    if (!pc_ln_kv(buf, "epoch", value, sizeof(value))) return PC_LN_SCHEMA_REJECTED;
    if (!pc_ln_parse_ull(value, epoch)) return PC_LN_SCHEMA_REJECTED;
    return PC_LN_OK;
}


static int pc_ln_flock_unsupported_errno(int err)
{
#ifdef ENOTSUP
    if (err == ENOTSUP) return 1;
#endif
#if defined(EOPNOTSUPP) && (!defined(ENOTSUP) || EOPNOTSUPP != ENOTSUP)
    if (err == EOPNOTSUPP) return 1;
#endif
    return err == ENOLCK;
}

/* Probe flock support without creating Stage16 or a lock file.  The history
 * directory already exists, so an unsupported-volume refusal is genuinely
 * read-only (C04 C22g / RC1 PC-03).  EWOULDBLOCK still proves that flock is
 * implemented on the volume. */
static pc_ln_status pc_ln_flock_support_probe(const char *existing_path)
{
    int fd, rc, err;
    fd = open(existing_path, O_RDONLY);
    if (fd < 0) return PC_LN_IO_ERROR;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    do { rc = PC_LN_FLOCK(fd, LOCK_SH | LOCK_NB); } while (rc != 0 && errno == EINTR);
    if (rc == 0) {
        (void)PC_LN_FLOCK(fd, LOCK_UN);
        close(fd);
        return PC_LN_OK;
    }
    err = errno;
    close(fd);
    if (err == EWOULDBLOCK || err == EAGAIN) return PC_LN_OK;
    if (pc_ln_flock_unsupported_errno(err)) return PC_LN_UNSUPPORTED_VOLUME;
    return PC_LN_IO_ERROR;
}

static pc_ln_status pc_ln_lock_open(const char *lock_path, int *out_fd)
{
    int fd, rc, err, created = 0;
    fd = open(lock_path, O_RDWR);
    if (fd < 0 && errno == ENOENT) {
        fd = open(lock_path, O_RDWR | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) created = 1;
        else if (errno == EEXIST) fd = open(lock_path, O_RDWR);
    }
    if (fd < 0) return PC_LN_IO_ERROR;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    do { rc = PC_LN_FLOCK(fd, LOCK_EX | LOCK_NB); } while (rc != 0 && errno == EINTR);
    if (rc != 0) {
        err = errno;
        close(fd);
        /* Rev5 closure (Haiku W1-24-001): the lock path is never unlinked.  Between our O_CREAT and our flock another acquirer can
         * open the same inode and lock it; unlinking it here let a third acquirer create a fresh inode and hold a second,
         * concurrent lease.  An empty lock file left behind is harmless (the next acquirer opens and locks it). */
        (void)created;
        if (err == EWOULDBLOCK || err == EAGAIN) return PC_LN_HELD;
        if (pc_ln_flock_unsupported_errno(err)) return PC_LN_UNSUPPORTED_VOLUME;
        return PC_LN_IO_ERROR;
    }
    *out_fd = fd;
    return PC_LN_OK;
}

/* G5C9 CD-14: the epoch never goes backwards.  A missing "<lock>.epoch" sidecar may be the residue of a crash between
 * creating the lock and its first epoch (legitimate) or a lost record; either way the next epoch is strictly above every
 * epoch the store has durably recorded (`floor`), so no epoch value is ever issued twice. */
static pc_ln_status pc_ln_epoch_advance_body(const char *lock_path, unsigned long long floor, unsigned long long *out_epoch);
static pc_ln_status pc_ln_epoch_advance(const char *lock_path, unsigned long long floor, unsigned long long *out_epoch)
{   /* G5C16 RD-14: the epoch sidecar writer is a labelled store write */
    pc_ln_status st;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_STORE_WRITE, lock_path);
    st = pc_ln_epoch_advance_body(lock_path, floor, out_epoch);
    pc_mj_labelled_leave();
    return st;
}

static pc_ln_status pc_ln_epoch_advance_body(const char *lock_path, unsigned long long floor, unsigned long long *out_epoch)
{
    unsigned long long current = 0ULL;
    char buf[128], path[PC_LN_PATH_MAX], tmp[PC_LN_PATH_MAX], dir[PC_LN_PATH_MAX];
    char *slash;
    int n, fd;
    pc_ln_status st = pc_ln_read_epoch_path(lock_path, &current);
    if (st != PC_LN_OK) return st;
    if (floor > current) current = floor;
    if (current == ~0ULL) return PC_LN_IO_ERROR;
    n = snprintf(buf, sizeof(buf), PC_LN_LEASE_FMT, current + 1ULL);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return PC_LN_IO_ERROR;
    if (!pc_ln_epoch_path(lock_path, path, sizeof path) ||
        (size_t)snprintf(tmp, sizeof tmp, "%s.tmp.%ld.%lx", path, (long)getpid(), (unsigned long)pthread_self()) >= sizeof tmp) return PC_LN_INVALID_ARGUMENT;
    (void)unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) return PC_LN_IO_ERROR;
    if (write(fd, buf, (size_t)n) != (ssize_t)n || pc_ln_durable_sync(fd) != 0) { close(fd); unlink(tmp); return PC_LN_IO_ERROR; }
    if (close(fd) != 0 || rename(tmp, path) != 0) { unlink(tmp); return PC_LN_IO_ERROR; }
    strcpy(dir, path);
    slash = strrchr(dir, '/');
    if (slash != NULL) { *slash = '\0'; if (pc_ln_fsync_dir(dir) != PC_LN_OK) return PC_LN_IO_ERROR; }
    *out_epoch = current + 1ULL;
    return PC_LN_OK;
}

static int pc_ln_record_epoch(const char *path, unsigned long long *epoch)
{
    char buf[PC_LN_RECORD_MAX], value[64];
    if (pc_ln_read_small(path, buf, sizeof(buf), NULL) != PC_LN_OK) return 0;
    if (!pc_ln_kv(buf, "epoch", value, sizeof(value)) || !pc_ln_parse_ull(value, epoch)) return 0;
    return 1;
}

/* Highest lineage-lease epoch recorded by a lineage's own records (SEGMENT_HEAD, TURN_COMMITTED, segments). */
static unsigned long long pc_ln_lineage_epoch_floor(const char *dir)
{
    char path[PC_LN_PATH_MAX], sdir[PC_LN_PATH_MAX];
    unsigned long long best = 0ULL, e;
    DIR *d;
    struct dirent *de;
    if (pc_ln_join(path, sizeof(path), dir, "SEGMENT_HEAD") && pc_ln_record_epoch(path, &e) && e > best) best = e;
    if (pc_ln_join(path, sizeof(path), dir, "TURN_COMMITTED") && pc_ln_record_epoch(path, &e) && e > best) best = e;
    if (pc_ln_join(sdir, sizeof(sdir), dir, "segments") && (d = opendir(sdir)) != NULL) {
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (pc_ln_join(path, sizeof(path), sdir, de->d_name) && pc_ln_record_epoch(path, &e) && e > best) best = e;
        }
        closedir(d);
    }
    return best;
}

/* Highest workspace-lease epoch recorded by the history's lineages (LINEAGE created_workspace_epoch). */
static unsigned long long pc_ln_workspace_epoch_floor(const char *stage_dir)
{
    char ldir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], buf[PC_LN_RECORD_MAX], value[64];
    unsigned long long best = 0ULL, e;
    DIR *d;
    struct dirent *de;
    if (!pc_ln_join(ldir, sizeof(ldir), stage_dir, "Lineages") || (d = opendir(ldir)) == NULL) return 0ULL;
    while ((de = readdir(d)) != NULL) {
        if (!pc_ln_identifier_valid(de->d_name)) continue;
        if ((size_t)snprintf(path, sizeof(path), "%s/%s/LINEAGE", ldir, de->d_name) >= sizeof(path)) continue;
        if (pc_ln_read_small(path, buf, sizeof(buf), NULL) == PC_LN_OK &&
            pc_ln_kv(buf, "created_workspace_epoch", value, sizeof(value)) && pc_ln_parse_ull(value, &e) && e > best) best = e;
    }
    closedir(d);
    return best;
}

/* G5C9 DH-1: every Stage-16 durability guarantee rests on F_FULLFSYNC.  A volume that does not honour it (the fsync(2)
 * fallback does not flush the drive cache on Mac OS X) is refused at the workspace lease, exactly like a volume without
 * flock(2), instead of silently weakening every "durable" write. */
static pc_ln_status pc_ln_fullsync_probe(const char *existing_dir)
{
#ifdef F_FULLFSYNC
    int fd = open(existing_dir, O_RDONLY), rc, err;
    if (fd < 0) return PC_LN_IO_ERROR;
    rc = fcntl(fd, F_FULLFSYNC);
    err = errno;
    close(fd);
    if (rc == 0) return PC_LN_OK;
    return (err == ENOTSUP || err == EINVAL) ? PC_LN_UNSUPPORTED_VOLUME : PC_LN_IO_ERROR;
#else
    (void)existing_dir;
    return PC_LN_OK;   /* host without F_FULLFSYNC (qualification host): fsync(2) is the strongest primitive there */
#endif
}

/* G5C9 DH-3: crash residue of this store's own atomic writers (".<name>.tmp.<pid>.<tid>", ".<name>.new.<pid>.<tid>",
 * ".<name>.pcdf.<pid>.<tid>") left by a process that no longer holds the lineage is removed under the held lineage lease.
 * Only these exact shapes are touched; dot-named entries are never records. */
static int pc_ln_is_own_temporary(const char *name)
{
    const char *p;
    if (name[0] != '.') return 0;
    if ((p = strstr(name, ".tmp.")) == NULL && (p = strstr(name, ".new.")) == NULL && (p = strstr(name, ".pcdf.")) == NULL) return 0;
    p = strchr(p + 1, '.');
    if (p == NULL || p[1] < '0' || p[1] > '9') return 0;
    if (strtol(p + 1, NULL, 10) == (long)getpid()) return 0;    /* this process's own in-flight write */
    return 1;
}

static void pc_ln_sweep_residue(const char *dir, int depth)
{
    DIR *d;
    struct dirent *e;
    char path[PC_LN_PATH_MAX];
    struct stat st;
    int removed = 0;
    if (depth > 4 || (d = opendir(dir)) == NULL) return;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if (!pc_ln_join(path, sizeof(path), dir, e->d_name) || lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) { if (e->d_name[0] != '.') pc_ln_sweep_residue(path, depth + 1); continue; }
        if (S_ISREG(st.st_mode) && pc_ln_is_own_temporary(e->d_name) && unlink(path) == 0) removed = 1;
    }
    closedir(d);
    if (removed) (void)pc_ln_fsync_dir(dir);   /* G5C16-BEST-EFFORT: F37-21 (residue that reappears is swept again at the next begin; same argument) */
}

pc_ln_status pc_ln_workspace_lease_acquire(const char *history_root,
                                           pc_ln_lease *out)
{
    char stage_dir[PC_LN_PATH_MAX];
    pc_ln_status st;
    int fd = -1;
    unsigned long long epoch = 0ULL;
    struct stat held;

    if (out == NULL) return PC_LN_INVALID_ARGUMENT;
    pc_ln_lease_init(out);
    if (history_root == NULL || strlen(history_root) >= PC_LN_PATH_MAX)
        return PC_LN_INVALID_ARGUMENT;
    if (!pc_ln_join(stage_dir, sizeof(stage_dir), history_root, "Stage16"))
        return PC_LN_INVALID_ARGUMENT;
    if (!pc_ln_join(out->lock_path, sizeof(out->lock_path), stage_dir,
                    "workspace.lock"))
        return PC_LN_INVALID_ARGUMENT;

    /* Unsupported volumes must be refused before Stage16/workspace.lock is
     * created.  A successful probe permits the normal lease mutation. */
    st = pc_ln_flock_support_probe(history_root);
    if (st != PC_LN_OK) return st;
    st = pc_ln_fullsync_probe(history_root);       /* G5C9 DH-1 */
    if (st != PC_LN_OK) return st;
    st = pc_ln_ensure_dir(stage_dir);
    if (st != PC_LN_OK) return st;

    st = pc_ln_lock_open(out->lock_path, &fd);
    if (st != PC_LN_OK) return st;
    st = pc_ln_epoch_advance(out->lock_path, pc_ln_workspace_epoch_floor(stage_dir), &epoch);
    if (st != PC_LN_OK) { close(fd); return st; }
    if (fstat(fd,&held)!=0 || !S_ISREG(held.st_mode)) { close(fd); return PC_LN_IO_ERROR; }

    out->fd = fd;
    out->held = 1;
    out->kind = PC_LN_LEASE_WORKSPACE;
    out->lock_device=(unsigned long long)held.st_dev; out->lock_inode=(unsigned long long)held.st_ino;
    out->epoch = epoch;
    strcpy(out->history_root, history_root);
    return PC_LN_OK;
}

pc_ln_status pc_ln_lineage_lease_acquire(const pc_ln_lease *workspace,
                                         const char *lineage_id,
                                         pc_ln_lease *out)
{
    char dir[PC_LN_PATH_MAX];
    char marker[PC_LN_PATH_MAX];
    pc_ln_status st;
    int fd = -1;
    unsigned long long epoch = 0ULL;
    struct stat held, marker_stat;

    if (out == NULL) return PC_LN_INVALID_ARGUMENT;
    pc_ln_lease_init(out);
    /* Lock order: workspace, then lineage. Structural, not advisory. */
    if (workspace == NULL || !workspace->held ||
        workspace->kind != PC_LN_LEASE_WORKSPACE)
        return PC_LN_LOCK_ORDER;
    st = pc_ln_fence_check(workspace);
    if (st != PC_LN_OK) return st;

    st = pc_ln_lineage_dir(workspace->history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(marker, sizeof(marker), dir, "LINEAGE") ||
        !pc_ln_join(out->lock_path, sizeof(out->lock_path), dir, "lineage.lock"))
        return PC_LN_INVALID_ARGUMENT;
    if (lstat(marker, &marker_stat) != 0) return (errno == ENOENT ? PC_LN_NOT_FOUND : PC_LN_IO_ERROR);
    if (!S_ISREG(marker_stat.st_mode)) return PC_LN_SCHEMA_REJECTED;

    /* The workspace lease already excludes legitimate lineage writers.
     * Validate the complete lineage before creating lineage.lock so corrupt
     * schema/open refusal is byte-for-byte read-only (RC1 PC-03). */
    st = pc_ln_lineage_validate(workspace->history_root, lineage_id);
    if (st != PC_LN_OK) return st;

    st = pc_ln_lock_open(out->lock_path, &fd);
    if (st != PC_LN_OK) return st;
    st = pc_ln_epoch_advance(out->lock_path, pc_ln_lineage_epoch_floor(dir), &epoch);
    if (st != PC_LN_OK) { close(fd); return st; }
    if (fstat(fd,&held)!=0 || !S_ISREG(held.st_mode)) { close(fd); return PC_LN_IO_ERROR; }

    out->fd = fd;
    out->held = 1;
    out->kind = PC_LN_LEASE_LINEAGE;
    out->lock_device=(unsigned long long)held.st_dev; out->lock_inode=(unsigned long long)held.st_ino;
    out->epoch = epoch;
    strcpy(out->history_root, workspace->history_root);
    strcpy(out->lineage_id, lineage_id);
    pc_ln_sweep_residue(dir, 0);                    /* G5C9 DH-3 */
    return PC_LN_OK;
}

/* pc_ln_operation_links is held by the caller. */
static pc_ln_status pc_ln_operation_guard_for_lease(pc_ln_lease *lease, int require_current, pc_ln_operation_guard **out)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)lease->operation_guard;
    pc_ln_operation_guard *cursor;
    struct stat held, named;
    *out=NULL;
    if (guard!=NULL) {
        if (guard->lease!=lease) return PC_LN_HELD;
        *out=guard; return PC_LN_OK;
    }
    if (!lease->held || lease->kind==PC_LN_LEASE_NONE || lease->fd<0 ||
        (require_current && pc_ln_fence_check_path(lease->lock_path,lease->epoch)!=PC_LN_OK) ||
        fstat(lease->fd,&held)!=0 || !S_ISREG(held.st_mode) ||
        (unsigned long long)held.st_dev!=lease->lock_device || (unsigned long long)held.st_ino!=lease->lock_inode ||
        (require_current && (lstat(lease->lock_path,&named)!=0 || !S_ISREG(named.st_mode) ||
         held.st_dev!=named.st_dev || held.st_ino!=named.st_ino))) return PC_LN_NOT_HELD;
    for (cursor=pc_ln_operation_guards;cursor!=NULL;cursor=cursor->next)
        if (!cursor->closed && cursor->device==held.st_dev && cursor->inode==held.st_ino && cursor->lease!=lease)
            return PC_LN_HELD;
    guard=(pc_ln_operation_guard *)calloc(1,sizeof(*guard));
    if (guard==NULL) return PC_LN_IO_ERROR;
    if (pthread_mutex_init(&guard->mutex,NULL)!=0) { free(guard); return PC_LN_IO_ERROR; }
    if (pthread_cond_init(&guard->idle,NULL)!=0) { (void)pthread_mutex_destroy(&guard->mutex); free(guard); return PC_LN_IO_ERROR; }
    guard->lease=lease; guard->epoch=lease->epoch;
    guard->device=held.st_dev; guard->inode=held.st_ino; guard->references=1;
    guard->next=pc_ln_operation_guards; pc_ln_operation_guards=guard;
    lease->operation_guard=guard;
    *out=guard; return PC_LN_OK;
}

pc_ln_status pc_ln_operation_attach(pc_ln_lease *lease, void *owner, void **out)
{
    pc_ln_operation_guard *guard;
    pc_ln_status st;
    if (out!=NULL) *out=NULL;
    if (lease==NULL || owner==NULL || out==NULL) return PC_LN_INVALID_ARGUMENT;
    if (lease->canonical_storage!=lease) return PC_LN_NOT_HELD;
    if (lease->kind!=PC_LN_LEASE_LINEAGE) return PC_LN_LOCK_ORDER;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    st=pc_ln_operation_guard_for_lease(lease,1,&guard);
    if (st!=PC_LN_OK) { (void)pthread_mutex_unlock(&pc_ln_operation_links); return st; }
    (void)pthread_mutex_lock(&guard->mutex);
    if (guard->owner!=NULL || guard->engine!=NULL || guard->closing || guard->closed || guard->abandoned) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links); return PC_LN_HELD;
    }
    guard->owner=owner; guard->references++; *out=guard;
    (void)pthread_mutex_unlock(&guard->mutex);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return PC_LN_OK;
}

pc_ln_status pc_ln_engine_claim(pc_ln_lease *lease, void *cookie)
{
    pc_ln_operation_guard *guard, *cursor;
    pc_ln_status st;
    struct stat held, named;
    if (lease==NULL || cookie==NULL) return PC_LN_INVALID_ARGUMENT;
    if (lease->canonical_storage!=lease) return PC_LN_NOT_HELD;
    if (lease->kind!=PC_LN_LEASE_LINEAGE) return PC_LN_LOCK_ORDER;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (!lease->held || lease->fd<0 || fstat(lease->fd,&held)!=0 || !S_ISREG(held.st_mode) ||
        (unsigned long long)held.st_dev!=lease->lock_device || (unsigned long long)held.st_ino!=lease->lock_inode ||
        lstat(lease->lock_path,&named)!=0 || !S_ISREG(named.st_mode) || held.st_dev!=named.st_dev || held.st_ino!=named.st_ino ||
        pc_ln_fence_check_path(lease->lock_path,lease->epoch)!=PC_LN_OK) {
        (void)pthread_mutex_unlock(&pc_ln_operation_links); return PC_LN_NOT_HELD;
    }
    for (cursor=pc_ln_operation_guards;cursor!=NULL;cursor=cursor->next) {
        if (!cursor->closed && cursor->device==held.st_dev && cursor->inode==held.st_ino && cursor->lease!=lease) {
            (void)pthread_mutex_unlock(&pc_ln_operation_links); return PC_LN_HELD;
        }
    }
    st=pc_ln_operation_guard_for_lease(lease,1,&guard);
    if (st==PC_LN_OK) {
        (void)pthread_mutex_lock(&guard->mutex);
        if (guard->lease!=lease || guard->epoch!=lease->epoch || guard->device!=held.st_dev || guard->inode!=held.st_ino || guard->closing || guard->closed || guard->abandoned || guard->engine!=NULL)
            st=PC_LN_HELD;
        else { guard->engine=cookie; guard->engine_bootstrap=1; guard->references++; }
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return st;
}

pc_ln_status pc_ln_engine_ready(pc_ln_lease *lease, void *cookie)
{
    pc_ln_operation_guard *guard;
    pc_ln_status st=PC_LN_NOT_HELD;
    if (lease==NULL || cookie==NULL) return PC_LN_INVALID_ARGUMENT;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    guard=(pc_ln_operation_guard *)lease->operation_guard;
    if (guard!=NULL) {
        (void)pthread_mutex_lock(&guard->mutex);
        if (guard->lease==lease && guard->engine==cookie && guard->engine_bootstrap && !guard->closing && !guard->closed) {
            guard->engine_bootstrap=0; st=PC_LN_OK;
        }
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return st;
}

pc_ln_status pc_ln_engine_unclaim(pc_ln_lease *lease, void *cookie)
{
    pc_ln_operation_guard *guard;
    pc_ln_status st=PC_LN_NOT_HELD;
    if (lease==NULL || cookie==NULL) return PC_LN_INVALID_ARGUMENT;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    guard=(pc_ln_operation_guard *)lease->operation_guard;
    if (guard!=NULL) {
        (void)pthread_mutex_lock(&guard->mutex);
        if (guard->lease==lease && guard->engine==cookie) {
            guard->engine=NULL; guard->engine_bootstrap=0; guard->references--; st=PC_LN_OK;
            if (guard->owner==NULL && !guard->closing && !guard->releasing) {
                lease->operation_guard=NULL; guard->lease=NULL; guard->closed=1; guard->references--;
            }
        }
        (void)pthread_mutex_unlock(&guard->mutex);
        pc_ln_operation_destroy_if_unreferenced(guard);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return st;
}

static pc_ln_status pc_ln_active_clear_completed_context(void)
{
    pc_ln_active_context *context=(pc_ln_active_context *)pthread_getspecific(pc_ln_active_key);
    pc_ln_operation_guard *guard; pc_ln_status st=PC_LN_HELD;
    if (context==NULL) return PC_LN_OK;
    guard=context->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    if ((!guard->active && !guard->abandoned) || context->generation!=guard->active_generation) {
        if (pthread_setspecific(pc_ln_active_key,NULL)==0) { guard->references--; st=PC_LN_OK; }
        else st=PC_LN_IO_ERROR;
    }
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (st==PC_LN_OK) free(context);
    return st;
}

static pc_ln_status pc_ln_operation_begin_kind(void *opaque, void *owner, const pc_ln_release_ticket *ticket, pc_ln_operation_token *token)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque;
    pc_ln_release_context *release_context=NULL;
    pc_ln_active_context *context; pc_ln_lease *lease; struct stat held, named;
    pc_ln_status result=PC_LN_OK; int old_cancel;
    if (guard==NULL || owner==NULL || token==NULL) return PC_LN_INVALID_ARGUMENT;
    if (ticket!=NULL && ticket->guard!=guard) return PC_LN_NOT_HELD;
    if (ticket!=NULL && (pthread_once(&pc_ln_release_ticket_once,pc_ln_release_ticket_key_init)!=0 || pc_ln_release_ticket_key_status!=0)) return PC_LN_IO_ERROR;
    if (pthread_once(&pc_ln_active_once,pc_ln_active_key_init)!=0 || pc_ln_active_key_status!=0) return PC_LN_IO_ERROR;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) return PC_LN_IO_ERROR;
    result=pc_ln_active_clear_completed_context();
    if (result!=PC_LN_OK) { (void)pthread_setcancelstate(old_cancel,NULL); return result; }
    memset(token,0,sizeof(*token));
    context=(pc_ln_active_context *)calloc(1,sizeof(*context));
    if (context==NULL) { (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_IO_ERROR; }
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    lease=guard->lease;
    if (ticket!=NULL) release_context=(pc_ln_release_context *)pthread_getspecific(pc_ln_release_ticket_key);
    if (guard->abandoned) result=PC_LN_OPERATION_UNCERTAIN;
    else if (guard->owner!=owner || guard->closed || guard->active) result=PC_LN_HELD;
    else if (ticket==NULL && guard->closing) result=PC_LN_HELD;
    else if (ticket!=NULL && (!guard->closing || !guard->releasing || guard->teardown_used ||
        release_context==NULL || release_context->guard!=guard || release_context->generation!=ticket->generation ||
        guard->release_generation!=ticket->generation || !pthread_equal(guard->release_thread,pthread_self()))) result=PC_LN_HELD;
    else if (lease==NULL || !lease->held || lease->fd<0 || lease->epoch!=guard->epoch ||
        fstat(lease->fd,&held)!=0 || lstat(lease->lock_path,&named)!=0 ||
        !S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
        held.st_dev!=guard->device || held.st_ino!=guard->inode ||
        named.st_dev!=guard->device || named.st_ino!=guard->inode ||
        pc_ln_fence_check_path(lease->lock_path,lease->epoch)!=PC_LN_OK) result=PC_LN_STALE_EPOCH;
    else if (pc_ln_operation_generation==~0ULL) result=PC_LN_IO_ERROR;
    else {
        guard->active_generation=++pc_ln_operation_generation;
        context->guard=guard; context->generation=guard->active_generation;
        if (pthread_setspecific(pc_ln_active_key,context)!=0) result=PC_LN_IO_ERROR;
        else {
            guard->active=1; guard->active_teardown=(ticket!=NULL); guard->active_thread=pthread_self(); guard->references++;
            if (ticket!=NULL) guard->teardown_used=1;
            token->guard=guard; token->generation=context->generation;
        }
    }
    (void)pthread_mutex_unlock(&guard->mutex);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (result!=PC_LN_OK) free(context);
    (void)pthread_setcancelstate(old_cancel,NULL);
    return result;
}

pc_ln_status pc_ln_operation_begin(void *guard, void *owner, pc_ln_operation_token *token)
{ return pc_ln_operation_begin_kind(guard,owner,NULL,token); }

pc_ln_status pc_ln_operation_begin_teardown(void *guard, void *owner, const pc_ln_release_ticket *ticket, pc_ln_operation_token *token)
{
    if (ticket==NULL) return PC_LN_INVALID_ARGUMENT;
    return pc_ln_operation_begin_kind(guard,owner,ticket,token);
}

static pc_ln_status pc_ln_operation_complete(void *opaque, void *owner, pc_ln_operation_token *token, int abandon)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque, *cursor;
    pc_ln_active_context *context; int old_cancel, clear_status;
    if (guard==NULL || owner==NULL || token==NULL || token->guard==NULL) return PC_LN_INVALID_ARGUMENT;
    if (pthread_once(&pc_ln_active_once,pc_ln_active_key_init)!=0 || pc_ln_active_key_status!=0) return PC_LN_IO_ERROR;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) return PC_LN_IO_ERROR;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    for (cursor=pc_ln_operation_guards;cursor!=NULL && cursor!=guard;cursor=cursor->next) {}
    if (cursor==NULL || token->guard!=guard) { (void)pthread_mutex_unlock(&pc_ln_operation_links); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_NOT_HELD; }
    (void)pthread_mutex_lock(&guard->mutex);
    context=(pc_ln_active_context *)pthread_getspecific(pc_ln_active_key);
    if (context==NULL || context->guard!=guard || context->generation!=token->generation ||
        guard->active_generation!=token->generation || guard->owner!=owner || !guard->active ||
        !pthread_equal(guard->active_thread,pthread_self())) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_NOT_HELD;
    }
    guard->active=0; if (abandon) guard->abandoned=1;
    (void)pthread_cond_broadcast(&guard->idle); memset(token,0,sizeof(*token));
    clear_status=pthread_setspecific(pc_ln_active_key,NULL);
    if (clear_status==0) guard->references--; /* otherwise TLS owns the reference */
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (clear_status==0) free(context);
    (void)pthread_setcancelstate(old_cancel,NULL);
    return clear_status==0 ? PC_LN_OK : PC_LN_IO_ERROR;
}

pc_ln_status pc_ln_operation_end(void *guard, void *owner, pc_ln_operation_token *token)
{ return pc_ln_operation_complete(guard,owner,token,0); }

pc_ln_status pc_ln_operation_abandon(void *guard, void *owner, pc_ln_operation_token *token)
{ return pc_ln_operation_complete(guard,owner,token,1); }

pc_ln_status pc_ln_operation_detach(void *opaque, void *owner)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque;
    pc_ln_status result=PC_LN_NOT_HELD;
    if (guard==NULL || owner==NULL) return PC_LN_INVALID_ARGUMENT;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    (void)pthread_mutex_lock(&guard->mutex);
    if (guard->owner==owner) {
        if (guard->abandoned) result=PC_LN_OPERATION_UNCERTAIN;
        else if (guard->active) result=PC_LN_HELD;
        else {
            guard->owner=NULL; guard->references--; result=PC_LN_OK;
            /* An idle detached guard has no operation authority. Retire its
             * lease link so legacy void release keeps its close-on-error
             * contract. A pending paired release retains its ticket/link. */
            if (guard->engine==NULL && !guard->closing && !guard->releasing && guard->lease!=NULL && guard->lease->operation_guard==guard) {
                guard->lease->operation_guard=NULL; guard->lease=NULL; guard->closed=1; guard->references--;
            }
        }
    }
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return result;
}

pc_ln_status pc_ln_operation_inspect(void *opaque, void *owner, pc_ln_operation_token *token)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque, *cursor;
    pc_ln_status result=PC_LN_NOT_HELD;
    if (guard==NULL || owner==NULL || token==NULL) return PC_LN_INVALID_ARGUMENT;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    for (cursor=pc_ln_operation_guards;cursor!=NULL && cursor!=guard;cursor=cursor->next) {}
    if (cursor!=NULL) {
        (void)pthread_mutex_lock(&guard->mutex);
        if (guard->owner==owner && !guard->closed) {
            if (guard->abandoned || guard->active) {
                token->guard=guard; token->generation=guard->active_generation;
                result=guard->abandoned ? PC_LN_OPERATION_UNCERTAIN : PC_LN_HELD;
            } else { memset(token,0,sizeof(*token)); result=PC_LN_OK; }
        }
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return result;
}

pc_ln_status pc_ln_operation_current_mode(void *opaque, void *owner, int *teardown)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque, *cursor;
    pc_ln_active_context *context;
    pc_ln_status result=PC_LN_NOT_HELD;
    if (guard==NULL || owner==NULL || teardown==NULL) return PC_LN_INVALID_ARGUMENT;
    *teardown=0;
    if (pthread_once(&pc_ln_active_once,pc_ln_active_key_init)!=0 || pc_ln_active_key_status!=0) return PC_LN_IO_ERROR;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    for (cursor=pc_ln_operation_guards;cursor!=NULL && cursor!=guard;cursor=cursor->next) {}
    if (cursor!=NULL) {
        (void)pthread_mutex_lock(&guard->mutex);
        context=(pc_ln_active_context *)pthread_getspecific(pc_ln_active_key);
        if (context!=NULL && context->guard==guard && context->generation==guard->active_generation &&
            guard->owner==owner && guard->active && !guard->closed && !guard->abandoned &&
            pthread_equal(guard->active_thread,pthread_self())) {
            *teardown=guard->active_teardown;
            result=PC_LN_OK;
        }
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return result;
}

pc_ln_status pc_ln_operation_validate_token(void *guard, void *owner, const pc_ln_operation_token *token, int *teardown)
{
    pc_ln_operation_token current;
    pc_ln_status st;
    if (token==NULL || teardown==NULL) return PC_LN_INVALID_ARGUMENT;
    *teardown=0;
    if (token->guard!=guard) return PC_LN_NOT_HELD;
    st=pc_ln_operation_current_mode(guard,owner,teardown);
    if (st!=PC_LN_OK) return st;
    st=pc_ln_operation_inspect(guard,owner,&current);
    if (st!=PC_LN_HELD || current.guard!=token->guard || current.generation!=token->generation) { *teardown=0; return PC_LN_NOT_HELD; }
    return PC_LN_OK;
}

pc_ln_status pc_ln_operation_restrict_to_publication(void *opaque, void *owner, const pc_ln_operation_token *token)
{
    pc_ln_operation_guard *guard=(pc_ln_operation_guard *)opaque, *cursor;
    pc_ln_active_context *context;
    pc_ln_status result=PC_LN_NOT_HELD;
    if (guard==NULL || owner==NULL || token==NULL) return PC_LN_INVALID_ARGUMENT;
    if (token->guard!=guard) return PC_LN_NOT_HELD;
    if (pthread_once(&pc_ln_active_once,pc_ln_active_key_init)!=0 || pc_ln_active_key_status!=0) return PC_LN_IO_ERROR;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    for (cursor=pc_ln_operation_guards;cursor!=NULL && cursor!=guard;cursor=cursor->next) {}
    if (cursor!=NULL) {
        (void)pthread_mutex_lock(&guard->mutex);
        context=(pc_ln_active_context *)pthread_getspecific(pc_ln_active_key);
        if (context!=NULL && context->guard==guard &&
            context->generation==token->generation && guard->active_generation==token->generation &&
            guard->owner==owner && guard->active && !guard->active_teardown && !guard->closed && !guard->abandoned &&
            pthread_equal(guard->active_thread,pthread_self())) { guard->active_teardown=2; result=PC_LN_OK; }
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    return result;
}


pc_ln_status pc_ln_lease_prepare_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket)
{
    pc_ln_operation_guard *guard; pc_ln_release_context *context;
    pc_ln_status st; int old_cancel, wait_status=0, uncertain=0;
    if (lease==NULL || ticket==NULL) return PC_LN_INVALID_ARGUMENT;
    if (lease->canonical_storage!=lease) return PC_LN_NOT_HELD;
    if (pthread_once(&pc_ln_release_ticket_once,pc_ln_release_ticket_key_init)!=0 || pc_ln_release_ticket_key_status!=0) return PC_LN_IO_ERROR;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) return PC_LN_IO_ERROR;
    st=pc_ln_release_clear_closed_context();
    if (st!=PC_LN_OK) { (void)pthread_setcancelstate(old_cancel,NULL); return st; }
    memset(ticket,0,sizeof(*ticket));
    context=(pc_ln_release_context *)calloc(1,sizeof(*context));
    if (context==NULL) { (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_IO_ERROR; }
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    st=pc_ln_operation_guard_for_lease(lease,0,&guard);
    if (st!=PC_LN_OK) { (void)pthread_mutex_unlock(&pc_ln_operation_links); free(context); (void)pthread_setcancelstate(old_cancel,NULL); return st; }
    (void)pthread_mutex_lock(&guard->mutex);
    if (guard->engine_bootstrap || (guard->engine!=NULL && guard->owner==NULL)) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        free(context); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_HELD;
    }
    guard->closing=1;
    if (guard->abandoned) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        free(context); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_OPERATION_UNCERTAIN;
    }
    if (guard->releasing || guard->closed || (guard->active && pthread_equal(guard->active_thread,pthread_self()))) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        free(context); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_HELD;
    }
    if (pc_ln_release_generation==~0ULL) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        free(context); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_IO_ERROR;
    }
    guard->release_generation=++pc_ln_release_generation; guard->releasing=1; guard->teardown_used=0; guard->release_thread=pthread_self(); guard->references++;
    context->guard=guard; context->generation=guard->release_generation;
    if (pthread_setspecific(pc_ln_release_ticket_key,context)!=0) {
        guard->releasing=0; guard->references--;
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        free(context); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_IO_ERROR;
    }
    ticket->guard=guard; ticket->generation=context->generation;
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    pthread_cleanup_push(pc_ln_release_wait_cancelled,guard);
    (void)pthread_setcancelstate(old_cancel,NULL);
    while (guard->active && wait_status==0) wait_status=pthread_cond_wait(&guard->idle,&guard->mutex);
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL);
    pthread_cleanup_pop(0);
    uncertain=guard->abandoned;
    (void)pthread_mutex_unlock(&guard->mutex);
    if (wait_status!=0 || uncertain) (void)pc_ln_lease_cancel_release(lease,ticket);
    (void)pthread_setcancelstate(old_cancel,NULL);
    return uncertain ? PC_LN_OPERATION_UNCERTAIN : (wait_status==0 ? PC_LN_OK : PC_LN_IO_ERROR);
}

pc_ln_status pc_ln_lease_finish_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket, int *released)
{
    pc_ln_operation_guard *guard; pc_ln_release_context *context;
    struct stat held; int failed=0, clear_status, old_cancel;
    if (released==NULL) return PC_LN_INVALID_ARGUMENT;
    *released=0;
    if (lease==NULL || ticket==NULL || ticket->guard==NULL) return PC_LN_INVALID_ARGUMENT;
    if (pthread_once(&pc_ln_release_ticket_once,pc_ln_release_ticket_key_init)!=0 || pc_ln_release_ticket_key_status!=0) return PC_LN_IO_ERROR;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) return PC_LN_IO_ERROR;
    guard=(pc_ln_operation_guard *)ticket->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (lease->operation_guard!=guard) { (void)pthread_mutex_unlock(&pc_ln_operation_links); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_STALE_EPOCH; }
    (void)pthread_mutex_lock(&guard->mutex);
    context=(pc_ln_release_context *)pthread_getspecific(pc_ln_release_ticket_key);
    if (context==NULL || context->guard!=guard || context->generation!=ticket->generation ||
        guard->release_generation!=ticket->generation || guard->lease!=lease || !guard->releasing || guard->closed || guard->active ||
        !pthread_equal(guard->release_thread,pthread_self()) || lease->epoch!=guard->epoch || lease->fd<0 ||
        fstat(lease->fd,&held)!=0 || held.st_dev!=guard->device || held.st_ino!=guard->inode) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_STALE_EPOCH;
    }
    if (guard->abandoned) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_OPERATION_UNCERTAIN;
    }
    if (guard->engine!=NULL) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_HELD;
    }
    if (PC_LN_FLOCK(lease->fd,LOCK_UN)!=0) {
        (void)pthread_mutex_unlock(&guard->mutex); (void)pthread_mutex_unlock(&pc_ln_operation_links);
        (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_IO_ERROR;
    }
    if (close(lease->fd)!=0) failed=1;
    lease->fd=-1; lease->held=0; lease->operation_guard=NULL;
    *released=1; memset(ticket,0,sizeof(*ticket));
    guard->closed=1; guard->lease=NULL; guard->references--; /* lease */
    clear_status=pthread_setspecific(pc_ln_release_ticket_key,NULL);
    if (clear_status==0) guard->references--; else failed=1; /* TLS destructor keeps its reference */
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (clear_status==0) free(context);
    (void)pthread_setcancelstate(old_cancel,NULL);
    return failed ? PC_LN_IO_ERROR : PC_LN_OK;
}

pc_ln_status pc_ln_lease_cancel_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket)
{
    pc_ln_operation_guard *guard; pc_ln_release_context *context;
    int cancelled=0, clear_failed=0, old_cancel;
    if (lease==NULL || ticket==NULL || ticket->guard==NULL) return PC_LN_INVALID_ARGUMENT;
    if (pthread_once(&pc_ln_release_ticket_once,pc_ln_release_ticket_key_init)!=0 || pc_ln_release_ticket_key_status!=0) return PC_LN_IO_ERROR;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) return PC_LN_IO_ERROR;
    guard=(pc_ln_operation_guard *)ticket->guard;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (lease->operation_guard!=guard) { (void)pthread_mutex_unlock(&pc_ln_operation_links); (void)pthread_setcancelstate(old_cancel,NULL); return PC_LN_NOT_HELD; }
    (void)pthread_mutex_lock(&guard->mutex);
    context=(pc_ln_release_context *)pthread_getspecific(pc_ln_release_ticket_key);
    if (context!=NULL && context->guard==guard && context->generation==ticket->generation &&
        guard->release_generation==ticket->generation && guard->lease==lease && guard->releasing && !guard->active && !guard->closed && pthread_equal(guard->release_thread,pthread_self())) {
        guard->releasing=0;
        memset(ticket,0,sizeof(*ticket));
        if (pthread_setspecific(pc_ln_release_ticket_key,NULL)==0) { guard->references--; cancelled=1; }
        else clear_failed=1;
    }
    (void)pthread_mutex_unlock(&guard->mutex);
    pc_ln_operation_destroy_if_unreferenced(guard);
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (cancelled) free(context);
    (void)pthread_setcancelstate(old_cancel,NULL);
    return cancelled ? PC_LN_OK : (clear_failed ? PC_LN_IO_ERROR : PC_LN_NOT_HELD);
}

pc_ln_status pc_ln_lease_release_checked(pc_ln_lease *lease, int *released)
{
    pc_ln_release_ticket ticket; pc_ln_status st;
    if (released==NULL) return PC_LN_INVALID_ARGUMENT;
    *released=0;
    if (lease==NULL) return PC_LN_INVALID_ARGUMENT;
    if (lease->canonical_storage!=lease) return PC_LN_NOT_HELD;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (!lease->held && lease->fd<0) { *released=1; (void)pthread_mutex_unlock(&pc_ln_operation_links); return PC_LN_OK; }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    st=pc_ln_lease_prepare_release(lease,&ticket);
    if (st!=PC_LN_OK) return st;
    st=pc_ln_lease_finish_release(lease,&ticket,released);
    if (!*released) (void)pc_ln_lease_cancel_release(lease,&ticket);
    return st;
}

void pc_ln_lease_release(pc_ln_lease *lease)
{
    int released=0;
    pc_ln_operation_guard *cursor;
    struct stat held;
    if (lease==NULL) return;
    if (lease->canonical_storage!=lease) return;
    /* Preserve the legacy void contract for leases with no operation owner:
     * callers cannot observe an error, so close the descriptor even if the
     * explicit LOCK_UN fails. Closing drops its flock. */
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (lease->operation_guard==NULL) {
        if (lease->fd>=0 && fstat(lease->fd,&held)==0) {
            for (cursor=pc_ln_operation_guards;cursor!=NULL;cursor=cursor->next)
                if (!cursor->closed && cursor->device==held.st_dev && cursor->inode==held.st_ino && cursor->lease!=lease) {
                    (void)pthread_mutex_unlock(&pc_ln_operation_links); return;
                }
        }
        if (lease->fd>=0) { (void)PC_LN_FLOCK(lease->fd,LOCK_UN); (void)close(lease->fd); }
        lease->fd=-1; lease->held=0;
        (void)pthread_mutex_unlock(&pc_ln_operation_links);
        return;
    }
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    (void)pc_ln_lease_release_checked(lease,&released);
}

pc_ln_status pc_ln_fence_check_path(const char *lock_path,
                                    unsigned long long epoch)
{
    unsigned long long current = 0ULL;
    pc_ln_status st;
    if (lock_path == NULL || epoch == 0ULL) return PC_LN_STALE_EPOCH;
    st = pc_ln_read_epoch_path(lock_path, &current);
    if (st != PC_LN_OK) return st;
    return (current == epoch ? PC_LN_OK : PC_LN_STALE_EPOCH);
}

pc_ln_status pc_ln_fence_check(const pc_ln_lease *lease)
{
    pc_ln_operation_guard *guard;
    int denied=0;
    char lock_path[PC_LN_PATH_MAX]; unsigned long long epoch;
    if (lease == NULL || lease->canonical_storage!=lease) return PC_LN_NOT_HELD;
    (void)pthread_mutex_lock(&pc_ln_operation_links);
    if (!lease->held || lease->fd<0 || memchr(lease->lock_path,'\0',sizeof(lease->lock_path))==NULL) {
        (void)pthread_mutex_unlock(&pc_ln_operation_links); return PC_LN_NOT_HELD;
    }
    guard=(pc_ln_operation_guard *)lease->operation_guard;
    if (guard!=NULL) {
        struct stat held, named;
        (void)pthread_mutex_lock(&guard->mutex);
        denied=guard->closed || guard->abandoned || (guard->closing && !(guard->active && pthread_equal(guard->active_thread,pthread_self()))) ||
            fstat(lease->fd,&held)!=0 || lstat(lease->lock_path,&named)!=0 ||
            !S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
            held.st_dev!=guard->device || held.st_ino!=guard->inode ||
            named.st_dev!=guard->device || named.st_ino!=guard->inode;
        (void)pthread_mutex_unlock(&guard->mutex);
    }
    memcpy(lock_path,lease->lock_path,sizeof(lock_path)); epoch=lease->epoch;
    (void)pthread_mutex_unlock(&pc_ln_operation_links);
    if (denied) return PC_LN_NOT_HELD;
    return pc_ln_fence_check_path(lock_path,epoch);
}

/* ------------------------------------------------------------------ */
/* lineage records                                                     */
/* ------------------------------------------------------------------ */

pc_ln_status pc_ln_lineage_create(const pc_ln_lease *workspace,
                                  const char *lineage_id,
                                  const void *intent, size_t intent_len)
{
    char lineages[PC_LN_PATH_MAX], dir[PC_LN_PATH_MAX], build[PC_LN_PATH_MAX], sub[PC_LN_PATH_MAX];
    char header[512];
    char *record;
    int n;
    pc_ln_status st;
    struct stat sb;

    if (workspace == NULL || workspace->kind != PC_LN_LEASE_WORKSPACE)
        return PC_LN_NOT_HELD;
    st = pc_ln_fence_check(workspace);
    if (st != PC_LN_OK) return st;
    if (intent == NULL || intent_len == 0 || intent_len > PC_LN_INTENT_MAX)
        return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_lineage_dir(workspace->history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(lineages, sizeof(lineages), workspace->history_root,
                    "Stage16/Lineages"))
        return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_ensure_dir(lineages);
    if (st != PC_LN_OK) return st;
    if (lstat(dir, &sb) == 0) return PC_LN_EXISTS;
    /* C13 D-12: the lineage is assembled in a hidden build directory and published by one rename(2).  A crash leaves only
     * a non-identifier ".creating-" directory, which no reader treats as a lineage and the next create of that id removes. */
    n = snprintf(build, sizeof(build), "%s/.creating-%s", lineages, lineage_id);
    if (n <= 0 || (size_t)n >= sizeof(build)) return PC_LN_INVALID_ARGUMENT;
    {
        char cmdpath[PC_LN_PATH_MAX];
        DIR *d = opendir(build);
        if (d != NULL) {               /* stale build from a crash: remove (flat two-level tree) */
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
                if (pc_ln_join(cmdpath, sizeof(cmdpath), build, e->d_name)) {
                    DIR *d2 = opendir(cmdpath);
                    if (d2 != NULL) {
                        struct dirent *e2; char leaf[PC_LN_PATH_MAX];
                        while ((e2 = readdir(d2)) != NULL) {
                            if (strcmp(e2->d_name, ".") == 0 || strcmp(e2->d_name, "..") == 0) continue;
                            if (pc_ln_join(leaf, sizeof(leaf), cmdpath, e2->d_name)) (void)unlink(leaf);
                        }
                        closedir(d2);
                        (void)rmdir(cmdpath);
                    } else (void)unlink(cmdpath);
                }
            }
            closedir(d);
            if (rmdir(build) != 0) return PC_LN_IO_ERROR;
        }
    }
    if (mkdir(build, 0755) != 0) return PC_LN_IO_ERROR;
    if (!pc_ln_join(sub, sizeof(sub), build, "intent")) return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_ensure_dir(sub) != PC_LN_OK) return PC_LN_IO_ERROR;

    n = snprintf(header, sizeof(header),
                 "schema_id=%s\nlineage_id=%s\nrevision=1\nstate=COHERENT\nlength=%lu\n\n",
                 PC_LN_SCHEMA_INTENT, lineage_id, (unsigned long)intent_len);
    if (n <= 0 || (size_t)n >= sizeof(header)) return PC_LN_INVALID_ARGUMENT;
    record = (char *)malloc((size_t)n + intent_len);
    if (record == NULL) return PC_LN_IO_ERROR;
    memcpy(record, header, (size_t)n);
    memcpy(record + n, intent, intent_len);
    st = pc_ln_write_atomic(sub, "000001", record, (size_t)n + intent_len);
    free(record);
    if (st != PC_LN_OK) return st;

    if (!pc_ln_join(sub, sizeof(sub), build, "segments")) return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_ensure_dir(sub) != PC_LN_OK) return PC_LN_IO_ERROR;

    /* G5C9 CD-1: the lineage is born with its canonical cursor (turn 0 = nothing committed yet), so a missing cursor is
     * always corruption.  G5C9 store high-water marks: one born record per ordinal-keeping owner store. */
    n = snprintf(header, sizeof(header), "schema_id=%s\nlineage_id=%s\nsegment_id=\nepoch=0\nturn=0\n",
                 PC_LN_SCHEMA_TURN, lineage_id);
    if (n <= 0 || (size_t)n >= sizeof(header)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_write_atomic(build, "TURN_COMMITTED", header, (size_t)n);
    if (st != PC_LN_OK) return st;
    /* G5C9 CD-21: S12 is born "unbound" (a single newline); a missing S12 is then damage, never "no Change Ledger". */
    if (!pc_ln_join(sub, sizeof(sub), build, "S12")) return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_ensure_dir(sub) != PC_LN_OK) return PC_LN_IO_ERROR;
    st = pc_ln_write_atomic(sub, "change-ledger", "\n", 1);
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(sub, sizeof(sub), build, PC_LN_HWM_DIR)) return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_ensure_dir(sub) != PC_LN_OK) return PC_LN_IO_ERROR;
    {
        int i;
        for (i = 0; pc_ln_hwm_born[i] != NULL; i++) {
            n = snprintf(header, sizeof(header), "schema_id=%s\nstore=%s\n", PC_LN_SCHEMA_HWM, pc_ln_hwm_born[i]);
            if (n <= 0 || (size_t)n >= sizeof(header)) return PC_LN_INVALID_ARGUMENT;
            st = pc_ln_write_atomic(sub, pc_ln_hwm_born[i], header, (size_t)n);
            if (st != PC_LN_OK) return st;
        }
    }

    n = snprintf(header, sizeof(header),
                 "schema_id=%s\nlineage_id=%s\ncreated_workspace_epoch=%llu\n",
                 PC_LN_SCHEMA_LINEAGE, lineage_id, workspace->epoch);
    if (n <= 0 || (size_t)n >= sizeof(header)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_write_atomic(build, "LINEAGE", header, (size_t)n);
    if (st != PC_LN_OK) return st;
    st = pc_ln_fence_check(workspace);
    if (st != PC_LN_OK) return st;
    if (rename(build, dir) != 0) return (errno == EEXIST || errno == ENOTEMPTY) ? PC_LN_EXISTS : PC_LN_IO_ERROR;
    /* REV6 V3 (native obligation R6-034): PANTHEON_FAULT_FAIL=REV6.LINEAGE.CREATE_DIR_SYNC (Debug only) fails the Lineages flush
     * after the publishing rename, i.e. the production PC_LN_IO_PUBLISHED outcome of pc_ln_fsync_dir_published. */
    if (PC_FAULT_FAILS("REV6.LINEAGE.CREATE_DIR_SYNC")) return PC_LN_IO_PUBLISHED;
    return pc_ln_fsync_dir_published(lineages);
}

static pc_ln_status pc_ln_parse_cursor_any(const char *buf, pc_ln_cursor *out);

/* G5C9 CD-3: an S1 revision name is exactly six or more decimal digits with no leading garbage. */
static int pc_ln_intent_name_revision(const char *name, unsigned long long *rev)
{
    if (name == NULL || strlen(name) < 6) return 0;
    return pc_ln_parse_ull(name, rev) && *rev != 0ULL;
}

/* G5C9 CD-3: a revision header names its own revision and a known state.  "present but not COHERENT/PENDING" is never
 * read as "not current" (that silently selected an older COHERENT revision). */
static pc_ln_status pc_ln_intent_header_check(const char *name, const char *head)
{
    char value[64], state[40];
    unsigned long long rev = 0ULL, named = 0ULL;
    if (!pc_ln_intent_name_revision(name, &named)) return PC_LN_SCHEMA_REJECTED;
    if (!pc_ln_schema_is(head, PC_LN_SCHEMA_INTENT) || !pc_ln_kv(head, "revision", value, sizeof(value)) ||
        !pc_ln_parse_ull(value, &rev) || rev != named || !pc_ln_kv(head, "state", state, sizeof(state)) ||
        (strcmp(state, "COHERENT") != 0 && strcmp(state, "PENDING_OWNER_TRANSITIONS") != 0))
        return PC_LN_SCHEMA_REJECTED;
    return PC_LN_OK;
}

/* G5C9 CD-3: opens the intent directory.  An existing lineage always has one, so ENOENT there is corruption; only a
 * lineage that does not exist at all yields PC_LN_NOT_FOUND. */
static pc_ln_status pc_ln_intent_opendir(const char *dir, const char *idir, DIR **out)
{
    char marker[PC_LN_PATH_MAX];
    *out = opendir(idir);
    if (*out != NULL) return PC_LN_OK;
    if (errno != ENOENT) return PC_LN_IO_ERROR;
    if (!pc_ln_join(marker, sizeof(marker), dir, "LINEAGE")) return PC_LN_INVALID_ARGUMENT;
    {
        struct stat marker_stat;
        if (lstat(marker, &marker_stat)==0) return PC_LN_SCHEMA_REJECTED;
        return (errno==ENOENT ? PC_LN_NOT_FOUND : PC_LN_IO_ERROR);
    }
}

/* G5C9 CD-3: reads the header of one revision; open/read failure is IO/SCHEMA, never "skip". */
static pc_ln_status pc_ln_intent_probe(const char *idir, const char *name, char *head, size_t cap, char *state, size_t scap)
{
    char probe[PC_LN_PATH_MAX];
    struct stat named, opened, after;
    int fd; ssize_t n; pc_ln_status st;
    if (!pc_ln_join(probe, sizeof(probe), idir, name)) return PC_LN_INVALID_ARGUMENT;
    if (lstat(probe,&named)!=0 || !S_ISREG(named.st_mode)) return PC_LN_SCHEMA_REJECTED;
    fd = open(probe, O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return PC_LN_IO_ERROR;
    if (fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino) { close(fd); return PC_LN_IO_ERROR; }
    n = read(fd, head, cap - 1);
    if (fstat(fd,&after)!=0 || lstat(probe,&named)!=0 || !S_ISREG(named.st_mode) || after.st_dev!=opened.st_dev || after.st_ino!=opened.st_ino || named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino || after.st_size!=opened.st_size || named.st_size!=opened.st_size) { close(fd); return PC_LN_IO_ERROR; }
    close(fd);
    if (n < 0) return PC_LN_IO_ERROR;
    if (n == 0) return PC_LN_SCHEMA_REJECTED;
    head[n] = '\0';
    st = pc_ln_intent_header_check(name, head);
    if (st != PC_LN_OK) return st;
    return pc_ln_kv(head, "state", state, scap) ? PC_LN_OK : PC_LN_SCHEMA_REJECTED;
}

static pc_ln_status pc_ln_validate_record(const char *path, const char *schema,
                                          int allow_body)
{
    char buf[PC_LN_RECORD_MAX];
    pc_ln_status st;
    if (allow_body) {
        /* Only the header is validated here; body is opaque host bytes. */
        int fd = open(path, O_RDONLY);
        ssize_t n;
        if (fd < 0) return PC_LN_IO_ERROR;
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n < 0) return PC_LN_IO_ERROR;
    if (n == 0) return PC_LN_SCHEMA_REJECTED;
        buf[n] = '\0';
    } else {
        st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
        if (st != PC_LN_OK) return (st == PC_LN_NOT_FOUND ? PC_LN_IO_ERROR : st);
    }
    return pc_ln_schema_is(buf, schema) ? PC_LN_OK : PC_LN_SCHEMA_REJECTED;
}

static pc_ln_status pc_ln_validate_dir(const char *dir, const char *schema,
                                       int allow_body)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char path[PC_LN_PATH_MAX];
    pc_ln_status st = PC_LN_OK;
    if (d == NULL) return (errno == ENOENT ? PC_LN_SCHEMA_REJECTED : PC_LN_IO_ERROR);
    while (st == PC_LN_OK && (errno=0, e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue; /* ., .., interrupted temp files */
        if (!pc_ln_join(path, sizeof(path), dir, e->d_name)) { st = PC_LN_INVALID_ARGUMENT; break; }
        if (strcmp(schema, PC_LN_SCHEMA_INTENT)==0) {
            char head[PC_LN_RECORD_MAX], state[40];
            st=pc_ln_intent_probe(dir,e->d_name,head,sizeof(head),state,sizeof(state));
        } else st = pc_ln_validate_record(path, schema, allow_body);
    }
    if (st == PC_LN_OK && errno != 0) st=PC_LN_IO_ERROR;
    closedir(d);
    return st;
}

/* G5C9 CD-2: SEGMENT_HEAD is absent legitimately only before the first segment ever became head: no turn committed, and
 * at most residue of an interrupted FIRST begin (segments with no predecessor).  Anything else is a lost head. */
static pc_ln_status pc_ln_head_absence_check(const char *dir)
{
    char sdir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], buf[PC_LN_RECORD_MAX], pred[PC_LN_ID_MAX + 8], value[64];
    unsigned long long turn = 0ULL;
    DIR *d;
    struct dirent *e;
    if (!pc_ln_join(path, sizeof(path), dir, "TURN_COMMITTED")) return PC_LN_INVALID_ARGUMENT;
    {
        pc_ln_status read_status=pc_ln_read_small(path, buf, sizeof(buf), NULL);
        if (read_status==PC_LN_IO_ERROR) return read_status;
        if (read_status!=PC_LN_OK || !pc_ln_kv(buf, "turn", value, sizeof(value)) || !pc_ln_parse_ull(value, &turn) || turn!=0ULL) return PC_LN_SCHEMA_REJECTED;
    }
    if (!pc_ln_join(sdir, sizeof(sdir), dir, "segments")) return PC_LN_INVALID_ARGUMENT;
    d = opendir(sdir);
    if (d == NULL) return (errno == ENOENT ? PC_LN_SCHEMA_REJECTED : PC_LN_IO_ERROR);
    while ((errno=0, e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        pc_ln_status read_status;
        if (!pc_ln_join(path, sizeof(path), sdir, e->d_name)) { closedir(d); return PC_LN_SCHEMA_REJECTED; }
        read_status=pc_ln_read_small(path, buf, sizeof(buf), NULL);
        if (read_status==PC_LN_IO_ERROR) { closedir(d); return read_status; }
        if (read_status!=PC_LN_OK || !pc_ln_kv(buf, "predecessor_segment_id", pred, sizeof(pred)) || pred[0]!='\0') { closedir(d); return PC_LN_SCHEMA_REJECTED; }
    }
    if (errno != 0) { closedir(d); return PC_LN_IO_ERROR; }
    closedir(d);
    return PC_LN_OK;
}

pc_ln_status pc_ln_lineage_validate(const char *history_root,
                                    const char *lineage_id)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], value[PC_LN_ID_MAX + 8];
    char buf[PC_LN_RECORD_MAX];
    pc_ln_status st;
    int fd;

    st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(path, sizeof(path), dir, "LINEAGE")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
    if (st != PC_LN_OK) return st;
    if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_LINEAGE) ||
        !pc_ln_kv(buf, "lineage_id", value, sizeof(value)) ||
        strcmp(value, lineage_id) != 0)
        return PC_LN_SCHEMA_REJECTED;

    if (!pc_ln_join(path, sizeof(path), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_validate_dir(path, PC_LN_SCHEMA_INTENT, 1);
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(path, sizeof(path), dir, "segments")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_validate_dir(path, PC_LN_SCHEMA_SEGMENT, 0);
    if (st != PC_LN_OK) return st;

    /* G5C9 CD-1: the cursor is born with the lineage; absent or non-regular is corruption. */
    if (!pc_ln_join(path, sizeof(path), dir, "TURN_COMMITTED")) return PC_LN_INVALID_ARGUMENT;
    if (!pc_ln_is_regular(path)) return PC_LN_SCHEMA_REJECTED;
    st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
    if (st != PC_LN_OK) return (st == PC_LN_NOT_FOUND ? PC_LN_SCHEMA_REJECTED : st);
    {
        pc_ln_cursor probe;
        if (pc_ln_parse_cursor_any(buf, &probe) != PC_LN_OK || strcmp(probe.lineage_id, lineage_id) != 0)
            return PC_LN_SCHEMA_REJECTED;
    }
    if (!pc_ln_join(path, sizeof(path), dir, "SEGMENT_HEAD")) return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_is_regular(path)) {
        st = pc_ln_validate_record(path, PC_LN_SCHEMA_HEAD, 0);
        if (st != PC_LN_OK) return st;
    } else if (pc_ln_entry_present(path)) {
        return PC_LN_SCHEMA_REJECTED;   /* C15 PER-BL-01: present but not a regular record */
    } else {
        st = pc_ln_head_absence_check(dir);   /* G5C9 CD-2 */
        if (st != PC_LN_OK) return st;
    }
    /* G5C9 CD-21: the born S12 Change Ledger binding is present. */
    if (!pc_ln_join(path, sizeof(path), dir, "S12/change-ledger")) return PC_LN_INVALID_ARGUMENT;
    if (!pc_ln_is_regular(path)) return PC_LN_SCHEMA_REJECTED;
    /* G5C9: every born high-water mark is present and canonical. */
    {
        int i;
        char hdir[PC_LN_PATH_MAX], store[PC_LN_ID_MAX + 8];
        if (!pc_ln_join(hdir, sizeof(hdir), dir, PC_LN_HWM_DIR)) return PC_LN_INVALID_ARGUMENT;
        for (i = 0; pc_ln_hwm_born[i] != NULL; i++) {
            if (!pc_ln_join(path, sizeof(path), hdir, pc_ln_hwm_born[i])) return PC_LN_INVALID_ARGUMENT;
            if (!pc_ln_is_regular(path)) return PC_LN_SCHEMA_REJECTED;
            st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
            if (st != PC_LN_OK) return (st == PC_LN_NOT_FOUND ? PC_LN_SCHEMA_REJECTED : st);
            if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_HWM) || !pc_ln_kv(buf, "store", store, sizeof(store)) ||
                strcmp(store, pc_ln_hwm_born[i]) != 0)
                return PC_LN_SCHEMA_REJECTED;
        }
    }
    if (!pc_ln_join(path, sizeof(path), dir, "lineage.lock")) return PC_LN_INVALID_ARGUMENT;
    {
        unsigned long long epoch;
        (void)fd;
        st = pc_ln_read_epoch_path(path, &epoch);
        if (st != PC_LN_OK) return st;
    }
    return PC_LN_OK;
}

static pc_ln_status pc_ln_intent_read_selected(const char *history_root,
                                               const char *lineage_id,
                                               unsigned long selected_revision,
                                               void *buffer, size_t cap,
                                               size_t *out_len,
                                               unsigned long *out_revision)
{
    char dir[PC_LN_PATH_MAX], idir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    char name[32], value[64], state_value[32], lineage_value[PC_LN_ID_MAX + 1];
    char *record;
    DIR *d;
    struct dirent *e;
    unsigned long long best = 0ULL, rev, length;
    pc_ln_status st;
    int fd;
    size_t total = 0, header_len;
    char *body;
    struct stat sb, named, after;

    st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(idir, sizeof(idir), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    if (selected_revision != 0UL) {
        if (lstat(dir, &sb) != 0) return (errno == ENOENT ? PC_LN_SCHEMA_REJECTED : PC_LN_IO_ERROR);
        if (!S_ISDIR(sb.st_mode)) return PC_LN_SCHEMA_REJECTED;
        if (lstat(idir, &sb) != 0) return (errno == ENOENT ? PC_LN_SCHEMA_REJECTED : PC_LN_IO_ERROR);
        if (!S_ISDIR(sb.st_mode)) return PC_LN_SCHEMA_REJECTED;
    }
    st = pc_ln_intent_opendir(dir, idir, &d);
    if (st != PC_LN_OK) return st;
    while ((errno=0, e = readdir(d)) != NULL) {
        char head[PC_LN_RECORD_MAX], state[40];
        if (e->d_name[0] == '.') continue;
        /* G5C9 CD-3: every revision is probed; a damaged one fails the read instead of being skipped. */
        if (!pc_ln_intent_name_revision(e->d_name, &rev)) { closedir(d); return PC_LN_SCHEMA_REJECTED; }
        st = pc_ln_intent_probe(idir, e->d_name, head, sizeof(head), state, sizeof(state));
        if (st != PC_LN_OK) { closedir(d); return st; }
        /* C04 5.4: only a COHERENT revision is current; a PENDING_OWNER_TRANSITIONS revision never is. */
        if (strcmp(state, "COHERENT") == 0 &&
            ((selected_revision == 0UL && rev > best) || (selected_revision != 0UL && rev == selected_revision))) best = rev;
    }
    if (errno != 0) { closedir(d); return PC_LN_IO_ERROR; }
    closedir(d);
    if (best == 0ULL) return PC_LN_NOT_FOUND;
    snprintf(name, sizeof(name), "%06llu", best);
    if (!pc_ln_join(path, sizeof(path), idir, name)) return PC_LN_INVALID_ARGUMENT;

    if (lstat(path,&named)!=0) return (errno==ENOENT ? PC_LN_SCHEMA_REJECTED : PC_LN_IO_ERROR);
    if (!S_ISREG(named.st_mode)) return PC_LN_SCHEMA_REJECTED;
    fd = open(path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return PC_LN_IO_ERROR;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_dev!=named.st_dev || sb.st_ino!=named.st_ino || sb.st_size!=named.st_size || sb.st_size <= 0 ||
        (unsigned long long)sb.st_size > PC_LN_INTENT_MAX + 1024ULL) {
        close(fd); return PC_LN_SCHEMA_REJECTED;
    }
    record = (char *)malloc((size_t)sb.st_size + 1);
    if (record == NULL) { close(fd); return PC_LN_IO_ERROR; }
    while (total < (size_t)sb.st_size) {
        ssize_t n = read(fd, record + total, (size_t)sb.st_size - total);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
    }
    if (fstat(fd,&after)!=0 || lstat(path,&named)!=0 || !S_ISREG(named.st_mode) || after.st_dev!=sb.st_dev || after.st_ino!=sb.st_ino || after.st_size!=sb.st_size || named.st_dev!=sb.st_dev || named.st_ino!=sb.st_ino || named.st_size!=sb.st_size) { free(record); close(fd); return PC_LN_IO_ERROR; }
    close(fd);
    record[total] = '\0';
    body = strstr(record, "\n\n");
    if (total != (size_t)sb.st_size || body == NULL ||
        !pc_ln_schema_is(record, PC_LN_SCHEMA_INTENT) ||
        !pc_ln_kv(record, "length", value, sizeof(value)) ||
        !pc_ln_parse_ull(value, &length) ||
        !pc_ln_kv(record, "state", state_value, sizeof(state_value)) ||
        strcmp(state_value, "COHERENT") != 0) {
        free(record); return PC_LN_SCHEMA_REJECTED;
    }
    if (selected_revision != 0UL &&
        (pc_ln_intent_header_check(name, record) != PC_LN_OK ||
         !pc_ln_kv(record, "lineage_id", lineage_value, sizeof(lineage_value)) || strcmp(lineage_value, lineage_id) != 0)) {
        free(record); return PC_LN_SCHEMA_REJECTED;
    }
    body += 2;
    header_len = (size_t)(body - record);
    if (header_len + (size_t)length != total) { free(record); return PC_LN_SCHEMA_REJECTED; }
    if (out_len != NULL) *out_len = (size_t)length;
    if (out_revision != NULL) *out_revision = (unsigned long)best;
    if (buffer == NULL || cap < (size_t)length) { free(record); return PC_LN_INVALID_ARGUMENT; }
    memcpy(buffer, body, (size_t)length);
    free(record);
    return PC_LN_OK;
}

pc_ln_status pc_ln_intent_read_latest(const char *history_root, const char *lineage_id,
                                      void *buffer, size_t cap, size_t *out_len,
                                      unsigned long *out_revision)
{
    return pc_ln_intent_read_selected(history_root, lineage_id, 0UL, buffer, cap, out_len, out_revision);
}

pc_ln_status pc_ln_intent_read_revision(const char *history_root, const char *lineage_id,
                                        unsigned long revision, void *buffer, size_t cap,
                                        size_t *out_len)
{
    if (revision == 0UL) return PC_LN_INVALID_ARGUMENT;
    return pc_ln_intent_read_selected(history_root, lineage_id, revision, buffer, cap, out_len, NULL);
}

static pc_ln_status pc_ln_read_head(const char *dir, char *segment,
                                    size_t cap, unsigned long long *epoch)
{
    char path[PC_LN_PATH_MAX], buf[PC_LN_RECORD_MAX], value[64];
    pc_ln_status st;
    if (!pc_ln_join(path, sizeof(path), dir, "SEGMENT_HEAD")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
    if (st != PC_LN_OK) return st;
    if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_HEAD) ||
        !pc_ln_kv(buf, "segment_id", segment, cap) ||
        !pc_ln_kv(buf, "epoch", value, sizeof(value)) ||
        !pc_ln_parse_ull(value, epoch))
        return PC_LN_SCHEMA_REJECTED;
    return PC_LN_OK;
}

/* The published head, not the set of prepared segment files, defines chronology. */
static pc_ln_status pc_ln_export_read(const char *path, char *out, size_t cap)
{
    int fd; ssize_t n; size_t used=0; struct stat before, after, named;
    fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return (errno==ENOENT ? PC_LN_NOT_FOUND : PC_LN_IO_ERROR);
    if (fstat(fd,&before)!=0 || !S_ISREG(before.st_mode) || before.st_uid!=getuid() || before.st_nlink!=1 || before.st_size<0 || (unsigned long long)before.st_size>=cap-1U) { close(fd); return PC_LN_SCHEMA_REJECTED; }
    while (used<cap-1U) { n=read(fd,out+used,cap-1U-used); if(n<0 && errno==EINTR) continue; if(n<0){close(fd);return PC_LN_IO_ERROR;} if(n==0)break; used+=(size_t)n; }
    {
        int valid=(used==(size_t)before.st_size && memchr(out,'\0',used)==NULL && fstat(fd,&after)==0 && lstat(path,&named)==0 && S_ISREG(named.st_mode) && before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size && before.st_dev==named.st_dev && before.st_ino==named.st_ino && before.st_size==named.st_size);
#if defined(__APPLE__)
        if (valid && (before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec)) valid=0;
#else
        if (valid && (before.st_mtime!=after.st_mtime || before.st_ctime!=after.st_ctime)) valid=0;
#endif
        if(close(fd)!=0)valid=0;
        if(!valid)return PC_LN_IO_ERROR;
    }
    out[used]='\0'; return PC_LN_OK;
}

/* Component audit C02-01: the chain is collected newest-first straight into OUT (bounded by CAP, as before) instead of a
 * fixed 128-entry array, so every chain the writer can produce is readable.  Cycle and duplicate protection is kept: epochs
 * must strictly decrease, and an identifier already in the chain is rejected. */
static int pc_ln_chain_lists(const char *out, size_t used, const char *id, size_t len)
{
    size_t p=0U, q;
    while (p<used) { q=p; while (q<used && out[q]!='\n') q++; if (q-p==len && memcmp(out+p,id,len)==0) return 1; p=q+1U; }
    return 0;
}
static void pc_ln_chain_reverse(char *s, size_t a, size_t b) /* reverse bytes [a,b) */
{
    char t;
    while (a+1U<b) { b--; t=s[a]; s[a]=s[b]; s[b]=t; a++; }
}
static pc_ln_status pc_ln_segment_chain_collect(const char *history_root, const char *lineage_id, char *out, size_t cap)
{
    char dir[PC_LN_PATH_MAX], sdir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], raw[PC_LN_RECORD_MAX], again[PC_LN_RECORD_MAX], expected[PC_LN_RECORD_MAX];
    char id[PC_LN_ID_MAX+1], pred[PC_LN_ID_MAX+1], owner[PC_LN_ID_MAX+1], value[64];
    unsigned long long epoch, previous_epoch; size_t count=0, used=0, len, a, b; int n; pc_ln_status st;
    out[0]='\0'; st=pc_ln_lineage_dir(history_root,lineage_id,dir,sizeof(dir)); if(st!=PC_LN_OK)return st;
    if (!pc_ln_join(path,sizeof(path),dir,"SEGMENT_HEAD") || !pc_ln_join(sdir,sizeof(sdir),dir,"segments")) return PC_LN_INVALID_ARGUMENT;
    st=pc_ln_export_read(path,raw,sizeof(raw)); if(st!=PC_LN_OK)return st;
    if (!pc_ln_schema_is(raw,PC_LN_SCHEMA_HEAD) || !pc_ln_kv(raw,"lineage_id",owner,sizeof(owner)) || strcmp(owner,lineage_id)!=0 ||
        !pc_ln_kv(raw,"segment_id",id,sizeof(id)) || !pc_ln_identifier_valid(id) || !pc_ln_kv(raw,"epoch",value,sizeof(value)) || !pc_ln_parse_ull(value,&epoch) || epoch==0ULL) return PC_LN_SCHEMA_REJECTED;
    n=snprintf(expected,sizeof(expected),"schema_id=%s\nlineage_id=%s\nsegment_id=%s\nepoch=%llu\n",PC_LN_SCHEMA_HEAD,lineage_id,id,epoch);
    if(n<0 || (size_t)n>=sizeof(expected) || strcmp(raw,expected)!=0)return PC_LN_SCHEMA_REJECTED;
    previous_epoch=epoch;
    while(id[0]!='\0') {
        len=strlen(id);
        if(pc_ln_chain_lists(out,used,id,len))return PC_LN_SCHEMA_REJECTED;
        if(len+1U>=cap-used)return PC_LN_INVALID_ARGUMENT;
        memcpy(out+used,id,len); used+=len; out[used++]='\n'; out[used]='\0'; count++;
        if(!pc_ln_join(path,sizeof(path),sdir,id))return PC_LN_INVALID_ARGUMENT;
        st=pc_ln_export_read(path,again,sizeof(again)); if(st!=PC_LN_OK)return st;
        if (!pc_ln_schema_is(again,PC_LN_SCHEMA_SEGMENT) || !pc_ln_kv(again,"lineage_id",owner,sizeof(owner)) || strcmp(owner,lineage_id)!=0 ||
            !pc_ln_kv(again,"segment_id",owner,sizeof(owner)) || strcmp(owner,id)!=0 || !pc_ln_kv(again,"predecessor_segment_id",pred,sizeof(pred)) ||
            (pred[0]!='\0' && !pc_ln_identifier_valid(pred)) || !pc_ln_kv(again,"epoch",value,sizeof(value)) || !pc_ln_parse_ull(value,&epoch) || epoch==0ULL || epoch>previous_epoch) return PC_LN_SCHEMA_REJECTED;
        if (count>1U && epoch==previous_epoch) return PC_LN_SCHEMA_REJECTED;
        n=snprintf(expected,sizeof(expected),"schema_id=%s\nlineage_id=%s\nsegment_id=%s\npredecessor_segment_id=%s\nepoch=%llu\n",PC_LN_SCHEMA_SEGMENT,lineage_id,id,pred,epoch);
        if(n<0 || (size_t)n>=sizeof(expected) || strcmp(again,expected)!=0 || (count==1U && epoch!=previous_epoch)) return PC_LN_SCHEMA_REJECTED;
        previous_epoch=epoch; strcpy(id,pred);
    }
    if(!pc_ln_join(path,sizeof(path),dir,"SEGMENT_HEAD"))return PC_LN_INVALID_ARGUMENT;
    st=pc_ln_export_read(path,again,sizeof(again)); if(st!=PC_LN_OK || strcmp(raw,again)!=0)return PC_LN_IO_ERROR;
    /* oldest first, as before: reverse the line order in place */
    if (used>1U) {
        pc_ln_chain_reverse(out,0U,used-1U);
        for (a=0U; a<used-1U; a=b+1U) { b=a; while (b<used-1U && out[b]!='\n') b++; pc_ln_chain_reverse(out,a,b); }
    }
    return PC_LN_OK;
}

pc_ln_status pc_ln_segment_chain(const char *history_root, const char *lineage_id, char *out, size_t cap)
{
    pc_ln_status st;
    if (out==NULL || cap==0U) return PC_LN_INVALID_ARGUMENT;
    st=pc_ln_segment_chain_collect(history_root,lineage_id,out,cap);
    if (st!=PC_LN_OK) out[0]='\0';
    return st;
}

pc_ln_status pc_ln_segment_begin(const pc_ln_lease *lineage,
                                 const char *segment_id,
                                 char *predecessor_out,
                                 size_t predecessor_cap)
{
    char dir[PC_LN_PATH_MAX], sdir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    char predecessor[PC_LN_ID_MAX + 1];
    char record[PC_LN_RECORD_MAX];
    unsigned long long head_epoch = 0ULL;
    pc_ln_status st;
    int n;

    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    if (!pc_ln_identifier_valid(segment_id)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(sdir, sizeof(sdir), dir, "segments") ||
        !pc_ln_join(path, sizeof(path), sdir, segment_id))
        return PC_LN_INVALID_ARGUMENT;
    if (pc_ln_is_regular(path)) return PC_LN_EXISTS;

    predecessor[0] = '\0';
    st = pc_ln_read_head(dir, predecessor, sizeof(predecessor), &head_epoch);
    if (st == PC_LN_NOT_FOUND) {
        predecessor[0] = '\0';
        st = pc_ln_head_absence_check(dir);       /* G5C9 CD-2: a lost head never restarts the chain */
        if (st != PC_LN_OK) return st;
    }
    else if (st != PC_LN_OK) return st;
    else if (head_epoch >= lineage->epoch) return PC_LN_STALE_EPOCH;

    /* C13 D-09: a segment record whose predecessor is the current head but which never became the head is the residue of
     * an interrupted begin (the head is the commit point).  Under the held lease it is removed before the new segment is
     * written, so the chain stays linear and the lineage has exactly one first segment. */
    {
        DIR *sd = opendir(sdir);
        struct dirent *se;
        char opath[PC_LN_PATH_MAX], obuf[PC_LN_RECORD_MAX], opred[PC_LN_ID_MAX + 8];
        if (sd == NULL) return PC_LN_IO_ERROR;
        while ((se = readdir(sd)) != NULL) {
            if (se->d_name[0] == '.' || strcmp(se->d_name, predecessor) == 0) continue;
            if (!pc_ln_join(opath, sizeof(opath), sdir, se->d_name)) continue;
            if (pc_ln_read_small(opath, obuf, sizeof(obuf), NULL) != PC_LN_OK) continue;
            if (!pc_ln_kv(obuf, "predecessor_segment_id", opred, sizeof(opred))) continue;
            if (strcmp(opred, predecessor) == 0) (void)unlink(opath);
        }
        closedir(sd);
        (void)pc_ln_fsync_dir(sdir);   /* G5C16-BEST-EFFORT: F37-21 (an orphan that reappears is removed again by the next begin) */
    }

    n = snprintf(record, sizeof(record),
                 "schema_id=%s\nlineage_id=%s\nsegment_id=%s\npredecessor_segment_id=%s\nepoch=%llu\n",
                 PC_LN_SCHEMA_SEGMENT, lineage->lineage_id, segment_id,
                 predecessor, lineage->epoch);
    if (n <= 0 || (size_t)n >= sizeof(record)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_write_atomic(sdir, segment_id, record, (size_t)n);
    if (st != PC_LN_OK) return st;

    n = snprintf(record, sizeof(record),
                 "schema_id=%s\nlineage_id=%s\nsegment_id=%s\nepoch=%llu\n",
                 PC_LN_SCHEMA_HEAD, lineage->lineage_id, segment_id, lineage->epoch);
    if (n <= 0 || (size_t)n >= sizeof(record)) return PC_LN_INVALID_ARGUMENT;
    /* Fence again immediately before the head moves. */
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_write_atomic(dir, "SEGMENT_HEAD", record, (size_t)n);
    if (st != PC_LN_OK) return st;

    if (predecessor_out != NULL && predecessor_cap > 0) {
        if (strlen(predecessor) >= predecessor_cap) return PC_LN_INVALID_ARGUMENT;
        strcpy(predecessor_out, predecessor);
    }
    return PC_LN_OK;
}

/* G5C9 CD-1: parses a cursor record including the born turn-0 cursor (empty segment, epoch 0). */
static pc_ln_status pc_ln_parse_cursor_any(const char *buf, pc_ln_cursor *out)
{
    char value[64];
    unsigned long long turn;
    if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_TURN) ||
        !pc_ln_kv(buf, "lineage_id", out->lineage_id, sizeof(out->lineage_id)) ||
        !pc_ln_kv(buf, "segment_id", out->segment_id, sizeof(out->segment_id)) ||
        !pc_ln_kv(buf, "epoch", value, sizeof(value)) ||
        !pc_ln_parse_ull(value, &out->epoch) ||
        !pc_ln_kv(buf, "turn", value, sizeof(value)) ||
        !pc_ln_parse_ull(value, &turn) ||
        turn > (unsigned long long)(~0UL))
        return PC_LN_SCHEMA_REJECTED;
    if (turn == 0ULL && (out->segment_id[0] != '\0' || out->epoch != 0ULL)) return PC_LN_SCHEMA_REJECTED;
    if (turn != 0ULL && !pc_ln_identifier_valid(out->segment_id)) return PC_LN_SCHEMA_REJECTED;
    out->turn = (unsigned long)turn;
    return PC_LN_OK;
}

pc_ln_status pc_ln_cursor_read(const char *history_root,
                               const char *lineage_id,
                               pc_ln_cursor *out)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], buf[PC_LN_RECORD_MAX];
    pc_ln_status st;
    if (out == NULL) return PC_LN_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(path, sizeof(path), dir, "TURN_COMMITTED")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_read_small(path, buf, sizeof(buf), NULL);
    if (st == PC_LN_NOT_FOUND) {
        /* G5C9 CD-1: the cursor is born with the lineage.  Absent cursor of an existing lineage = corruption. */
        char marker[PC_LN_PATH_MAX];
        if (!pc_ln_join(marker, sizeof(marker), dir, "LINEAGE")) return PC_LN_INVALID_ARGUMENT;
        memset(out, 0, sizeof(*out));
        return pc_ln_entry_present(marker) ? PC_LN_SCHEMA_REJECTED : PC_LN_NOT_FOUND;
    }
    if (st != PC_LN_OK) return st;
    st = pc_ln_parse_cursor_any(buf, out);
    if (st == PC_LN_OK && strcmp(out->lineage_id, lineage_id) != 0)
        st = PC_LN_SCHEMA_REJECTED;
    if (st == PC_LN_OK && out->turn == 0UL) { memset(out, 0, sizeof(*out)); return PC_LN_NOT_FOUND; }   /* born: nothing committed */
    if (st != PC_LN_OK) memset(out, 0, sizeof(*out));
    return st;
}


pc_ln_status pc_ln_turn_commit(const pc_ln_lease *lineage,
                               const char *segment_id,
                               unsigned long turn)
{
    char dir[PC_LN_PATH_MAX];
    char head[PC_LN_ID_MAX + 1];
    char record[PC_LN_RECORD_MAX];
    unsigned long long head_epoch = 0ULL;
    pc_ln_cursor existing;
    pc_ln_status st;
    int n;

    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (turn == 0UL || !pc_ln_identifier_valid(segment_id)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;

    /* Only the current segment of the current epoch may commit. */
    st = pc_ln_read_head(dir, head, sizeof(head), &head_epoch);
    if (st != PC_LN_OK) return (st == PC_LN_NOT_FOUND ? PC_LN_NOT_HELD : st);
    if (strcmp(head, segment_id) != 0 || head_epoch != lineage->epoch)
        return PC_LN_STALE_EPOCH;

    st = pc_ln_cursor_read(lineage->history_root, lineage->lineage_id, &existing);
    if (st == PC_LN_OK) {
        if (existing.epoch > lineage->epoch) return PC_LN_STALE_EPOCH;
        /* C13 D-15: the committed-turn ordinal is lineage-wide and strictly increasing across segments and epochs. */
        if (turn <= existing.turn) return PC_LN_NON_MONOTONIC;
    } else if (st != PC_LN_NOT_FOUND) {
        return st;
    }

    n = snprintf(record, sizeof(record),
                 "schema_id=%s\nlineage_id=%s\nsegment_id=%s\nepoch=%llu\nturn=%lu\n",
                 PC_LN_SCHEMA_TURN, lineage->lineage_id, segment_id,
                 lineage->epoch, turn);
    if (n <= 0 || (size_t)n >= sizeof(record)) return PC_LN_INVALID_ARGUMENT;
    return pc_ln_write_turn_committed(dir, record, (size_t)n);
}

/* ------------------------------------------------------------------ */
/* owner-store primitives                                       */
/* ------------------------------------------------------------------ */

static int pc_ln_relative_dir_valid(const char *rel)
{
    char seg[PC_LN_ID_MAX + 1];
    size_t n = 0;
    if (rel == NULL || *rel == '\0') return 0;
    for (;; rel++) {
        if (*rel == '/' || *rel == '\0') {
            seg[n] = '\0';
            if (!pc_ln_identifier_valid(seg)) return 0;
            if (*rel == '\0') return 1;
            n = 0;
            continue;
        }
        if (n >= PC_LN_ID_MAX) return 0;
        seg[n++] = *rel;
    }
}

pc_ln_status pc_ln_lineage_subpath(const char *history_root,
                                   const char *lineage_id,
                                   const char *relative_dir,
                                   char *out, size_t cap)
{
    char dir[PC_LN_PATH_MAX];
    pc_ln_status st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_relative_dir_valid(relative_dir)) return PC_LN_INVALID_ARGUMENT;
    if (!pc_ln_join(out, cap, dir, relative_dir)) return PC_LN_INVALID_ARGUMENT;
    return PC_LN_OK;
}

static pc_ln_status pc_ln_ensure_subdirs(const char *lineage_dir, const char *rel,
                                         char *out, size_t cap)
{
    char partial[PC_LN_PATH_MAX];
    const char *p = rel;
    size_t base = strlen(lineage_dir);
    if (base + 1 + strlen(rel) >= sizeof(partial) || base + 1 + strlen(rel) >= cap)
        return PC_LN_INVALID_ARGUMENT;
    strcpy(partial, lineage_dir);
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t len = (slash != NULL ? (size_t)(slash - p) : strlen(p));
        size_t cur = strlen(partial);
        partial[cur] = '/';
        memcpy(partial + cur + 1, p, len);
        partial[cur + 1 + len] = '\0';
        if (pc_ln_ensure_dir(partial) != PC_LN_OK) return PC_LN_IO_ERROR;
        if (slash == NULL) break;
        p = slash + 1;
    }
    strcpy(out, partial);
    return PC_LN_OK;
}

pc_ln_status pc_ln_write_record(const pc_ln_lease *lineage,
                                const char *relative_dir,
                                const char *name,
                                const void *data, size_t len)
{
    char dir[PC_LN_PATH_MAX], target[PC_LN_PATH_MAX];
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (!pc_ln_relative_dir_valid(relative_dir) || !pc_ln_identifier_valid(name) ||
        (data == NULL && len != 0))
        return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    st = pc_ln_ensure_subdirs(dir, relative_dir, target, sizeof(target));
    if (st != PC_LN_OK) return st;
    return pc_ln_write_atomic(target, name, (data != NULL ? data : ""), len);
}

pc_ln_status pc_ln_append_record(const pc_ln_lease *lineage, const char *relative_dir,
                                 const char *name, const void *data, size_t len)
{
    char dir[PC_LN_PATH_MAX], target[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    const char *p = (const char *)data; size_t done = 0; int fd, sync_error, close_error; struct stat sb;
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (!pc_ln_relative_dir_valid(relative_dir) || !pc_ln_identifier_valid(name) || (data == NULL && len != 0)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage); if (st != PC_LN_OK) return st;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir)); if (st != PC_LN_OK) return st;
    st = pc_ln_ensure_subdirs(dir, relative_dir, target, sizeof(target)); if (st != PC_LN_OK) return st;
    if (!pc_ln_join(path, sizeof(path), target, name)) return PC_LN_INVALID_ARGUMENT;
    pc_mj_labelled_enter(); pc_mj_note(PC_MJ_STORE_WRITE, path);
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
    if (fd < 0) { pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) { close(fd); pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
        done += (size_t)n;
    }
    sync_error = pc_ln_durable_sync(fd); close_error = close(fd);
    if (sync_error != 0 || close_error != 0) { pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
    st = pc_ln_fsync_dir_published(target); pc_mj_labelled_leave(); return st;
}

pc_ln_status pc_ln_remove_record(const pc_ln_lease *lineage,
                                 const char *relative_dir,
                                 const char *name)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (!pc_ln_identifier_valid(name)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_lineage_subpath(lineage->history_root, lineage->lineage_id,
                               relative_dir, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(path, sizeof(path), dir, name)) return PC_LN_INVALID_ARGUMENT;
    pc_mj_labelled_enter();                                   /* G5C16 RD-14: a labelled store removal */
    pc_mj_note(PC_MJ_STORE_REMOVE, path);
    if (unlink(path) != 0 && errno != ENOENT) { pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
    st = pc_ln_fsync_dir(dir);
    pc_mj_labelled_leave();
    return st;
}

/* ------------------------------------------------------------------ */
/* S1 revisions (C04 5.4; C13 D-03)                                    */
/* ------------------------------------------------------------------ */

static pc_ln_status pc_ln_intent_highest(const char *idir, unsigned long long *out)
{
    char dir[PC_LN_PATH_MAX], *slash;
    DIR *d;
    struct dirent *e;
    unsigned long long rev, best = 0ULL;
    pc_ln_status st;
    if (strlen(idir) >= sizeof(dir)) return PC_LN_INVALID_ARGUMENT;
    strcpy(dir, idir);
    slash = strrchr(dir, '/');
    if (slash == NULL) return PC_LN_INVALID_ARGUMENT;
    *slash = '\0';
    st = pc_ln_intent_opendir(dir, idir, &d);   /* G5C9 CD-3 */
    if (st != PC_LN_OK) return st;
    while ((errno=0, e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        if (!pc_ln_intent_name_revision(e->d_name, &rev)) { closedir(d); return PC_LN_SCHEMA_REJECTED; }
        if (rev > best) best = rev;
    }
    if (errno != 0) { closedir(d); return PC_LN_IO_ERROR; }
    closedir(d);
    *out = best;
    /* the lineage was created with revision 1: an existing but empty intent store is corruption */
    return best == 0ULL ? PC_LN_SCHEMA_REJECTED : PC_LN_OK;
}

static pc_ln_status pc_ln_intent_write_rev(const pc_ln_lease *lineage, const char *idir, unsigned long long rev,
                                           const char *state, const void *intent, size_t len, int create_new)
{
    char header[512], name[32];
    char *record;
    int n;
    pc_ln_status st;
    n = snprintf(header, sizeof(header), "schema_id=%s\nlineage_id=%s\nrevision=%llu\nstate=%s\nlength=%lu\n\n",
                 PC_LN_SCHEMA_INTENT, lineage->lineage_id, rev, state, (unsigned long)len);
    if (n <= 0 || (size_t)n >= sizeof(header)) return PC_LN_INVALID_ARGUMENT;
    record = (char *)malloc((size_t)n + len);
    if (record == NULL) return PC_LN_IO_ERROR;
    memcpy(record, header, (size_t)n);
    memcpy(record + n, intent, len);
    snprintf(name, sizeof(name), "%06llu", rev);
    st = pc_ln_fence_check(lineage);
    if (st == PC_LN_OK) st = (create_new ? pc_ln_write_atomic_new(idir, name, record, (size_t)n + len, 0644) : pc_ln_write_atomic(idir, name, record, (size_t)n + len));
    free(record);
    return st;
}

pc_ln_status pc_ln_intent_revise(const pc_ln_lease *lineage, const void *intent, size_t intent_len,
                                 unsigned long *out_revision)
{
    char dir[PC_LN_PATH_MAX], idir[PC_LN_PATH_MAX];
    unsigned long long best = 0ULL;
    unsigned long pending = 0UL;
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (intent == NULL || intent_len == 0 || intent_len > PC_LN_INTENT_MAX) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_intent_pending(lineage->history_root, lineage->lineage_id, &pending);
    if (st != PC_LN_OK) return st;              /* G5C9 CD-3: never revise on top of an unreadable or damaged latest revision */
    if (pending != 0UL) return PC_LN_EXISTS;    /* one pending revision at a time: no mixed scope */
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(idir, sizeof(idir), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_intent_highest(idir, &best);
    if (st != PC_LN_OK) return st;
    st = pc_ln_intent_write_rev(lineage, idir, best + 1ULL, "PENDING_OWNER_TRANSITIONS", intent, intent_len, 1);
    if (st == PC_LN_OK && out_revision != NULL) *out_revision = (unsigned long)(best + 1ULL);
    return st;
}

pc_ln_status pc_ln_intent_pending(const char *history_root, const char *lineage_id, unsigned long *out_revision)
{
    char dir[PC_LN_PATH_MAX], idir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], head[PC_LN_RECORD_MAX], state[40], name[32];
    unsigned long long best = 0ULL;
    pc_ln_status st;
    if (out_revision != NULL) *out_revision = 0UL;
    st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(idir, sizeof(idir), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_intent_highest(idir, &best);
    if (st != PC_LN_OK) return st;
    snprintf(name, sizeof(name), "%06llu", best);
    if (!pc_ln_join(path, sizeof(path), idir, name)) return PC_LN_INVALID_ARGUMENT;
    st=pc_ln_intent_probe(idir,name,head,sizeof(head),state,sizeof(state));
    if (st!=PC_LN_OK) return st;
    if (strcmp(state, "PENDING_OWNER_TRANSITIONS") == 0 && out_revision != NULL) *out_revision = (unsigned long)best;
    return PC_LN_OK;
}

pc_ln_status pc_ln_intent_discard_pending(const pc_ln_lease *lineage)
{
    char dir[PC_LN_PATH_MAX], idir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], name[32];
    unsigned long pending = 0UL;
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_intent_pending(lineage->history_root, lineage->lineage_id, &pending);
    if (st != PC_LN_OK || pending == 0UL) return st;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(idir, sizeof(idir), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    snprintf(name, sizeof(name), "%06lu", pending);
    if (!pc_ln_join(path, sizeof(path), idir, name)) return PC_LN_INVALID_ARGUMENT;
    pc_mj_labelled_enter();                                   /* G5C16 RD-14: a labelled store removal */
    pc_mj_note(PC_MJ_STORE_REMOVE, path);
    if (unlink(path) != 0) { pc_mj_labelled_leave(); return PC_LN_IO_ERROR; }
    st = pc_ln_fsync_dir(idir);
    pc_mj_labelled_leave();
    return st;
}

pc_ln_status pc_ln_intent_mark_coherent(const pc_ln_lease *lineage, unsigned long revision)
{
    char dir[PC_LN_PATH_MAX], idir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], name[32], value[64];
    unsigned long pending = 0UL;
    char *record, *body;
    struct stat sb;
    size_t total = 0;
    unsigned long long length;
    int fd;
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (revision==0UL) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_intent_pending(lineage->history_root, lineage->lineage_id, &pending);
    if (st != PC_LN_OK) return st;
    if (pending != revision) {
        unsigned long selected=0UL, selectedAfter=0UL;
        size_t bodyLength=0U, checked=0U;
        struct stat named, opened, after, parent, parentAfter, parentOpened;
        char state[40], owner[PC_LN_ID_MAX+1], *again;
        int syncOK, directoryFD;
        st=pc_ln_intent_read_latest(lineage->history_root,lineage->lineage_id,NULL,0U,&bodyLength,&selected);
        if (st!=PC_LN_INVALID_ARGUMENT && st!=PC_LN_OK) return st;
        if (selected!=revision || bodyLength==0U) return PC_LN_NOT_FOUND;
        st=pc_ln_lineage_dir(lineage->history_root,lineage->lineage_id,dir,sizeof(dir));
        if (st!=PC_LN_OK || !pc_ln_join(idir,sizeof(idir),dir,"intent")) return PC_LN_IO_ERROR;
        snprintf(name,sizeof(name),"%06lu",revision);
        if (!pc_ln_join(path,sizeof(path),idir,name)) return PC_LN_INVALID_ARGUMENT;
        if (lstat(idir,&parent)!=0 || !S_ISDIR(parent.st_mode) || lstat(path,&named)!=0 || !S_ISREG(named.st_mode) ||
            named.st_size<=0 || (unsigned long long)named.st_size>PC_LN_INTENT_MAX+1024ULL) return PC_LN_SCHEMA_REJECTED;
        fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (fd<0) return PC_LN_IO_ERROR;
        if (fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino || opened.st_size!=named.st_size) { close(fd); return PC_LN_IO_ERROR; }
        record=(char *)malloc((size_t)opened.st_size+1U);
        again=(char *)malloc((size_t)opened.st_size);
        if (record==NULL || again==NULL) { free(record); free(again); close(fd); return PC_LN_IO_ERROR; }
        while (total<(size_t)opened.st_size) { ssize_t n=read(fd,record+total,(size_t)opened.st_size-total); if (n<0 && errno==EINTR) continue; if(n<=0) break; total+=(size_t)n; }
        record[total]='\0'; body=strstr(record,"\n\n");
        if (total!=(size_t)opened.st_size || body==NULL || pc_ln_intent_header_check(name,record)!=PC_LN_OK ||
            !pc_ln_kv(record,"state",state,sizeof(state)) || strcmp(state,"COHERENT")!=0 ||
            !pc_ln_kv(record,"lineage_id",owner,sizeof(owner)) || strcmp(owner,lineage->lineage_id)!=0 ||
            !pc_ln_kv(record,"length",value,sizeof(value)) || !pc_ln_parse_ull(value,&length) ||
            length!=bodyLength || (size_t)(body+2-record)+(size_t)length!=total || memchr(body+2,'\0',(size_t)length)!=NULL) {
            free(record); free(again); close(fd); return PC_LN_SCHEMA_REJECTED;
        }
        directoryFD=open(idir,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (directoryFD<0 || fstat(directoryFD,&parentOpened)!=0 || !S_ISDIR(parentOpened.st_mode) ||
            parentOpened.st_dev!=parent.st_dev || parentOpened.st_ino!=parent.st_ino) {
            if (directoryFD>=0) close(directoryFD); free(record); free(again); close(fd); return PC_LN_IO_ERROR;
        }
        pc_mj_labelled_enter();
        syncOK=(pc_ln_durable_sync(fd)==0);
        if (syncOK) syncOK=(!pc_ln_testing_dir_sync_fails(idir) && pc_ln_durable_sync(directoryFD)==0);
        pc_mj_labelled_leave();
        close(directoryFD);
        if (!syncOK || lseek(fd,0,SEEK_SET)<0) { free(record); free(again); close(fd); return PC_LN_IO_ERROR; }
        while (checked<total) { ssize_t n=read(fd,again+checked,total-checked); if(n<0 && errno==EINTR) continue; if(n<=0) break; checked+=(size_t)n; }
        st=pc_ln_intent_read_latest(lineage->history_root,lineage->lineage_id,NULL,0U,&bodyLength,&selectedAfter);
        syncOK=(checked==total && memcmp(record,again,total)==0 && fstat(fd,&after)==0 && S_ISREG(after.st_mode) &&
            after.st_dev==opened.st_dev && after.st_ino==opened.st_ino && after.st_size==opened.st_size &&
            lstat(path,&named)==0 && S_ISREG(named.st_mode) && named.st_dev==opened.st_dev && named.st_ino==opened.st_ino && named.st_size==opened.st_size &&
            lstat(idir,&parentAfter)==0 && S_ISDIR(parentAfter.st_mode) && parentAfter.st_dev==parent.st_dev && parentAfter.st_ino==parent.st_ino &&
            (st==PC_LN_INVALID_ARGUMENT || st==PC_LN_OK) && selectedAfter==revision && pc_ln_fence_check(lineage)==PC_LN_OK);
        free(record); free(again); close(fd);
        return syncOK ? PC_LN_OK : PC_LN_IO_ERROR;
    }
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_join(idir, sizeof(idir), dir, "intent")) return PC_LN_INVALID_ARGUMENT;
    snprintf(name, sizeof(name), "%06lu", revision);
    if (!pc_ln_join(path, sizeof(path), idir, name)) return PC_LN_INVALID_ARGUMENT;
    fd = open(path, O_RDONLY);
    if (fd < 0) return PC_LN_IO_ERROR;
    if (fstat(fd, &sb) != 0 || sb.st_size <= 0) { close(fd); return PC_LN_SCHEMA_REJECTED; }
    record = (char *)malloc((size_t)sb.st_size + 1);
    if (record == NULL) { close(fd); return PC_LN_IO_ERROR; }
    while (total < (size_t)sb.st_size) {
        ssize_t r = read(fd, record + total, (size_t)sb.st_size - total);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    record[total] = '\0';
    body = strstr(record, "\n\n");
    if (body == NULL || !pc_ln_kv(record, "length", value, sizeof(value)) || !pc_ln_parse_ull(value, &length) ||
        (size_t)(body + 2 - record) + (size_t)length != total) { free(record); return PC_LN_SCHEMA_REJECTED; }
    body += 2;
    st = pc_ln_intent_write_rev(lineage, idir, (unsigned long long)revision, "COHERENT", body, (size_t)length, 0);
    free(record);
    return st;
}

/* ------------------------------------------------------------------ */
/* G5C9 store high-water marks and create-exclusive records            */
/* ------------------------------------------------------------------ */

static int pc_ln_hwm_store_valid(const char *store)
{
    int i;
    for (i = 0; pc_ln_hwm_born[i] != NULL; i++) if (strcmp(pc_ln_hwm_born[i], store) == 0) return 1;
    return 0;
}

static int pc_ln_hwm_key_valid(const char *key)
{
    return pc_ln_identifier_valid(key) && strcmp(key, "schema_id") != 0 && strcmp(key, "store") != 0;
}

static pc_ln_status pc_ln_hwm_load(const char *history_root, const char *lineage_id, const char *store,
                                   char *buf, size_t cap)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], value[PC_LN_ID_MAX + 8];
    pc_ln_status st;
    if (store == NULL || !pc_ln_hwm_store_valid(store)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_lineage_dir(history_root, lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if ((size_t)snprintf(path, sizeof(path), "%s/%s/%s", dir, PC_LN_HWM_DIR, store) >= sizeof(path)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_read_small(path, buf, cap, NULL);
    if (st == PC_LN_NOT_FOUND) return PC_LN_SCHEMA_REJECTED;          /* born with the lineage: absence is damage */
    if (st != PC_LN_OK) return st;
    if (!pc_ln_schema_is(buf, PC_LN_SCHEMA_HWM) || !pc_ln_kv(buf, "store", value, sizeof(value)) || strcmp(value, store) != 0)
        return PC_LN_SCHEMA_REJECTED;
    return PC_LN_OK;
}

pc_ln_status pc_ln_hwm_read(const char *history_root, const char *lineage_id, const char *store,
                            const char *key, unsigned long long *value)
{
    char buf[PC_LN_RECORD_MAX], text[64];
    pc_ln_status st;
    if (value == NULL || key == NULL || !pc_ln_hwm_key_valid(key)) return PC_LN_INVALID_ARGUMENT;
    *value = 0ULL;
    st = pc_ln_hwm_load(history_root, lineage_id, store, buf, sizeof(buf));
    if (st != PC_LN_OK) return st;
    if (!pc_ln_kv(buf, key, text, sizeof(text))) return PC_LN_OK;   /* never set */
    return pc_ln_parse_ull(text, value) ? PC_LN_OK : PC_LN_SCHEMA_REJECTED;
}

pc_ln_status pc_ln_hwm_set(const pc_ln_lease *lineage, const char *store, const char *key, unsigned long long value)
{
    char buf[PC_LN_RECORD_MAX], out[PC_LN_RECORD_MAX], line_key[PC_LN_ID_MAX + 8];
    const char *p;
    size_t used = 0;
    int n, replaced = 0;
    pc_ln_status st;
    unsigned long long current = 0ULL;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (key == NULL || !pc_ln_hwm_key_valid(key)) return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_hwm_read(lineage->history_root, lineage->lineage_id, store, key, &current);
    if (st != PC_LN_OK) return st;
    if (value < current) return PC_LN_NON_MONOTONIC;
    if (value == current) return PC_LN_OK;
    st = pc_ln_hwm_load(lineage->history_root, lineage->lineage_id, store, buf, sizeof(buf));
    if (st != PC_LN_OK) return st;
    for (p = buf; *p != '\0';) {
        const char *eol = strchr(p, '\n');
        const char *eq = strchr(p, '=');
        size_t len;
        if (eol == NULL || eq == NULL || eq > eol) return PC_LN_SCHEMA_REJECTED;
        len = (size_t)(eq - p);
        if (len >= sizeof(line_key)) return PC_LN_SCHEMA_REJECTED;
        memcpy(line_key, p, len); line_key[len] = '\0';
        if (strcmp(line_key, key) == 0) {
            n = snprintf(out + used, sizeof(out) - used, "%s=%llu\n", key, value);
            replaced = 1;
        } else {
            n = snprintf(out + used, sizeof(out) - used, "%.*s\n", (int)(eol - p), p);
        }
        if (n <= 0 || (size_t)n >= sizeof(out) - used) return PC_LN_INVALID_ARGUMENT;
        used += (size_t)n;
        p = eol + 1;
    }
    if (!replaced) {
        n = snprintf(out + used, sizeof(out) - used, "%s=%llu\n", key, value);
        if (n <= 0 || (size_t)n >= sizeof(out) - used) return PC_LN_INVALID_ARGUMENT;
        used += (size_t)n;
    }
    return pc_ln_write_record(lineage, PC_LN_HWM_DIR, store, out, used);
}

pc_ln_status pc_ln_hwm_check(unsigned long long max_present, unsigned long long present, unsigned long long mark,
                             int contiguous_required, int *roll)
{
    if (roll != NULL) *roll = 0;
    if (contiguous_required && present != max_present) return PC_LN_SCHEMA_REJECTED;   /* a lost record inside 1..M */
    if (max_present == mark) return PC_LN_OK;
    if (max_present == mark + 1ULL) { if (roll != NULL) *roll = 1; return PC_LN_OK; }  /* written, mark not yet advanced */
    return PC_LN_SCHEMA_REJECTED;   /* M < mark: the latest record(s) were lost; M > mark+1: not written by this protocol */
}

/* CC-9: allow exactly the private conductor catalogue spelling, without
 * widening lineage identifiers or admitting arbitrary long filenames. */
static int pc_ln_capture_catalogue_name(const char *relative_dir, const char *name, mode_t mode)
{
    static const char prefix[]="request-catalogue-"; size_t i;
    if (mode!=0600 || relative_dir==NULL || strcmp(relative_dir,"conductor")!=0 || name==NULL ||
        strlen(name)!=sizeof(prefix)-1U+64U+5U || strncmp(name,prefix,sizeof(prefix)-1U)!=0 ||
        strcmp(name+sizeof(prefix)-1U+64U,"-json")!=0) return 0;
    for(i=sizeof(prefix)-1U;i<sizeof(prefix)-1U+64U;i++)
        if (!((name[i]>='0' && name[i]<='9') || (name[i]>='a' && name[i]<='f'))) return 0;
    return 1;
}

static pc_ln_status pc_ln_write_record_new_mode(const pc_ln_lease *lineage, const char *relative_dir, const char *name,
                                                const void *data, size_t len, mode_t mode)
{
    char dir[PC_LN_PATH_MAX], target[PC_LN_PATH_MAX];
    pc_ln_status st;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LN_NOT_HELD;
    if (!pc_ln_relative_dir_valid(relative_dir) || (!pc_ln_identifier_valid(name) && !pc_ln_capture_catalogue_name(relative_dir,name,mode)) || (data == NULL && len != 0))
        return PC_LN_INVALID_ARGUMENT;
    st = pc_ln_fence_check(lineage);
    if (st != PC_LN_OK) return st;
    st = pc_ln_lineage_dir(lineage->history_root, lineage->lineage_id, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    st = pc_ln_ensure_subdirs(dir, relative_dir, target, sizeof(target));
    if (st != PC_LN_OK) return st;
    return pc_ln_write_atomic_new(target, name, (data != NULL ? data : ""), len, mode);
}

pc_ln_status pc_ln_write_record_new(const pc_ln_lease *lineage, const char *relative_dir, const char *name,
                                    const void *data, size_t len)
{
    return pc_ln_write_record_new_mode(lineage, relative_dir, name, data, len, 0644);
}

pc_ln_status pc_ln_write_private_record_new(const pc_ln_lease *lineage, const char *relative_dir, const char *name,
                                            const void *data, size_t len)
{
    return pc_ln_write_record_new_mode(lineage, relative_dir, name, data, len, 0600);
}
