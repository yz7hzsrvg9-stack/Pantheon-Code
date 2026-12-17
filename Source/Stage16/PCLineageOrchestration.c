/*
 * PCLineageOrchestration.c — . See PCLineageOrchestration.h.
 */
#include "PCLineageOrchestration.h"
#include "PCMutationJournal.h"   /* G5C16 RD-14: lineage move/copy writes are labelled store writes */
#include "PCFaultPoint.h"         /* REV6 V3: Debug-only fault point for the R6-036 flush-after-archive obligation */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define PC_LO_PATH 1024

const char *pc_lo_status_name(pc_lo_status s)
{
    switch (s) {
    case PC_LO_OK: return "OK";
    case PC_LO_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    case PC_LO_NOT_FOUND: return "NOT_FOUND";
    case PC_LO_ACTIVE_EXECUTOR: return "ACTIVE_EXECUTOR";
    case PC_LO_DEST_EXISTS: return "DEST_EXISTS";
    case PC_LO_LOCK_FAILED: return "LOCK_FAILED";
    case PC_LO_IO_ERROR: return "IO_ERROR";
    case PC_LO_VERIFY_FAILED: return "VERIFY_FAILED";
    case PC_LO_UNRESOLVED: return "UNRESOLVED";
    }
    return "UNKNOWN";
}

/* (Deferred intake -- pc_lo_scan_candidates / pc_lo_intake_plan -- was RETIRED with the execution engine whose DEP index records it
 * scanned.  The single conductor records an outstanding acquisition as its own WAITING(ACQUISITION) record state and a Resume
 * admits the intake; there is no cross-lineage intake ordering to keep.  Savepoint 2.4; Charter migration rule 4.) */

/* ---------------------------------------------------------------- history move */

struct pc_lo_move {
    pc_ln_lease src_ws, dst_ws, src_ln;
    int have_src_ws, have_dst_ws, have_src_ln;
    char src[PC_LO_PATH], dst[PC_LO_PATH];
    char id[PC_LN_ID_MAX + 1];
    char incoming[PC_LO_PATH], dst_final[PC_LO_PATH];
    int archived;
};


/* Bounded path concatenation: 0 on overflow (never truncates silently). */
static int pc_lo_cat(char *out, size_t cap, const char *a, const char *b, const char *c, const char *d)
{
    const char *part[4];
    size_t i, n = 0u, len;
    part[0] = a; part[1] = b; part[2] = c; part[3] = d;
    for (i = 0u; i < 4u; i++) {
        if (part[i] == NULL) continue;
        len = strlen(part[i]);
        if (n + len + 1u > cap) return 0;
        memcpy(out + n, part[i], len);
        n += len;
    }
    out[n] = '\0';
    return 1;
}

static int pc_lo_mkdir_p(const char *path)
{
    char tmp[PC_LO_PATH];
    char *p;
    size_t n = strlen(path);
    if (n == 0u || n >= sizeof tmp) return 0;
    memcpy(tmp, path, n + 1u);
    for (p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') { *p = '\0'; if (mkdir(tmp, 0777) != 0 && errno != EEXIST) return 0; *p = '/'; }
    }
    return (mkdir(tmp, 0777) == 0 || errno == EEXIST);
}

static int pc_lo_exists(const char *path) { struct stat st; return lstat(path, &st) == 0; }
static int pc_lo_probe(const char *path) { struct stat st; if (lstat(path,&st)==0) return 1; return errno==ENOENT ? 0 : -1; }

#ifdef PC_LINEAGE_TESTING
static char pc_lo_fail_remove_leaf[256];
void pc_lo_testing_fail_remove_at(const char *leaf)
{
    pc_lo_fail_remove_leaf[0] = '\0';
    if (leaf != NULL) { strncpy(pc_lo_fail_remove_leaf, leaf, sizeof pc_lo_fail_remove_leaf - 1u); pc_lo_fail_remove_leaf[sizeof pc_lo_fail_remove_leaf - 1u] = '\0'; }
}
static int pc_lo_testing_remove_fails(const char *path)
{
    const char *base = strrchr(path, '/');
    return pc_lo_fail_remove_leaf[0] != '\0' && strcmp(base != NULL ? base + 1 : path, pc_lo_fail_remove_leaf) == 0;
}
#else
#define pc_lo_testing_remove_fails(path) 0
#endif

/* Recursive remove without a shell: paths may contain any character (quotes, spaces). */
static int pc_lo_rm_tree(const char *path)
{
    struct stat st;
    if (pc_lo_testing_remove_fails(path)) return 0;
    if (lstat(path, &st) != 0) return errno == ENOENT;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;
        if (d == NULL) return 0;
        while ((de = readdir(d)) != NULL) {
            char child[PC_LO_PATH];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (!pc_lo_cat(child, sizeof child, path, "/", de->d_name, NULL) || !pc_lo_rm_tree(child)) { closedir(d); return 0; }
        }
        closedir(d);
        return rmdir(path) == 0;
    }
    return unlink(path) == 0;
}

#ifdef PC_LINEAGE_TESTING
/* Test-only: `fn` is called with the path before every directory flush of a lineage move; a 0 return makes that flush fail. */
static int (*pc_lo_dir_sync_hook)(const char *path);
void pc_lo_testing_set_dir_sync_hook(int (*fn)(const char *path)) { pc_lo_dir_sync_hook = fn; }
#endif

static int pc_lo_fsync_dir(const char *path)
{
    int fd, rc;
#ifdef PC_LINEAGE_TESTING
    if (pc_lo_dir_sync_hook != NULL && !pc_lo_dir_sync_hook(path)) return 0;
#endif
    pc_mj_labelled_enter();                    /* G5C16 RD-14: the directory commit of a lineage move is a labelled store write */
    pc_mj_note(PC_MJ_STORE_WRITE, path);
    fd = open(path, O_RDONLY);
    if (fd < 0) { pc_mj_labelled_leave(); return 0; }
    rc = pc_ln_durable_sync(fd);
    close(fd);
    pc_mj_labelled_leave();
    return rc == 0;
}

static int pc_lo_copy_file_body(const char *from, const char *to, mode_t mode);
static int pc_lo_copy_file(const char *from, const char *to, mode_t mode)
{   /* G5C16 RD-14: a labelled PC_MJ_STORE_WRITE */
    int ok;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_STORE_WRITE, to);
    ok = pc_lo_copy_file_body(from, to, mode);
    pc_mj_labelled_leave();
    return ok;
}

static int pc_lo_copy_file_body(const char *from, const char *to, mode_t mode)
{
    int in = open(from, O_RDONLY), out;
    char buf[8192];
    ssize_t r;
    if (in < 0) return 0;
    out = open(to, O_WRONLY | O_CREAT | O_EXCL, mode & 0777);
    if (out < 0) { close(in); return 0; }
    while ((r = read(in, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < r) { ssize_t w = write(out, buf + off, (size_t)(r - off)); if (w <= 0) { close(in); close(out); return 0; } off += w; }
    }
    close(in);
    if (r < 0 || pc_ln_durable_sync(out) != 0) { close(out); return 0; }
    return close(out) == 0;
}

/* Recursive copy (regular files and directories only; anything else fails closed). */
static int pc_lo_copy_tree(const char *from, const char *to)
{
    DIR *d;
    struct dirent *de;
    struct stat st;
    if (lstat(from, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    if (mkdir(to, st.st_mode & 0777) != 0) return 0;
    d = opendir(from);
    if (d == NULL) return 0;
    while ((errno=0, de = readdir(d)) != NULL) {
        char f[PC_LO_PATH], t[PC_LO_PATH];
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if ((size_t)snprintf(f, sizeof f, "%s/%s", from, de->d_name) >= sizeof f ||
            (size_t)snprintf(t, sizeof t, "%s/%s", to, de->d_name) >= sizeof t) { closedir(d); return 0; }
        if (lstat(f, &st) != 0) { closedir(d); return 0; }
        if (S_ISDIR(st.st_mode)) { if (!pc_lo_copy_tree(f, t)) { closedir(d); return 0; } }
        else if (S_ISREG(st.st_mode)) { if (!pc_lo_copy_file(f, t, st.st_mode)) { closedir(d); return 0; } }
        else { closedir(d); return 0; }
    }
    if (errno != 0) { closedir(d); return 0; }
    closedir(d);
    return pc_lo_fsync_dir(to);
}

static int pc_lo_same_bytes(const char *a, const char *b)
{
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    int same = 1, ca, cb;
    if (fa == NULL || fb == NULL) { if (fa) fclose(fa); if (fb) fclose(fb); return 0; }
    do { ca = fgetc(fa); cb = fgetc(fb); if (ca != cb) { same = 0; break; } } while (ca != EOF);
    if (ferror(fa) || ferror(fb)) same = 0;
    fclose(fa); fclose(fb);
    return same;
}

static int pc_lo_verify_tree(const char *a, const char *b)
{
    DIR *d;
    struct dirent *de;
    struct stat sa, sb;
    if (lstat(a, &sa) != 0 || lstat(b, &sb) != 0 || S_ISDIR(sa.st_mode) != S_ISDIR(sb.st_mode)) return 0;
    if (!S_ISDIR(sa.st_mode)) return sa.st_size == sb.st_size && pc_lo_same_bytes(a, b);
    d = opendir(a);
    if (d == NULL) return 0;
    while ((errno=0, de = readdir(d)) != NULL) {
        char fa[PC_LO_PATH], fb[PC_LO_PATH];
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(fa, sizeof fa, "%s/%s", a, de->d_name);
        snprintf(fb, sizeof fb, "%s/%s", b, de->d_name);
        if (!pc_lo_verify_tree(fa, fb)) { closedir(d); return 0; }
    }
    if (errno != 0) { closedir(d); return 0; }
    closedir(d);
    return 1;
}

void pc_lo_move_release(pc_lo_move *m)
{
    if (m == NULL) return;
    if (m->have_src_ln) pc_ln_lease_release(&m->src_ln);
    if (m->have_dst_ws) pc_ln_lease_release(&m->dst_ws);
    if (m->have_src_ws) pc_ln_lease_release(&m->src_ws);
    free(m);
}

pc_lo_move *pc_lo_move_begin(const char *src_root, const char *dst_root, const char *lineage_id, pc_lo_status *status)
{
    pc_lo_move *m;
    char src_dir[PC_LO_PATH], arch_dir[PC_LO_PATH], arch_parent[PC_LO_PATH], rec[PC_LO_PATH];
    const char *first, *second;
    pc_ln_lease *first_l, *second_l;
    pc_lo_status dummy;
    pc_ln_status ls;
    FILE *f;
    if (status == NULL) status = &dummy;
    *status = PC_LO_INVALID_ARGUMENT;
    if (src_root == NULL || dst_root == NULL || strcmp(src_root, dst_root) == 0 || !pc_ln_identifier_valid(lineage_id)) return NULL;
    m = (pc_lo_move *)calloc(1u, sizeof *m);
    if (m == NULL) { *status = PC_LO_IO_ERROR; return NULL; }
    if (strlen(src_root) >= sizeof m->src || strlen(dst_root) >= sizeof m->dst) { free(m); return NULL; }
    strcpy(m->src, src_root); strcpy(m->dst, dst_root); strcpy(m->id, lineage_id);
    pc_ln_lease_init(&m->src_ws); pc_ln_lease_init(&m->dst_ws); pc_ln_lease_init(&m->src_ln);

    /* lock both workspace histories in a fixed (lexical) order so two movers cannot deadlock */
    if (strcmp(src_root, dst_root) < 0) { first = src_root; second = dst_root; first_l = &m->src_ws; second_l = &m->dst_ws; }
    else { first = dst_root; second = src_root; first_l = &m->dst_ws; second_l = &m->src_ws; }
    ls = pc_ln_workspace_lease_acquire(first, first_l);
    if (ls != PC_LN_OK) { *status = (ls == PC_LN_HELD) ? PC_LO_ACTIVE_EXECUTOR : PC_LO_LOCK_FAILED; pc_lo_move_release(m); return NULL; }
    if (first_l == &m->src_ws) m->have_src_ws = 1; else m->have_dst_ws = 1;
    ls = pc_ln_workspace_lease_acquire(second, second_l);
    if (ls != PC_LN_OK) { *status = (ls == PC_LN_HELD) ? PC_LO_ACTIVE_EXECUTOR : PC_LO_LOCK_FAILED; pc_lo_move_release(m); return NULL; }
    if (second_l == &m->src_ws) m->have_src_ws = 1; else m->have_dst_ws = 1;

    if (!pc_lo_cat(src_dir, sizeof src_dir, src_root, "/Stage16/Lineages/", lineage_id, NULL)) { *status = PC_LO_INVALID_ARGUMENT; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_exists(src_dir)) { *status = PC_LO_NOT_FOUND; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_cat(m->dst_final, sizeof m->dst_final, dst_root, "/Stage16/Lineages/", lineage_id, NULL)) { *status = PC_LO_INVALID_ARGUMENT; pc_lo_move_release(m); return NULL; }
    if (pc_lo_exists(m->dst_final)) { *status = PC_LO_DEST_EXISTS; pc_lo_move_release(m); return NULL; }

    /* a live owner of the lineage refuses the move (nothing has changed yet) */
    ls = pc_ln_lineage_lease_acquire(&m->src_ws, lineage_id, &m->src_ln);
    if (ls == PC_LN_OK && PC_FAULT_FAILS("REV6.LINEAGE.MOVE_LINEAGE_HELD")) {   /* Debug only: as if a live executor held the lineage */
        pc_ln_lease_release(&m->src_ln);
        ls = PC_LN_HELD;
    }
    if (ls == PC_LN_HELD) { *status = PC_LO_ACTIVE_EXECUTOR; pc_lo_move_release(m); return NULL; }
    if (ls != PC_LN_OK) { *status = (ls == PC_LN_NOT_FOUND) ? PC_LO_NOT_FOUND : PC_LO_LOCK_FAILED; pc_lo_move_release(m); return NULL; }
    m->have_src_ln = 1;

    /* C13 D-10: a crash after the ARCHIVED record but before the archiving rename leaves the record inside a lineage that is
     * still executable here; it is not authority and is withdrawn before the copy. */
    {   char stale[PC_LO_PATH];
        if (pc_lo_cat(stale, sizeof stale, src_dir, "/ARCHIVED", NULL, NULL) && pc_lo_exists(stale)) (void)unlink(stale);
    }
    /* (a) copy as a NON-executable incoming directory, then verify byte-for-byte */
    if (!pc_lo_cat(m->incoming, sizeof m->incoming, dst_root, "/Stage16/Lineages/.incoming-", lineage_id, NULL) ||
        !pc_lo_cat(rec, sizeof rec, dst_root, "/Stage16/Lineages", NULL, NULL)) { *status = PC_LO_INVALID_ARGUMENT; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_mkdir_p(rec)) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    if (pc_lo_exists(m->incoming) && !pc_lo_rm_tree(m->incoming)) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_copy_tree(src_dir, m->incoming)) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_verify_tree(src_dir, m->incoming)) { *status = PC_LO_VERIFY_FAILED; pc_lo_move_release(m); return NULL; }
    /* W3G1-06: pc_lo_copy_tree made the contents of the incoming directory durable, not the ENTRY ".incoming-<id>" that names it in
     * the destination's Lineages directory (nor a Lineages/Stage16 directory mkdir_p just created).  Those entries are flushed
     * before the source is archived, so a power loss after the archiving rename can never leave the lineage archived with its
     * incoming copy missing from the destination. */
    {   char stage[PC_LO_PATH];
        if (!pc_lo_cat(stage, sizeof stage, dst_root, "/Stage16", NULL, NULL) ||
            !pc_lo_fsync_dir(rec) || !pc_lo_fsync_dir(stage) || !pc_lo_fsync_dir(dst_root)) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    }
    PC_FAULT_POINT("REV6.LINEAGE.MOVE_BEFORE_ARCHIVE");   /* Debug only: death with the incoming copy durable, the source still executable */

    /* (c) archive the source: non-continuable from this instant.  C13 D-10: the ARCHIVED record (naming the destination)
     * is written atomically INSIDE the source lineage before the rename, so the rename that archives the lineage also
     * publishes the record recovery needs.  Before the rename the lineage is still wholly executable in the source and the
     * destination copy is a hidden, non-executable incoming directory. */
    if (!pc_lo_cat(arch_parent, sizeof arch_parent, src_root, "/Stage16/Archived", NULL, NULL) ||
        !pc_lo_cat(arch_dir, sizeof arch_dir, arch_parent, "/", lineage_id, NULL)) { *status = PC_LO_INVALID_ARGUMENT; pc_lo_move_release(m); return NULL; }
    if (!pc_lo_mkdir_p(arch_parent) || pc_lo_exists(arch_dir)) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    /* V3 (W3G1-06 family, source side): the Archived entry that mkdir_p may just have created in the source Stage16 directory is
     * flushed before the archiving rename moves the lineage into it; otherwise a power loss after the rename and the flushes below
     * could lose Archived/ itself (the lineage gone from Lineages/, no ARCHIVED marker left for recovery). */
    {   char src_stage[PC_LO_PATH];
        if (!pc_lo_cat(src_stage, sizeof src_stage, src_root, "/Stage16", NULL, NULL) || !pc_lo_fsync_dir(src_stage)) {
            *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL;
        }
    }
    {
        char tmp[PC_LO_PATH];
        if (!pc_lo_cat(tmp, sizeof tmp, src_dir, "/.ARCHIVED.tmp", NULL, NULL) ||
            !pc_lo_cat(rec, sizeof rec, src_dir, "/ARCHIVED", NULL, NULL)) { *status = PC_LO_INVALID_ARGUMENT; pc_lo_move_release(m); return NULL; }
        f = fopen(tmp, "w");
        if (f == NULL) { *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
        fprintf(f, "schema_id=pantheon.stage16.c04.history-archived.v1\nlineage_id=%s\nmoved_to=%s\n", lineage_id, dst_root);
        pc_mj_labelled_enter();                /* G5C16 RD-14: the ARCHIVED record is a labelled store write */
        pc_mj_note(PC_MJ_STORE_WRITE, rec);
        if (fflush(f) != 0 || pc_ln_durable_sync(fileno(f)) != 0) { pc_mj_labelled_leave(); fclose(f); unlink(tmp); *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
        pc_mj_labelled_leave();
        if (fclose(f) != 0) { unlink(tmp); *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
        if (rename(tmp, rec) != 0) { unlink(tmp); *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
        /* G5C9 CD-10: the record that recovery needs is durable before the archiving rename. */
        if (!pc_lo_fsync_dir(src_dir)) { (void)unlink(rec); *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL; }
    }
    if (rename(src_dir, arch_dir) != 0) {
        (void)unlink(rec);             /* still executable in the source: withdraw the record */
        *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL;
    }
    /* G5C9 CD-10: the archive is durable in BOTH parents (the entry left Lineages/ and arrived in Archived/) before the
     * destination may ever become executable.  If that cannot be proven the move is not committed: the incoming copy
     * stays non-executable and the archived source is recovered by pc_lo_move_recover once its archive is durable. */
    {
        char src_parent[PC_LO_PATH];
        /* REV6 V3 (native obligation R6-036): PANTHEON_FAULT_FAIL=REV6.LINEAGE.MOVE_ARCHIVE_DIR_SYNC (Debug only) fails the flush
         * after the archiving rename; the production failure branch below is taken unchanged. */
        if (!pc_lo_cat(src_parent, sizeof src_parent, src_root, "/Stage16/Lineages", NULL, NULL) ||
            PC_FAULT_FAILS("REV6.LINEAGE.MOVE_ARCHIVE_DIR_SYNC") ||
            !pc_lo_fsync_dir(src_parent) || !pc_lo_fsync_dir(arch_parent)) {
            *status = PC_LO_IO_ERROR; pc_lo_move_release(m); return NULL;
        }
    }
    PC_FAULT_POINT("REV6.LINEAGE.MOVE_AFTER_ARCHIVE");    /* Debug only: death after the archive, before the commit (B7-001 window) */
    m->archived = 1;
    *status = PC_LO_OK;
    return m;
}

pc_lo_status pc_lo_move_commit(pc_lo_move *m)
{
    char parent[PC_LO_PATH];
    if (m == NULL || !m->archived) return PC_LO_INVALID_ARGUMENT;
    if (!pc_lo_cat(parent, sizeof parent, m->dst, "/Stage16/Lineages", NULL, NULL)) return PC_LO_INVALID_ARGUMENT;
    if (rename(m->incoming, m->dst_final) != 0) return PC_LO_IO_ERROR;      /* (d) now executable in exactly one history */
    /* G5C9 CD-10: the commit is reported only once it is durable. */
    if (!pc_lo_fsync_dir(parent)) return PC_LO_IO_ERROR;
    return PC_LO_OK;
}

pc_lo_status pc_lo_move_recover(const char *src_root, const char *dst_root, const char *lineage_id)
{
    char arch_marker[PC_LO_PATH], incoming[PC_LO_PATH], final_dir[PC_LO_PATH];
    pc_ln_lease ws;
    pc_ln_status ls;
    if (!pc_ln_identifier_valid(lineage_id) || src_root == NULL || dst_root == NULL) return PC_LO_INVALID_ARGUMENT;
    if (!pc_lo_cat(arch_marker, sizeof arch_marker, src_root, "/Stage16/Archived/", lineage_id, "/ARCHIVED") ||
        !pc_lo_cat(incoming, sizeof incoming, dst_root, "/Stage16/Lineages/.incoming-", lineage_id, NULL) ||
        !pc_lo_cat(final_dir, sizeof final_dir, dst_root, "/Stage16/Lineages/", lineage_id, NULL)) return PC_LO_INVALID_ARGUMENT;
    if (!pc_lo_exists(arch_marker)) return PC_LO_NOT_FOUND;
    if (!pc_lo_exists(final_dir) && !pc_lo_exists(incoming)) return PC_LO_NOT_FOUND;
    ls = pc_ln_workspace_lease_acquire(dst_root, &ws);                       /* the destination's own lease */
    if (ls != PC_LN_OK) return (ls == PC_LN_HELD) ? PC_LO_ACTIVE_EXECUTOR : PC_LO_LOCK_FAILED;
    {   /* G5C9 CD-10: the archive must be durable in the source before the destination becomes executable */
        char arch_parent[PC_LO_PATH], src_parent[PC_LO_PATH], dst_parent[PC_LO_PATH];
        struct stat before, after;
        if (lstat(final_dir, &before) == 0) {
            if (!S_ISDIR(before.st_mode) || pc_ln_fence_check(&ws) != PC_LN_OK ||
                !pc_lo_cat(dst_parent, sizeof dst_parent, dst_root, "/Stage16/Lineages", NULL, NULL) ||
                !pc_lo_fsync_dir(dst_parent) || pc_ln_fence_check(&ws) != PC_LN_OK ||
                lstat(final_dir, &after) != 0 || !S_ISDIR(after.st_mode) ||
                before.st_dev != after.st_dev || before.st_ino != after.st_ino) {
                pc_ln_lease_release(&ws); return PC_LO_IO_ERROR;
            }
            pc_ln_lease_release(&ws); return PC_LO_OK;
        }
        if (errno != ENOENT || !pc_lo_exists(incoming)) { pc_ln_lease_release(&ws); return PC_LO_IO_ERROR; }
        if (!pc_lo_cat(arch_parent, sizeof arch_parent, src_root, "/Stage16/Archived", NULL, NULL) ||
            !pc_lo_cat(src_parent, sizeof src_parent, src_root, "/Stage16/Lineages", NULL, NULL) ||
            !pc_lo_cat(dst_parent, sizeof dst_parent, dst_root, "/Stage16/Lineages", NULL, NULL) ||
            !pc_lo_fsync_dir(arch_parent) || (pc_lo_exists(src_parent) && !pc_lo_fsync_dir(src_parent))) {
            pc_ln_lease_release(&ws); return PC_LO_IO_ERROR;
        }
        if (rename(incoming, final_dir) != 0) { pc_ln_lease_release(&ws); return PC_LO_IO_ERROR; }
        if (!pc_lo_fsync_dir(dst_parent)) { pc_ln_lease_release(&ws); return PC_LO_IO_ERROR; }
    }
    pc_ln_lease_release(&ws);
    return PC_LO_OK;
}

static pc_lo_status pc_lo_recover_pending_body(const char *src_root, const char *current_dst, unsigned *completed, char *failed_id, size_t failed_cap);
static pc_lo_status pc_lo_history_move_all_body(const char *src_root, const char *dst_root, unsigned *moved, char *failed_id,
                                                size_t failed_cap, int strict);
static int pc_lo_find_moved_on(const char *near_root, const char *src_root, const char *lineage_id, char *owner, size_t owner_cap);

pc_lo_status pc_lo_history_move_all(const char *src_root, const char *dst_root, unsigned *moved, char *failed_id, size_t failed_cap)
{
    return pc_lo_history_move_all_body(src_root, dst_root, moved, failed_id, failed_cap, 1);
}

/* Rev6 V4b: as pc_lo_history_move_all, but a pending move into dst_root that is UNRESOLVED (a lineage archived with no copy anywhere:
 * nothing can complete it) does not stop the remaining lineages from moving; it is still reported (UNRESOLVED when nothing else
 * failed).  Any other recovery failure (lock, I/O, verification) stops before anything moves, exactly as move_all. */
pc_lo_status pc_lo_history_move_remaining(const char *src_root, const char *dst_root, unsigned *moved, char *failed_id, size_t failed_cap)
{
    return pc_lo_history_move_all_body(src_root, dst_root, moved, failed_id, failed_cap, 0);
}

static pc_lo_status pc_lo_history_move_all_body(const char *src_root, const char *dst_root, unsigned *moved, char *failed_id,
                                                size_t failed_cap, int strict)
{
    char dir[PC_LO_PATH];
    DIR *d;
    struct dirent *de;
    char (*ids)[PC_LN_ID_MAX + 1];
    unsigned n = 0u, cap = 64u, i;
    pc_lo_status st = PC_LO_OK;
    int pending_lost = 0;
    if (moved != NULL) *moved = 0u;
    if (failed_id != NULL && failed_cap > 0u) failed_id[0] = '\0';
    if (src_root == NULL || dst_root == NULL || strcmp(src_root, dst_root) == 0) return PC_LO_INVALID_ARGUMENT;
    /* RC585 Rev5 (Haiku B7-002): "every lineage" includes one an earlier, interrupted move into this destination left archived in
     * the source and not yet executable here.  It is completed first; if it cannot be, the move of the history is not OK (before
     * this, such a lineage was skipped and adoption reported success while it was executable in no history). */
    st = pc_lo_recover_pending_body(src_root, dst_root, moved, failed_id, failed_cap);
    if (st == PC_LO_UNRESOLVED && !strict) { pending_lost = 1; st = PC_LO_OK; }
    if (st != PC_LO_OK) return st;
    if (!pc_lo_cat(dir, sizeof dir, src_root, "/Stage16/Lineages", NULL, NULL)) return PC_LO_INVALID_ARGUMENT;
    d = opendir(dir);
    /* Rev5 closure (Haiku W1-24-003): only an absent Lineages directory means nothing to move; any other failure (ENOTDIR, EACCES,
     * EIO, EMFILE) is never "OK, moved 0". */
    if (d == NULL) {
        if (errno == ENOENT) return pending_lost ? PC_LO_UNRESOLVED : PC_LO_OK;
        if (failed_id != NULL && failed_cap > 0U) failed_id[0]='\0';
        return PC_LO_IO_ERROR;
    }
    ids = (char (*)[PC_LN_ID_MAX + 1])malloc((size_t)cap * sizeof *ids);
    if (ids == NULL) { if (failed_id!=NULL && failed_cap>0U) failed_id[0]='\0'; closedir(d); return PC_LO_IO_ERROR; }
    while ((errno=0, de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || !pc_ln_identifier_valid(de->d_name)) continue;
        if (n == cap) {
            char (*p)[PC_LN_ID_MAX + 1];
            cap *= 2u;
            p = (char (*)[PC_LN_ID_MAX + 1])realloc(ids, (size_t)cap * sizeof *ids);
            if (p == NULL) { if (failed_id!=NULL && failed_cap>0U) failed_id[0]='\0'; free(ids); closedir(d); return PC_LO_IO_ERROR; }
            ids = p;
        }
        strcpy(ids[n++], de->d_name);
    }
    if (errno != 0) { if (failed_id!=NULL && failed_cap>0U) failed_id[0]='\0'; free(ids); closedir(d); return PC_LO_IO_ERROR; }
    closedir(d);
    for (i = 0u; i < n; i++) {
        st = pc_lo_history_move(src_root, dst_root, ids[i]);
        if (st != PC_LO_OK) {
            if (failed_id != NULL && failed_cap > 0u) { strncpy(failed_id, ids[i], failed_cap - 1u); failed_id[failed_cap - 1u] = '\0'; }
            break;
        }
        if (moved != NULL) (*moved)++;
    }
    free(ids);
    if (st == PC_LO_OK && pending_lost) st = PC_LO_UNRESOLVED;
    return st;
}

/* RC585 Rev5 (Haiku B7-002 / B7-001 scenario C): one recovery body.  `current_dst` NULL: every archived move out of src_root (the
 * original contract).  `current_dst` set: only the moves into that history, and a destination that has been RELOCATED since the
 * ARCHIVED record was written (moved_to names a path that no longer holds the lineage or its incoming copy) is found at current_dst
 * when the lineage or its incoming copy is there. */
/* Rev6 V4b: UNRESOLVED (a lineage archived with no copy anywhere: permanent) is the weakest failure; any other failure (I/O, lock,
 * listing, verification: transient or mid-recovery) is never masked by it, so a caller can tell "lost" from "not yet recoverable". */
static void pc_lo_note_failure(pc_lo_status *result, pc_lo_status s, const char *identifier, char *failed_id, size_t failed_cap)
{
    if (s == PC_LO_OK) return;
    if (*result == PC_LO_OK || *result == PC_LO_UNRESOLVED) {
        *result = s;
        if (failed_id!=NULL && failed_cap>0U && identifier!=NULL) {
            strncpy(failed_id,identifier,failed_cap-1U); failed_id[failed_cap-1U]='\0';
        }
    }
}

static pc_lo_status pc_lo_recover_pending_body(const char *src_root, const char *current_dst, unsigned *completed, char *failed_id, size_t failed_cap)
{
    char dir[PC_LO_PATH];
    DIR *d;
    struct dirent *de;
    pc_lo_status result = PC_LO_OK;
    if (completed != NULL) *completed = 0u;
    if (failed_id!=NULL && failed_cap>0U) failed_id[0]='\0';
    if (src_root == NULL || !pc_lo_cat(dir, sizeof dir, src_root, "/Stage16/Archived", NULL, NULL)) return PC_LO_INVALID_ARGUMENT;
    d = opendir(dir);
    if (d == NULL) return (errno == ENOENT) ? PC_LO_OK : PC_LO_IO_ERROR;   /* Rev5 closure W1-24-003: unreadable is never "none pending" */
    while ((errno=0, de = readdir(d)) != NULL) {
        char marker[PC_LO_PATH], text[PC_LO_PATH + 128], dst[PC_LO_PATH], final_dir[PC_LO_PATH], incoming[PC_LO_PATH];
        FILE *f;
        size_t len;
        char *p;
        pc_lo_status s;
        if (de->d_name[0] == '.' || !pc_ln_identifier_valid(de->d_name)) continue;
        /* G5C9 CD-11: an archived lineage whose move cannot be explained is UNRESOLVED (reported), never skipped:
         * an unreadable or malformed ARCHIVED record, or a move whose incoming copy is gone, leaves the lineage
         * executable in neither history. */
        if (!pc_lo_cat(marker, sizeof marker, dir, "/", de->d_name, "/ARCHIVED")) { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
        f = fopen(marker, "r");
        if (f == NULL) { pc_lo_note_failure(&result, errno == ENOENT ? PC_LO_UNRESOLVED : PC_LO_IO_ERROR, de->d_name, failed_id, failed_cap); continue; }   /* V4b: unreadable is not lost */
        len = fread(text, 1u, sizeof text - 1u, f);
        if (ferror(f)) { fclose(f); pc_lo_note_failure(&result, PC_LO_IO_ERROR, de->d_name, failed_id, failed_cap); continue; }
        fclose(f);
        text[len] = '\0';
        if (strncmp(text, "schema_id=pantheon.stage16.c04.history-archived.v1\n", strlen("schema_id=pantheon.stage16.c04.history-archived.v1\n")) != 0) { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
        p = text;                                         /* the host's own key=value record: find the line, never search prose */
        while (p != NULL && *p != '\0' && strncmp(p, "moved_to=", 9u) != 0) {
            p = strchr(p, '\n');
            if (p != NULL) p++;
        }
        if (p == NULL || *p == '\0') { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
        p += 9;
        len = strcspn(p, "\n");
        if (len == 0u || len >= sizeof dst || p[len] != '\n') { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
        memcpy(dst, p, len); dst[len] = '\0';
        if (current_dst != NULL && strcmp(dst, current_dst) != 0) {
            char d_final[PC_LO_PATH], d_in[PC_LO_PATH], c_final[PC_LO_PATH], c_in[PC_LO_PATH];
            if (!pc_lo_cat(d_final, sizeof d_final, dst, "/Stage16/Lineages/", de->d_name, NULL) ||
                !pc_lo_cat(d_in, sizeof d_in, dst, "/Stage16/Lineages/.incoming-", de->d_name, NULL) ||
                !pc_lo_cat(c_final, sizeof c_final, current_dst, "/Stage16/Lineages/", de->d_name, NULL) ||
                !pc_lo_cat(c_in, sizeof c_in, current_dst, "/Stage16/Lineages/.incoming-", de->d_name, NULL)) { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
            int df=pc_lo_probe(d_final), di=pc_lo_probe(d_in), cf=pc_lo_probe(c_final), ci=pc_lo_probe(c_in);
            if (df<0 || di<0 || cf<0 || ci<0) { pc_lo_note_failure(&result, PC_LO_IO_ERROR, de->d_name, failed_id, failed_cap); continue; }
            if (df || di)
                continue;                                             /* a move into another history: not this destination's */
            if (cf || ci) {
                if (strlen(current_dst) >= sizeof dst) { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
                strcpy(dst, current_dst);                             /* the destination history was relocated after the record */
            }
            /* else absent at both destinations: decided below (LN-03), never a silent OK */
        }
        if (!pc_lo_cat(final_dir, sizeof final_dir, dst, "/Stage16/Lineages/", de->d_name, NULL) ||
            !pc_lo_cat(incoming, sizeof incoming, dst, "/Stage16/Lineages/.incoming-", de->d_name, NULL)) { pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap); continue; }
        int final_present=pc_lo_probe(final_dir), incoming_present=pc_lo_probe(incoming);
        if (final_present<0 || incoming_present<0) { pc_lo_note_failure(&result, PC_LO_IO_ERROR, de->d_name, failed_id, failed_cap); continue; }
        if (final_present) {
            s = pc_lo_move_recover(src_root, dst, de->d_name);
            if (s != PC_LO_OK) pc_lo_note_failure(&result, s, de->d_name, failed_id, failed_cap);
            continue;
        }
        if (!incoming_present) {
            /* Rev6 V4 (LN-03 = W3G1-05, family of B7-002): neither the lineage nor its incoming copy is at the destination.  The
             * current history keeps one path for its life, so a record's moved_to names "the current history" of the day it was
             * written; after a later Start Fresh or adoption that history is a retained sibling.  Decided from the stores: the
             * lineage executable in a sibling history = the move committed and moved on with that history;
             * its hidden incoming copy in a sibling = the move is completed there (executable in exactly one history); nowhere =
             * UNRESOLVED (executable in no history).  Never a silent OK, never a false UNRESOLVED for a committed move. */
            char owner[PC_LO_PATH];
            int where = pc_lo_find_moved_on(current_dst != NULL ? current_dst : dst, src_root, de->d_name, owner, sizeof owner);
            if (where == 0 && current_dst != NULL && strcmp(dst, current_dst) != 0)
                where = pc_lo_find_moved_on(dst, src_root, de->d_name, owner, sizeof owner);
            if (where < 0) { pc_lo_note_failure(&result, PC_LO_IO_ERROR, de->d_name, failed_id, failed_cap); continue; }   /* V4b: siblings unlistable: not proven lost */
            if (where == 1) {
                if (current_dst != NULL && strcmp(owner, current_dst) != 0) continue;
                s = pc_lo_move_recover(src_root, owner, de->d_name);
                if (s != PC_LO_OK) pc_lo_note_failure(&result, s, de->d_name, failed_id, failed_cap);
                continue;
            }
            if (where == 2) {
                s = pc_lo_move_recover(src_root, owner, de->d_name);
                if (s != PC_LO_OK) pc_lo_note_failure(&result, (s == PC_LO_NOT_FOUND) ? PC_LO_UNRESOLVED : s, de->d_name, failed_id, failed_cap);
                continue;                                             /* completed into a retained history: not counted for this one */
            }
            pc_lo_note_failure(&result, PC_LO_UNRESOLVED, de->d_name, failed_id, failed_cap);           /* archived, executable nowhere, no copy anywhere */
            continue;
        }
        s = pc_lo_move_recover(src_root, dst, de->d_name);
        if (s == PC_LO_OK) { if (completed != NULL) (*completed)++; }
        else pc_lo_note_failure(&result, (s == PC_LO_NOT_FOUND) ? PC_LO_UNRESOLVED : s, de->d_name, failed_id, failed_cap);   /* NOT_FOUND: incoming lost */
    }
    if (errno != 0) { result=PC_LO_IO_ERROR; if (failed_id!=NULL && failed_cap>0U) failed_id[0]='\0'; }
    closedir(d);
    return result;
}

/* LN-03: where a lineage named by an ARCHIVED record of `src_root` went, searched among the sibling histories of `near_root` (the
 * histories of one workspace are siblings under one Incarnations directory).  1: executable in a sibling (only a committed move makes
 * it executable there; an archive in a sibling is not counted, since that sibling's own record may be the unresolved one); 2: only
 * its hidden incoming copy is in a sibling, whose root is copied to `owner`; 0: nowhere; -1: the siblings cannot be listed (the
 * caller reports UNRESOLVED, never "nowhere is fine").  `src_root` itself is never a candidate. */
static int pc_lo_find_moved_on(const char *near_root, const char *src_root, const char *lineage_id, char *owner, size_t owner_cap)
{
    char parent[PC_LO_PATH], *slash;
    struct stat src_st, h_st;
    DIR *d;
    struct dirent *de;
    int found = 0, have_src;
    size_t len;
    if (near_root == NULL || owner == NULL || owner_cap == 0u) return -1;
    owner[0] = '\0';
    len = strlen(near_root);
    if (len == 0u || len >= sizeof parent) return -1;
    memcpy(parent, near_root, len + 1u);
    while (len > 1u && parent[len - 1u] == '/') parent[--len] = '\0';
    slash = strrchr(parent, '/');
    if (slash == NULL) return -1;
    if (slash == parent) slash[1] = '\0'; else *slash = '\0';
    have_src=0;
    if (src_root != NULL) {
        if (stat(src_root,&src_st)==0) have_src=1;
        else if (errno!=ENOENT) return -1;
    }
    d = opendir(parent);
    if (d == NULL) return (errno == ENOENT) ? 0 : -1;
    while ((errno=0, de = readdir(d)) != NULL) {
        char h[PC_LO_PATH], probe[PC_LO_PATH];
        if (de->d_name[0] == '.') continue;                          /* ".", "..", and hidden staging copies (.Switch-, .Import-) */
        if (!pc_lo_cat(h, sizeof h, parent, (parent[1] == '\0' ? NULL : "/"), de->d_name, NULL)) { closedir(d); return -1; }
        if (stat(h, &h_st) != 0) { if (errno==ENOENT) continue; closedir(d); return -1; }
        if (!S_ISDIR(h_st.st_mode)) continue;
        if (have_src && h_st.st_dev == src_st.st_dev && h_st.st_ino == src_st.st_ino) continue;
        if (!pc_lo_cat(probe, sizeof probe, h, "/Stage16/Lineages/", lineage_id, NULL)) { closedir(d); return -1; }
        int final_present=pc_lo_probe(probe);
        if (final_present<0) { closedir(d); return -1; }
        if (final_present) {
            if (strlen(h) >= owner_cap) { closedir(d); return -1; }
            if (found != 1) { strcpy(owner, h); found = 1; }
            continue;
        }
        if (found==0) {
            if (!pc_lo_cat(probe, sizeof probe, h, "/Stage16/Lineages/.incoming-", lineage_id, NULL)) { closedir(d); return -1; }
            int incoming_present=pc_lo_probe(probe);
            if (incoming_present<0) { closedir(d); return -1; }
            if (incoming_present) {
                if (strlen(h)>=owner_cap) { closedir(d); return -1; }
                strcpy(owner, h); found=2;
            }
        }
    }
    if (errno != 0) { closedir(d); return -1; }
    closedir(d);
    return found;
}

pc_lo_status pc_lo_recover_pending_moves(const char *src_root, unsigned *completed)
{
    return pc_lo_recover_pending_body(src_root, NULL, completed, NULL, 0U);
}

pc_lo_status pc_lo_recover_pending_moves_into(const char *src_root, const char *dst_root, unsigned *completed, char *failed_id, size_t failed_cap)
{
    if (completed != NULL) *completed = 0u;
    if (src_root == NULL || dst_root == NULL || strcmp(src_root, dst_root) == 0) return PC_LO_INVALID_ARGUMENT;
    return pc_lo_recover_pending_body(src_root, dst_root, completed, failed_id, failed_cap);
}

/* X37b: a lineage that ran is never discarded; an unstarted lineage has a readable turn-zero cursor. */
static int pc_lo_lineage_unstarted(const char *dir)
{
    char probe[PC_LO_PATH], text[512];
    FILE *f;
    size_t len;
    /* G5C9 CD-1: unstarted only with the BORN cursor (turn 0) readable; absent or damaged = started (never discarded). */
    if (!pc_lo_cat(probe, sizeof probe, dir, "/TURN_COMMITTED", NULL, NULL) || (f = fopen(probe, "r")) == NULL) return 0;
    len = fread(text, 1u, sizeof text - 1u, f);
    fclose(f);
    text[len] = '\0';
    if (strncmp(text, "schema_id=pantheon.stage16.turn-committed.v1\n", strlen("schema_id=pantheon.stage16.turn-committed.v1\n")) != 0 || strstr(text, "\nturn=0\n") == NULL) return 0;
    return 1;
}

pc_lo_status pc_lo_discard_unstarted(const pc_ln_lease *workspace, const pc_ln_lease *lineage)
{
    char lineages[PC_LO_PATH], dir[PC_LO_PATH], hidden[PC_LO_PATH];
    if (workspace == NULL || lineage == NULL || !workspace->held || !lineage->held ||
        workspace->kind != PC_LN_LEASE_WORKSPACE || lineage->kind != PC_LN_LEASE_LINEAGE) return PC_LO_INVALID_ARGUMENT;
    if (strcmp(workspace->history_root,lineage->history_root)!=0 ||
        pc_ln_fence_check(workspace)!=PC_LN_OK || pc_ln_fence_check(lineage)!=PC_LN_OK)
        return PC_LO_INVALID_ARGUMENT;
    if (!pc_lo_cat(lineages, sizeof lineages, lineage->history_root, "/Stage16/Lineages", NULL, NULL) ||
        !pc_lo_cat(dir, sizeof dir, lineages, "/", lineage->lineage_id, NULL) ||
        !pc_lo_cat(hidden, sizeof hidden, lineages, "/.retiring-", lineage->lineage_id, NULL)) return PC_LO_INVALID_ARGUMENT;
    if (!pc_lo_exists(dir)) return PC_LO_NOT_FOUND;
    if (!pc_lo_lineage_unstarted(dir)) return PC_LO_INVALID_ARGUMENT;
    /* G5C5 (OD-1): never removed in place.  An I/O failure partway through an in-place removal left a partial lineage under
     * its identifier name, which "Use Previous History" (pc_lo_history_move_all) then failed on and stopped at.  The lineage
     * is first withdrawn from every reader by one rename(2) to a non-identifier name (as pc_lo_retire_unacquired does); a
     * failed rename changes nothing (the lineage stays whole), and a failed removal leaves only a hidden remnant. */
    if (!pc_lo_rm_tree(hidden) || rename(dir, hidden) != 0) return PC_LO_IO_ERROR;
    (void)pc_lo_fsync_dir(lineages);   /* G5C16-BEST-EFFORT: F37-22 (a lineage that reappears whole is a consistent state; the withdrawal is retried) */
    (void)pc_lo_rm_tree(hidden);       /* best effort: a leftover hidden directory is not a lineage */
    return PC_LO_OK;
}

pc_lo_status pc_lo_retire_unacquired(const pc_ln_lease *workspace, const char *lineage_id)
{
    char lineages[PC_LO_PATH], dir[PC_LO_PATH], lock[PC_LO_PATH], hidden[PC_LO_PATH];
    int fd, rc; struct stat parent, leaf, parent_after;
    if (workspace == NULL || !workspace->held || workspace->kind != PC_LN_LEASE_WORKSPACE ||
        !pc_ln_identifier_valid(lineage_id)) return PC_LO_INVALID_ARGUMENT;
    /* only the current workspace owner may retire: a fenced-out (stale) workspace lease changes nothing */
    if (pc_ln_fence_check(workspace) != PC_LN_OK) return PC_LO_LOCK_FAILED;
    if (!pc_lo_cat(lineages, sizeof lineages, workspace->history_root, "/Stage16/Lineages", NULL, NULL) ||
        !pc_lo_cat(dir, sizeof dir, lineages, "/", lineage_id, NULL) ||
        !pc_lo_cat(lock, sizeof lock, dir, "/lineage.lock", NULL, NULL) ||
        !pc_lo_cat(hidden, sizeof hidden, lineages, "/.retiring-", lineage_id, NULL)) return PC_LO_INVALID_ARGUMENT;
    if (lstat(lineages,&parent)!=0 || !S_ISDIR(parent.st_mode)) return PC_LO_IO_ERROR;
    if (lstat(dir,&leaf)!=0) {
        if (errno==ENOENT && lstat(lineages,&parent_after)==0 && S_ISDIR(parent_after.st_mode) && parent.st_dev==parent_after.st_dev && parent.st_ino==parent_after.st_ino) return PC_LO_NOT_FOUND;
        return PC_LO_IO_ERROR;
    }
    if (!S_ISDIR(leaf.st_mode)) return PC_LO_IO_ERROR;
    if (!pc_lo_lineage_unstarted(dir)) return PC_LO_INVALID_ARGUMENT;
    /* Lease semantics: no lineage-lease holder may exist.  A lock file that is absent, or is not a regular file that can
     * be locked at all, cannot be held by anyone; an existing lock is taken exclusively and kept until the withdrawal. */
    fd = open(lock, O_RDWR);
    if (fd < 0) {
        if (errno != ENOENT && errno != EISDIR) return PC_LO_LOCK_FAILED;
    } else {
        do { rc = flock(fd, LOCK_EX | LOCK_NB); } while (rc != 0 && errno == EINTR);
        if (rc != 0) {
            int err = errno;
            close(fd);
            return (err == EWOULDBLOCK || err == EAGAIN) ? PC_LO_ACTIVE_EXECUTOR : PC_LO_LOCK_FAILED;
        }
    }
    /* withdrawn from every reader in one step: readers accept only identifier names, and "." is not one */
    if (!pc_lo_rm_tree(hidden) || rename(dir, hidden) != 0) {
        if (fd >= 0) close(fd);
        return PC_LO_IO_ERROR;
    }
    (void)pc_lo_fsync_dir(lineages);   /* G5C16-BEST-EFFORT: F37-22 (a lineage that reappears whole is a consistent state; the withdrawal is retried) */
    if (fd >= 0) close(fd);
    (void)pc_lo_rm_tree(hidden);       /* best effort: a leftover hidden directory is not a lineage */
    return PC_LO_OK;
}

pc_lo_status pc_lo_history_move(const char *src_root, const char *dst_root, const char *lineage_id)
{
    pc_lo_status st;
    pc_lo_move *m = pc_lo_move_begin(src_root, dst_root, lineage_id, &st);
    if (m == NULL) return st;
    st = pc_lo_move_commit(m);
    pc_lo_move_release(m);
    return st;
}
