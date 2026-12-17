/* IR1 R-04 — see PCDurableFile.h.  Portable C (c99 / gnu89; GCC 4.0 and the Linux host). */
#include "PCDurableFile.h"
#include "PCLineageCore.h"
#include "PCMutationJournal.h"   /* G5C16 RD-14: labelled recording points (amend-provenance §7.2) */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>
#include <pthread.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

static int pc_df_parent(const char *path, char *out, size_t cap)
{
    const char *slash = strrchr(path, '/');
    size_t n;
    if (slash == NULL) { if (cap < 2) return -1; strcpy(out, "."); return 0; }
    n = (size_t)(slash - path);
    if (n == 0) n = 1;                      /* "/name" -> "/" */
    if (n + 1 > cap) return -1;
    memcpy(out, path, n); out[n] = '\0';
    return 0;
}

static int pc_df_sync_fd_path(const char *path)
{
    int fd = open(path, O_RDONLY);
    int rc, saved;
    if (fd < 0) return -1;
    rc = pc_ln_durable_sync(fd);
    saved = errno;
    if (close(fd) != 0 && rc == 0) return -1;
    errno = saved;
    return rc;
}

/* G5C16 RD-14: a labelled PC_MJ_SYNC of `path` (the sync is noted, so it is not counted as an unlabelled commit). */
static int pc_df_labelled_sync(const char *path)
{
    int rc, saved;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_SYNC, path);
    rc = pc_df_sync_fd_path(path);
    saved = errno;
    pc_mj_labelled_leave();
    errno = saved;
    return rc;
}

int pc_df_sync_file(const char *path)
{
    struct stat st;
    if (path == NULL || lstat(path, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode)) { errno = EINVAL; return -1; }
    return pc_df_labelled_sync(path);
}

int pc_df_sync_parent_directory(const char *path)
{
    char dir[PATH_MAX];
    if (path == NULL || pc_df_parent(path, dir, sizeof(dir)) != 0) { errno = ENAMETOOLONG; return -1; }
    return pc_df_labelled_sync(dir);
}

int pc_df_confirm_parent_directory(const char *path)
{
    char dir[PATH_MAX]; int rc, saved;
    if (path == NULL || pc_df_parent(path, dir, sizeof(dir)) != 0) { errno = ENAMETOOLONG; return -1; }
    /* This call only confirms an already-visible authority; it performs no
     * write. Keep the normal durable primitive and its performance counter,
     * while not declaring a mutation in the current model-call journal. */
    pc_mj_labelled_enter();
    rc = pc_df_sync_fd_path(dir);
    saved = errno;
    pc_mj_labelled_leave();
    errno = saved;
    return rc;
}

static int pc_df_write_file_body(const char *path, const void *data, size_t len, int mode, int (*beforeRename)(const char *, void *), void *context, int exclusive);

/* G5C16 RD-14: the labelled C file writer: the attempted write is noted (PC_MJ_WRITE) before the temporary is created; the
 * Objective-C wrappers PCDurableWriteData/Object/String record through this one function. */
int pc_df_write_file(const char *path, const void *data, size_t len, int mode)
{
    return pc_df_write_file_checked(path, data, len, mode, NULL, NULL);
}

int pc_df_write_file_checked(const char *path, const void *data, size_t len, int mode, int (*beforeRename)(const char *, void *), void *context)
{
    int rc, saved;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_WRITE, path != NULL ? path : "");
    rc = pc_df_write_file_body(path, data, len, mode, beforeRename, context, 0);
    saved = errno;
    pc_mj_labelled_leave();
    errno = saved;
    return rc;
}

int pc_df_write_file_new(const char *path, const void *data, size_t len, int mode)
{
    int rc, saved;
    pc_mj_labelled_enter(); pc_mj_note(PC_MJ_WRITE, path != NULL ? path : "");
    rc=pc_df_write_file_body(path,data,len,mode,NULL,NULL,1);
    saved=errno; pc_mj_labelled_leave(); errno=saved; return rc;
}

int pc_df_write_file_record(const char *path, const void *data, size_t len, int mode)
{
    struct stat before;
    int existed, rc, saved;
    if (path == NULL) { errno = EINVAL; return -1; }
    existed = (lstat(path, &before) == 0);
    rc = pc_df_write_file(path, data, len, mode);
    if (rc == 0) return 0;
    if (rc != -2) return -1;
    if (pc_df_sync_parent_directory(path) == 0) return 0;
    saved = errno;
    if (!existed) {
        if (unlink(path) == 0) (void)pc_df_sync_parent_directory(path);
    }
    errno = saved;
    return -1;
}

static int pc_df_write_file_body(const char *path, const void *data, size_t len, int mode, int (*beforeRename)(const char *, void *), void *context, int exclusive)
{
    char dir[PATH_MAX], tmp[PATH_MAX];
    const char *base, *p = (const char *)data;
    struct stat st;
    size_t done = 0;
    int fd, n, saved;
    mode_t m = 0644;

    if (path == NULL || (data == NULL && len != 0)) { errno = EINVAL; return -1; }
    if (pc_df_parent(path, dir, sizeof(dir)) != 0) { errno = ENAMETOOLONG; return -1; }
    base = strrchr(path, '/'); base = (base != NULL ? base + 1 : path);
    if (*base == '\0') { errno = EINVAL; return -1; }
    if (mode >= 0) m = (mode_t)(mode & 07777);
    else if (lstat(path, &st) == 0) m = (mode_t)(st.st_mode & 07777);
    n = snprintf(tmp, sizeof(tmp), "%s/.%s.pcdf.%ld.%lx", dir, base, (long)getpid(), (unsigned long)pthread_self());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
    (void)unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w < 0) { if (errno == EINTR) continue; goto fail_fd; }
        done += (size_t)w;
    }
    if (fchmod(fd, m) != 0) goto fail_fd;
    if (pc_ln_durable_sync(fd) != 0) goto fail_fd;
    if (close(fd) != 0) { saved = errno; (void)unlink(tmp); errno = saved; return -1; }
    if (beforeRename != NULL && beforeRename(path, context) != 0) { saved = errno; (void)unlink(tmp); errno = saved; return -1; }
    if (exclusive) {
        if (link(tmp,path)!=0) { saved=errno; (void)unlink(tmp); errno=saved; return -1; }
        (void)unlink(tmp);
    } else if (rename(tmp, path) != 0) { saved = errno; (void)unlink(tmp); errno = saved; return -1; }
    /* G5C9 DH-2: the new bytes are in place; a failed directory sync is reported distinctly (-2), never as "untouched" */
    return pc_df_sync_fd_path(dir) == 0 ? 0 : -2;
fail_fd:
    saved = errno; (void)close(fd); (void)unlink(tmp); errno = saved;
    return -1;
}

static int pc_df_sync_tree_at(const char *path, int depth)
{
    struct stat st;
    DIR *d;
    struct dirent *de;
    char child[PATH_MAX];
    int n;
    if (depth > 64) { errno = ELOOP; return -1; }
    if (lstat(path, &st) != 0) return -1;
    if (S_ISLNK(st.st_mode)) return 0;
    if (S_ISREG(st.st_mode)) return pc_df_sync_fd_path(path);
    if (!S_ISDIR(st.st_mode)) return 0;
    d = opendir(path);
    if (d == NULL) return -1;
    for (;;) {
        errno = 0;
        de = readdir(d);
        if (de == NULL) {
            int saved = errno;
            if (closedir(d) != 0 && saved == 0) saved = errno;
            if (saved != 0) { errno = saved; return -1; }
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child) || pc_df_sync_tree_at(child, depth + 1) != 0) {
            int saved = (n <= 0 || (size_t)n >= sizeof(child)) ? ENAMETOOLONG : errno;
            (void)closedir(d); errno = saved; return -1;
        }
    }
    return pc_df_sync_fd_path(path);   /* the directory after its entries: deepest first */
}

int pc_df_sync_tree(const char *root)
{
    int rc, saved;
    if (root == NULL) { errno = EINVAL; return -1; }
    pc_mj_labelled_enter();                                    /* G5C16 RD-14: one labelled PC_MJ_SYNC for the tree */
    pc_mj_note(PC_MJ_SYNC, root);
    rc = pc_df_sync_tree_at(root, 0);
    saved = errno;
    pc_mj_labelled_leave();
    errno = saved;
    return rc;
}
