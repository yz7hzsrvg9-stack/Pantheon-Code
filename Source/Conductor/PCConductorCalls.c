/*
 * PCConductorCalls.c -- the call journal: one STARTED line, flushed to disk, before every tool call; one DONE or FAILED
 * line after.  After a crash, every call without an outcome is classified by its effect class.  See PCConductorCore.h.
 */
#include "PCConductorCore.h"
#include "../Stage16/PCFaultPoint.h"
#include "../Stage16/PCLineageCore.h"

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int pc_calls_flush(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
    return fsync(fd);
}

static int pc_calls_flush_parent(const char *path)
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
    if (rc!=0) { int saved=errno; close(fd); errno=saved; return rc; }
    close(fd);
    return rc;
}

static int pc_field_ok(const char *s, size_t cap)
{
    size_t n;
    if (s == NULL || s[0] == '\0') return 0;
    n = strlen(s);
    if (n >= cap) return 0;
    return strpbrk(s, "\t\n\r") == NULL;
}

static const char *pc_class_name(pc_effect_class c)
{
    switch (c) {
    case PC_EFFECT_READ_ONLY: return "READ_ONLY";
    case PC_EFFECT_WORKSPACE: return "WORKSPACE";
    case PC_EFFECT_EVIDENCE: return "EVIDENCE";
    case PC_EFFECT_EXTERNAL: return "EXTERNAL";
    }
    return NULL;
}

static int pc_class_from(const char *s, pc_effect_class *out)
{
    int i;
    for (i = PC_EFFECT_READ_ONLY; i <= PC_EFFECT_EXTERNAL; i++)
        if (strcmp(pc_class_name((pc_effect_class)i), s) == 0) { *out = (pc_effect_class)i; return 0; }
    return -1;
}

/* Resolve the journal from the same investigation ID that owns the durable lifecycle record.
 * The lineage owner supplies state_root; the model must never supply either component. */
pc_cond_io pc_calls_journal_path(const pc_cond_record *owner, const char *state_root, char *out, size_t cap)
{
    const char *id;
    size_t i, root_len, id_len;
    const char *suffix = ".calls.jsonl";
    if (owner == NULL || state_root == NULL || out == NULL || cap == 0 || state_root[0] != '/')
        return PC_IO_MALFORMED;
    id = owner->investigation_id;
    id_len = strlen(id);
    if (id_len == 0 || id_len >= PC_COND_ID_MAX) return PC_IO_MALFORMED;
    for (i = 0; i < id_len; i++) {
        char ch = id[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) return PC_IO_MALFORMED;
    }
    root_len = strlen(state_root);
    if (root_len == 0 || root_len >= PC_COND_TEXT_MAX ||
        root_len + 1 + id_len + strlen(suffix) + 1 > cap) return PC_IO_MALFORMED;
    memcpy(out, state_root, root_len);
    if (out[root_len - 1] != '/') out[root_len++] = '/';
    memcpy(out + root_len, id, id_len);
    root_len += id_len;
    memcpy(out + root_len, suffix, strlen(suffix) + 1);
    return PC_IO_OK;
}

static int pc_calls_same_file_with_links(const struct stat *a, const struct stat *b, unsigned int links)
{
    if (!(a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
          a->st_mtime == b->st_mtime && a->st_ctime == b->st_ctime && a->st_nlink == links && b->st_nlink == links &&
          S_ISREG(a->st_mode) && S_ISREG(b->st_mode))) return 0;
#if defined(__APPLE__)
    if (a->st_mtimespec.tv_nsec != b->st_mtimespec.tv_nsec || a->st_ctimespec.tv_nsec != b->st_ctimespec.tv_nsec) return 0;
#elif defined(__linux__)
    if (a->st_mtim.tv_nsec != b->st_mtim.tv_nsec || a->st_ctim.tv_nsec != b->st_ctim.tv_nsec) return 0;
#endif
    return 1;
}
static int pc_calls_same_file(const struct stat *a, const struct stat *b) { return pc_calls_same_file_with_links(a,b,1U); }

/* Keep an authoritative journal in use across a compound validation/publication. */
static int pc_calls_pin(const pc_cond_record *owner, const char *root)
{
    char path[PC_COND_TEXT_MAX]; struct stat before, held, current; int fd, flags=O_RDONLY|O_NONBLOCK;
    if (pc_calls_journal_path(owner,root,path,sizeof(path))!=PC_IO_OK) { errno=EINVAL; return -1; }
#ifdef O_NOFOLLOW
    flags|=O_NOFOLLOW;
#endif
    if (lstat(path,&before)!=0) return -1;
    if (!S_ISREG(before.st_mode)) { errno=EINVAL; return -1; }
    fd=open(path,flags);
    if (fd<0) return -1;
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)<0 || fstat(fd,&held)!=0 || lstat(path,&current)!=0) { int saved=errno; close(fd); errno=saved; return -1; }
    if (!S_ISREG(held.st_mode) || !S_ISREG(current.st_mode) || held.st_dev!=current.st_dev || held.st_ino!=current.st_ino || held.st_nlink!=current.st_nlink || before.st_dev!=held.st_dev || before.st_ino!=held.st_ino) { close(fd); errno=EINVAL; return -1; }
    return fd;
}

static void pc_calls_identity_detail(char *out, size_t cap, const struct stat *expected, const struct stat *observed)
{
    snprintf(out,cap,"device expected=%llu observed=%llu; inode expected=%llu observed=%llu; size expected=%lld observed=%lld; mtime expected=%lld observed=%lld; ctime expected=%lld observed=%lld; links expected=%llu observed=%llu; regular expected=%d observed=%d",
        (unsigned long long)expected->st_dev,(unsigned long long)observed->st_dev,(unsigned long long)expected->st_ino,(unsigned long long)observed->st_ino,
        (long long)expected->st_size,(long long)observed->st_size,(long long)expected->st_mtime,(long long)observed->st_mtime,
        (long long)expected->st_ctime,(long long)observed->st_ctime,(unsigned long long)expected->st_nlink,(unsigned long long)observed->st_nlink,
        !!S_ISREG(expected->st_mode),!!S_ISREG(observed->st_mode));
#if defined(__APPLE__)
    { size_t n=strlen(out); snprintf(out+n,cap-n,"; mtime_ns expected=%ld observed=%ld; ctime_ns expected=%ld observed=%ld",expected->st_mtimespec.tv_nsec,observed->st_mtimespec.tv_nsec,expected->st_ctimespec.tv_nsec,observed->st_ctimespec.tv_nsec); }
#elif defined(__linux__)
    { size_t n=strlen(out); snprintf(out+n,cap-n,"; mtime_ns expected=%ld observed=%ld; ctime_ns expected=%ld observed=%ld",expected->st_mtim.tv_nsec,observed->st_mtim.tv_nsec,expected->st_ctim.tv_nsec,observed->st_ctim.tv_nsec); }
#endif
}
static pc_cond_io pc_calls_identity_failure(pc_calls_failure *failure, const char *stage, int fd, const struct stat *expected, const struct stat *observed)
{
    if (failure!=NULL) pc_calls_identity_detail(failure->identity,sizeof(failure->identity),expected,observed);
    if (failure!=NULL && failure->stage==NULL) { failure->stage=stage; failure->error_number=0; }
    if (fd>=0) close(fd);
    return PC_IO_WRITE_FAILED;
}

static pc_cond_io pc_calls_failure_at(pc_calls_failure *failure, const char *stage, int error_number, int fd)
{
    if (failure != NULL && failure->stage == NULL) { failure->stage=stage; failure->error_number=error_number; }
    if (fd >= 0) close(fd);
    return PC_IO_WRITE_FAILED;
}

static pc_cond_io pc_append_line(const char *path, const char *line, pc_calls_fence_fn fence, void *context, const struct stat *expected, struct stat *published, pc_calls_failure *failure)
{
    struct stat st, opened, current, after;
    int existed, flags = O_WRONLY | O_APPEND, fd;
    size_t len = strlen(line), off = 0;
    if (fence != NULL && !fence(context)) return pc_calls_failure_at(failure,"append_fence_before",0,-1);
    existed = (lstat(path, &st) == 0);
    if (!existed && errno != ENOENT) return pc_calls_failure_at(failure,"append_lstat",errno,-1);
    if (existed && expected!=NULL && !pc_calls_same_file(&st,expected)) return pc_calls_identity_failure(failure,"append_identity_before",-1,expected,&st);
    if (existed && (!S_ISREG(st.st_mode) || st.st_nlink != 1)) return pc_calls_failure_at(failure,"append_identity_before",0,-1);
    if (!existed && fence != NULL) return pc_calls_failure_at(failure,"append_missing",ENOENT,-1);
    if (fence == NULL) flags |= O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    fd = open(path, flags, 0644);
    if (fd < 0) return pc_calls_failure_at(failure,"append_open",errno,-1);
    if (fstat(fd,&opened)!=0) return pc_calls_failure_at(failure,"append_fstat_before",errno,fd);
    if (expected!=NULL && !pc_calls_same_file(expected,&opened)) return pc_calls_identity_failure(failure,"append_open_identity",fd,expected,&opened);
    if (existed && !pc_calls_same_file(&st,&opened)) return pc_calls_identity_failure(failure,"append_open_identity",fd,&st,&opened);
    if (!S_ISREG(opened.st_mode) || opened.st_nlink!=1) return pc_calls_failure_at(failure,"append_open_identity",0,fd);
    if (fence!=NULL && !fence(context)) return pc_calls_failure_at(failure,"append_fence_open",0,fd);
    if (lstat(path,&current)!=0) return pc_calls_failure_at(failure,"append_lstat_open",errno,fd);
    if (!pc_calls_same_file(&opened,&current)) return pc_calls_identity_failure(failure,"append_path_identity",fd,&opened,&current);
    while (off<len) {
        ssize_t w=write(fd,line+off,len-off);
        if (w<0) { if (errno==EINTR) continue; return pc_calls_failure_at(failure,"append_write",errno,fd); }
        if (w==0) return pc_calls_failure_at(failure,"append_write_zero",0,fd);
        off+=(size_t)w;
    }
    if (pc_calls_flush(fd)!=0) return pc_calls_failure_at(failure,"append_flush",errno,fd);
    if (fence!=NULL && !fence(context)) return pc_calls_failure_at(failure,"append_fence_after",0,fd);
    if (fstat(fd,&after)!=0) return pc_calls_failure_at(failure,"append_fstat_after",errno,fd);
    if (lstat(path,&current)!=0) return pc_calls_failure_at(failure,"append_lstat_after",errno,fd);
    if (!pc_calls_same_file(&after,&current)) return pc_calls_identity_failure(failure,"append_identity_after",fd,&after,&current);
    if (after.st_dev!=opened.st_dev || after.st_ino!=opened.st_ino || after.st_size<opened.st_size || (unsigned long long)(after.st_size-opened.st_size)!=(unsigned long long)len) return pc_calls_identity_failure(failure,"append_identity_after",fd,&opened,&after);
    if (close(fd)!=0) return pc_calls_failure_at(failure,"append_close",errno,-1);
    if (published!=NULL) *published=after;
    if (!existed && pc_calls_flush_parent(path)!=0) return pc_calls_failure_at(failure,"append_parent_flush",errno,-1);
    return PC_IO_OK;
}

/* Publish the first owner header without ever exposing an empty journal. The temporary
 * file is linked into place only after the current lineage fence has been rechecked. */
static pc_cond_io pc_publish_header_fenced(const char *path, const char *header, pc_calls_fence_fn fence, void *context)
{
    char temporary[PC_COND_TEXT_MAX + 32]; size_t len=strlen(header), off=0U; int fd;
    if (fence == NULL || !fence(context) || snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", path) >= (int)sizeof(temporary)) return PC_IO_WRITE_FAILED;
    fd=mkstemp(temporary); if (fd < 0) return PC_IO_WRITE_FAILED;
    while (off < len) {
        ssize_t written=write(fd, header+off, len-off);
        if (written < 0) { if (errno == EINTR) continue; close(fd); unlink(temporary); return PC_IO_WRITE_FAILED; }
        if (written == 0) { close(fd); unlink(temporary); return PC_IO_WRITE_FAILED; }
        off+=(size_t)written;
    }
    {
        int flushed=pc_calls_flush(fd); int closed=close(fd);
        if (flushed != 0 || closed != 0) { unlink(temporary); return PC_IO_WRITE_FAILED; }
    }
    if (!fence(context) || link(temporary, path) != 0) { unlink(temporary); return PC_IO_WRITE_FAILED; }
    PC_FAULT_POINT("CONDUCTOR.CALL_HEADER_AFTER_LINK");
    if (unlink(temporary) != 0 || pc_calls_flush_parent(path) != 0) return PC_IO_WRITE_FAILED;
    return PC_IO_OK;
}

typedef struct { pc_call_entry e; int finished; pc_progress progress; int test_proof_required; char args_sha256[PC_COND_FP_MAX]; } pc_slot;

static pc_call_outcome pc_open_outcome(pc_effect_class c)
{
    switch (c) {
    case PC_EFFECT_READ_ONLY: return PC_CALL_REDO_SAFE;
    case PC_EFFECT_WORKSPACE: return PC_CALL_RECONCILE_FILES;
    case PC_EFFECT_EVIDENCE: return PC_CALL_RECONCILE_LEDGER;
    case PC_EFFECT_EXTERNAL: return PC_CALL_UNCERTAIN;
    }
    return PC_CALL_UNCERTAIN;
}

static int pc_split(char *line, char **fields, int max)
{
    int n = 0;
    char *p = line;
    while (n < max) {
        char *tab = strchr(p, '\t');
        fields[n++] = p;
        if (tab == NULL) return n;
        *tab = '\0';
        p = tab + 1;
    }
    return -1;   /* more fields than allowed */
}

/* 1 = complete line, 0 = EOF, 2 = torn final line, -1 = malformed, -2 = I/O error. */
static int pc_calls_read_line(FILE *f, char *line, size_t cap)
{
    size_t used=0U; int ch;
    while ((ch=fgetc(f)) != EOF) {
        if (ch == 0 || used + 1U >= cap) return -1;
        line[used++]=(char)ch;
        if (ch == '\n') { line[used]='\0'; return 1; }
    }
    if (ferror(f)) return -2;
    line[used]='\0';
    return (used == 0U ? 0 : 2);
}

#ifdef PC_CONDUCTOR_TESTING
static unsigned long pc_calls_load_counter = 0UL;
unsigned long pc_calls_test_load_count(void) { return pc_calls_load_counter; }
#endif

/* One strict loader for the journal.  Caller frees *slots_out. */
/* The current owner writes only t<turn>c<index>, with canonical decimal fields. */
static int pc_calls_id_matches_turn(const char *id, unsigned int turn)
{
    char *end; unsigned long index; char expected[PC_COND_ID_MAX], prefix[PC_COND_ID_MAX];
    size_t n;
    snprintf(prefix,sizeof(prefix),"t%uc",turn); n=strlen(prefix);
    if (strncmp(id,prefix,n)!=0 || id[n]<'0' || id[n]>'9') return 0;
    errno=0; index=strtoul(id+n,&end,10);
    if (errno!=0 || *end!='\0' || index>=32UL) return 0;
    snprintf(expected,sizeof(expected),"t%uc%u",turn,(unsigned int)index);
    return strcmp(id,expected)==0;
}

static void pc_calls_load_failure(pc_calls_failure *failure, const char *stage, int error_number)
{ if (failure!=NULL && failure->stage==NULL) { failure->stage=stage; failure->error_number=error_number; } }

static pc_cond_io pc_calls_load_internal(const char *path, const char *owner_id, pc_slot **slots_out, size_t *count_out, struct stat *identity, int *torn, FILE **torn_file, off_t *boundary, char *tail, size_t tail_cap, pc_calls_failure *failure)
{
    FILE *f;
    char line[PC_COND_ID_MAX * 2 + PC_COND_FP_MAX + 64];
    pc_slot *slots = NULL;
    size_t count = 0, slot_cap = 0, i;
    pc_cond_io result = PC_IO_OK;
    int owner_seen = 0, line_status = 0, read_error = 0; unsigned int last_turn=0U;
    struct stat opened;

#ifdef PC_CONDUCTOR_TESTING
    pc_calls_load_counter++;
#endif
    *slots_out = NULL;
    *count_out = 0;
    if (torn != NULL) *torn = 0;
    {
        struct stat before; int fd, flags = (torn_file != NULL ? O_RDWR : O_RDONLY);
#ifdef O_NONBLOCK
        flags |= O_NONBLOCK;
#endif
        if (lstat(path, &before) != 0) { int saved=errno; pc_calls_load_failure(failure,"load_lstat_before",saved); return (saved == ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE); }
        if (!S_ISREG(before.st_mode) || before.st_nlink != 1) { pc_calls_load_failure(failure,"load_identity_before",0); return PC_IO_UNREADABLE; }
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
        fd = open(path, flags);
        if (fd < 0) { pc_calls_load_failure(failure,"load_open",errno); return PC_IO_UNREADABLE; }
        if (fstat(fd, &opened) != 0) { int saved=errno; pc_calls_load_failure(failure,"load_fstat_before",saved); close(fd); return PC_IO_UNREADABLE; }
        if (!S_ISREG(opened.st_mode) || opened.st_nlink != 1 || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino) { if (failure!=NULL) pc_calls_identity_detail(failure->identity,sizeof(failure->identity),&before,&opened); pc_calls_load_failure(failure,"load_open_identity",0); close(fd); return PC_IO_UNREADABLE; }
        f = fdopen(fd, (torn_file != NULL ? "r+" : "r"));
        if (f == NULL) { int saved=errno; pc_calls_load_failure(failure,"load_fdopen",saved); close(fd); return PC_IO_UNREADABLE; }
    }
    while (1) {
        off_t start = (boundary != NULL ? ftello(f) : 0);
        if (boundary != NULL && start < 0) { result=PC_IO_UNREADABLE; break; }
        errno=0; line_status = pc_calls_read_line(f, line, sizeof(line)); read_error=errno;
        if (line_status != 1) { if (line_status == 2 && boundary != NULL) *boundary=start; break; }
        size_t len = strlen(line); unsigned int row_turn=0U;
        char *fields[7];
        int nf;
        line[len - 1U] = '\0';
        nf = pc_split(line, fields, 7);
        if (!owner_seen) {
            if (nf != 2 || strcmp(fields[0], "I") != 0 || !pc_field_ok(fields[1], PC_COND_ID_MAX) ||
                strcmp(fields[1], owner_id) != 0) { result = PC_IO_MALFORMED; break; }
            owner_seen = 1;
            continue;
        }
        if ((nf == 6 || nf == 7) && strcmp(fields[0], "S") == 0) {
            unsigned long turn = 0;
            char *end = NULL;
            pc_effect_class cls;
            if (!pc_field_ok(fields[1], PC_COND_ID_MAX) || !pc_field_ok(fields[4], PC_COND_ID_MAX) ||
                !pc_field_ok(fields[5], PC_COND_FP_MAX) || pc_class_from(fields[3], &cls) != 0) { result = PC_IO_MALFORMED; break; }
            if (nf == 7 && !((strcmp(fields[4],"run_tests") == 0 && strcmp(fields[6],"TEST_PROOF_V1") == 0) || (strcmp(fields[4],"run_command") == 0 && strcmp(fields[6],"COMMAND_PROOF_V1") == 0))) { result = PC_IO_MALFORMED; break; }
            errno = 0;
            turn = strtoul(fields[2], &end, 10);
            if (fields[2][0] < '0' || fields[2][0] > '9' || end == NULL || *end != '\0' || errno != 0 || turn > 0xFFFFFFFFUL) {
                result = PC_IO_MALFORMED; break;
            }
            if (!pc_calls_id_matches_turn(fields[1], (unsigned int)turn)) { result = PC_IO_MALFORMED; break; }
            for (i = 0; i < count; i++) if (strcmp(slots[i].e.call_id, fields[1]) == 0) break;
            if (i < count) { result = PC_IO_MALFORMED; break; }   /* a call id is used once */
            if (count == slot_cap) {
                size_t nc = slot_cap ? slot_cap * 2 : 64;
                pc_slot *ns = (pc_slot *)realloc(slots, nc * sizeof(pc_slot));
                if (ns == NULL) { pc_calls_load_failure(failure,"load_allocate",errno); result = PC_IO_UNREADABLE; break; }
                slots = ns;
                slot_cap = nc;
            }
            memset(&slots[count], 0, sizeof(pc_slot));
            strcpy(slots[count].e.call_id, fields[1]);
            strcpy(slots[count].e.tool, fields[4]);
            strcpy(slots[count].args_sha256, fields[5]);
            slots[count].test_proof_required=(nf == 7);
            slots[count].e.turn = (unsigned int)turn;
            slots[count].e.cls = cls;
            row_turn=(unsigned int)turn;
            count++;
        } else if (nf == 3 && (strcmp(fields[0], "D") == 0 || strcmp(fields[0], "F") == 0)) {
            if (fields[2][0] < '0' || fields[2][0] > '2' || fields[2][1] != '\0') { result = PC_IO_MALFORMED; break; }
            for (i = 0; i < count; i++) if (strcmp(slots[i].e.call_id, fields[1]) == 0) break;
            if (i == count || slots[i].finished) { result = PC_IO_MALFORMED; break; }   /* outcome for an unknown or finished call */
            row_turn=slots[i].e.turn;
            slots[i].finished = 1;
            slots[i].progress = (pc_progress)(fields[2][0] - '0');
            slots[i].e.outcome = (fields[0][0] == 'D' ? PC_CALL_DONE : PC_CALL_FAILED);
        } else {
            result = PC_IO_MALFORMED;
            break;
        }
        if (torn_file != NULL && row_turn<last_turn) { result=PC_IO_MALFORMED; break; }
        last_turn=row_turn;
    }
    if (result == PC_IO_OK && line_status == 2) { if (torn != NULL) *torn = 1; result = PC_IO_INCOMPLETE; }
    if (result == PC_IO_OK && line_status == -1) result = PC_IO_MALFORMED;
    if (result == PC_IO_OK && (line_status == -2 || ferror(f))) { pc_calls_load_failure(failure,"load_read",read_error); result = PC_IO_UNREADABLE; }
    if ((result == PC_IO_OK || (result == PC_IO_INCOMPLETE && torn_file != NULL)) && !owner_seen) result = PC_IO_MALFORMED;
    if (result == PC_IO_OK || result == PC_IO_INCOMPLETE) {
        struct stat after, current;
        if (fstat(fileno(f), &after) != 0) { pc_calls_load_failure(failure,"load_fstat_after",errno); result=PC_IO_UNREADABLE; }
        else if (lstat(path, &current) != 0) { pc_calls_load_failure(failure,"load_lstat_after",errno); result=PC_IO_UNREADABLE; }
        else if (!pc_calls_same_file(&opened, &after) || !pc_calls_same_file(&after, &current)) { if (failure!=NULL) { const struct stat *e=!pc_calls_same_file(&opened,&after) ? &opened : &after; const struct stat *o=(e==&opened ? &after : &current); pc_calls_identity_detail(failure->identity,sizeof(failure->identity),e,o); } pc_calls_load_failure(failure,"load_identity_after",0); result=PC_IO_UNREADABLE; }
        else if (identity != NULL) *identity = after;
    }
    if (result!=PC_IO_OK) pc_calls_load_failure(failure,(result==PC_IO_INCOMPLETE ? "load_torn" : "load_format"),0);
    if (result == PC_IO_INCOMPLETE && torn_file != NULL) {
        if (strlen(line) >= tail_cap) result=PC_IO_MALFORMED;
        else { strcpy(tail,line); *torn_file=f; *slots_out=slots; *count_out=count; return result; }
    }
    fclose(f);
    if (result != PC_IO_OK) { free(slots); return result; }
    *slots_out = slots;
    *count_out = count;
    return PC_IO_OK;
}

static pc_cond_io pc_calls_load(const char *path, const char *owner_id, pc_slot **slots_out, size_t *count_out, struct stat *identity, int *torn)
{
    return pc_calls_load_internal(path,owner_id,slots_out,count_out,identity,torn,NULL,NULL,NULL,0U,NULL);
}

static pc_cond_io pc_calls_load_ex(const char *path, const char *owner_id, pc_slot **slots_out, size_t *count_out, struct stat *identity, int *torn, pc_calls_failure *failure)
{ return pc_calls_load_internal(path,owner_id,slots_out,count_out,identity,torn,NULL,NULL,NULL,0U,failure); }

/* Initialise exactly the existing canonical call journal, without inventing a second record.
 * Creation before the first turn allows recovery to distinguish a legitimate zero-call
 * investigation from a missing or destroyed journal.  Single writer: lineage lease. */
/* Recovery for a crash between the exclusive link and removal of its staging name.
 * Only an unchanged, header-only inode with exactly its canonical and one matching
 * temporary name is eligible; unrelated hard links are never removed. */
static pc_cond_io pc_calls_reconcile_header_link(const char *path, const char *owner_id, pc_calls_fence_fn fence, void *context, int pin)
{
    char dir[PC_COND_TEXT_MAX], candidate[PC_COND_TEXT_MAX + 32], trial[PC_COND_TEXT_MAX + 32], header[PC_COND_ID_MAX + 8], data[PC_COND_ID_MAX + 8];
    const char *slash = strrchr(path, '/'), *base; size_t dirlen, baseLen, prefixLen, expected, off=0U; DIR *d; struct dirent *entry;
    struct stat original, opened, temp, current; int fd, found=0, flags=O_RDONLY, readError=0, closeError;
    if (fence == NULL || !fence(context) || slash == NULL || lstat(path, &original) != 0 || !S_ISREG(original.st_mode) || original.st_nlink != 2) return PC_IO_UNREADABLE;
    if (pin>=0 && (fstat(pin,&current)!=0 || !pc_calls_same_file_with_links(&original,&current,2U))) return PC_IO_UNREADABLE;
    dirlen=(slash == path ? 1U : (size_t)(slash-path)); if (dirlen >= sizeof(dir)) return PC_IO_UNREADABLE;
    memcpy(dir,path,dirlen); dir[dirlen]='\0'; base=slash+1; baseLen=strlen(base); prefixLen=baseLen+5U;
    if (snprintf(header,sizeof(header),"I\t%s\n",owner_id) >= (int)sizeof(header)) return PC_IO_UNREADABLE;
    expected=strlen(header); if (original.st_size != (off_t)expected) return PC_IO_UNREADABLE;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    fd=open(path,flags); if (fd < 0) return PC_IO_UNREADABLE;
    if (fstat(fd,&opened)!=0 || !pc_calls_same_file_with_links(&opened,&original,2U)) { close(fd); return PC_IO_UNREADABLE; }
    while (off<expected) { ssize_t n=read(fd,data+off,expected-off); if(n<0 && errno==EINTR) continue; if(n<=0) { close(fd); return PC_IO_UNREADABLE; } off+=(size_t)n; }
    if (memcmp(data,header,expected)!=0 || fstat(fd,&current)!=0 || !pc_calls_same_file_with_links(&current,&opened,2U)) { close(fd); return PC_IO_UNREADABLE; }
    close(fd); d=opendir(dir); if(d==NULL) return PC_IO_UNREADABLE; candidate[0]='\0';
    for (;;) {
        const char *name; size_t j, n; int suffixOK=1;
        errno=0; entry=readdir(d); if(entry==NULL) { readError=errno; break; }
        name=entry->d_name; n=strlen(name);
        if (n != prefixLen+6U || strncmp(name,base,baseLen)!=0 || strncmp(name+baseLen,".tmp.",5U)!=0) continue;
        for (j=prefixLen;j<n;j++) if (!((name[j]>='0' && name[j]<='9') || (name[j]>='A' && name[j]<='Z') || (name[j]>='a' && name[j]<='z'))) suffixOK=0;
        if (!suffixOK) continue;
        if (snprintf(trial,sizeof(trial),"%s/%s",dir,name) >= (int)sizeof(trial) || lstat(trial,&temp)!=0) { closedir(d); return PC_IO_UNREADABLE; }
        if (pc_calls_same_file_with_links(&temp,&original,2U)) { found++; strcpy(candidate,trial); }
    }
    closeError=closedir(d);
    if (readError!=0 || closeError!=0 || found!=1 || !fence(context) || lstat(path,&current)!=0 || lstat(candidate,&temp)!=0 ||
        !pc_calls_same_file_with_links(&current,&original,2U) || !pc_calls_same_file_with_links(&temp,&original,2U)) return PC_IO_UNREADABLE;
    if (unlink(candidate)!=0 || pc_calls_flush_parent(path)!=0) return PC_IO_WRITE_FAILED;
    if (lstat(path,&current)!=0 || current.st_dev!=original.st_dev || current.st_ino!=original.st_ino || current.st_nlink!=1 || current.st_size!=original.st_size) return PC_IO_UNREADABLE;
    return PC_IO_OK;
}

/* The owner supplies precisely the conductor child of a lineage.  Reconstruct
 * that binding only to consult the existing strict cursor reader. */
static int pc_calls_recovery_cursor(const char *root, unsigned int *turn)
{
    char path[PC_LN_PATH_MAX], canonical[PC_LN_PATH_MAX], cursor_path[PC_LN_PATH_MAX], *name, *stage;
    struct stat root_before, root_after, before, opened, current; pc_ln_cursor cursor; pc_ln_status status; size_t n; int fd, flags=O_RDONLY;
    if (lstat(root,&root_before)!=0 || !S_ISDIR(root_before.st_mode)) return 0;
    n=strlen(root); if (n>=sizeof(path) || n<=10U || strcmp(root+n-10U,"/conductor")!=0) return 0;
    memcpy(path,root,n-10U); path[n-10U]='\0'; name=strrchr(path,'/');
    if (name==NULL || !pc_ln_identifier_valid(name+1)) return 0;
    *name++='\0'; n=strlen(path);
    if (n<17U || strcmp(path+n-17U,"/Stage16/Lineages")!=0) return 0;
    stage=path+n-17U; *stage='\0';
    if (pc_ln_lineage_subpath(path,name,"conductor",canonical,sizeof(canonical))!=PC_LN_OK || strcmp(root,canonical)!=0 ||
        pc_ln_lineage_subpath(path,name,"TURN_COMMITTED",cursor_path,sizeof(cursor_path))!=PC_LN_OK ||
        lstat(cursor_path,&before)!=0 || !S_ISREG(before.st_mode) || before.st_nlink!=1) return 0;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    fd=open(cursor_path,flags); if (fd<0) return 0;
    if (fstat(fd,&opened)!=0 || !pc_calls_same_file(&before,&opened)) { close(fd); return 0; }
    status=pc_ln_cursor_read(path,name,&cursor);
    if (fstat(fd,&current)!=0 || !pc_calls_same_file(&opened,&current) ||
        lstat(cursor_path,&current)!=0 || !pc_calls_same_file(&opened,&current) ||
        lstat(root,&root_after)!=0 || !S_ISDIR(root_after.st_mode) || root_before.st_dev!=root_after.st_dev ||
        root_before.st_ino!=root_after.st_ino) { close(fd); return 0; }
    if (close(fd)!=0) return 0;
    if (status==PC_LN_NOT_FOUND) { *turn=0U; return 1; }
    if (status!=PC_LN_OK || cursor.turn>0xffffffffUL) return 0;
    *turn=(unsigned int)cursor.turn; return 1;
}

static int pc_calls_prefix(const char *partial, const char *whole)
{ return strlen(partial)<=strlen(whole) && strncmp(partial,whole,strlen(partial))==0; }

/* Accept only a syntactically possible start for the next turn, or a finish
 * of a known open next-turn call.  An incomplete identity at a nonzero
 * cursor is ambiguous with damage to an acknowledged row. */
static int pc_calls_torn_next(const char *tail, const pc_slot *slots, size_t count, unsigned int cursor)
{
    size_t i, n; unsigned int index, progress; char head[128];
    if (cursor==0xffffffffU || tail[0]=='\0' || strchr(tail,'\r')!=NULL) return 0;
    for (i=0; i<count; i++)
        if (slots[i].e.turn>cursor+1U || (slots[i].e.turn<=cursor && !slots[i].finished)) return 0;
    if (tail[0]=='D' || tail[0]=='F') {
        int matched=0;
        for (i=0; i<count; i++) for (progress=0; progress<=2U; progress++) {
            snprintf(head,sizeof(head),"%c\t%s\t%u",tail[0],slots[i].e.call_id,progress);
            if (pc_calls_prefix(tail,head)) {
                if (slots[i].e.turn<=cursor || slots[i].finished) return 0;
                if (slots[i].e.turn==cursor+1U) matched=1;
            }
        }
        return matched;
    }
    if (tail[0]!='S') return 0;
    for (index=0; index<32U; index++) {
        const char *rest, *tab; char id[PC_COND_ID_MAX]; int cls;
        snprintf(id,sizeof(id),"t%uc%u",cursor+1U,index);
        for (i=0; i<count; i++) if (strcmp(slots[i].e.call_id,id)==0) break;
        if (i<count) continue;
        snprintf(head,sizeof(head),"S\t%s\t%u\t",id,cursor+1U);
        if (pc_calls_prefix(tail,head)) {
            /* Until the identity is complete, a nonzero cursor cannot prove
             * that an older committed row was not damaged. */
            snprintf(id,sizeof(id),"S\tt%uc%u\t",cursor+1U,index);
            if (cursor==0U || strlen(tail)>=strlen(id)) return 1;
            continue;
        }
        n=strlen(head); if (strncmp(tail,head,n)!=0) continue;
        rest=tail+n; tab=strchr(rest,'\t');
        if (tab==NULL) {
            for (cls=PC_EFFECT_READ_ONLY; cls<=PC_EFFECT_EXTERNAL; cls++) if (pc_calls_prefix(rest,pc_class_name((pc_effect_class)cls))) return 1;
            continue;
        }
        for (cls=PC_EFFECT_READ_ONLY; cls<=PC_EFFECT_EXTERNAL; cls++)
            if ((size_t)(tab-rest)==strlen(pc_class_name((pc_effect_class)cls)) && strncmp(rest,pc_class_name((pc_effect_class)cls),(size_t)(tab-rest))==0) break;
        if (cls>PC_EFFECT_EXTERNAL) continue;
        rest=tab+1; tab=strchr(rest,'\t');
        if (tab==NULL) return strlen(rest)<PC_COND_ID_MAX;
        if (tab==rest || (size_t)(tab-rest)>=PC_COND_ID_MAX) continue;
        rest=tab+1; tab=strchr(rest,'\t');
        if (tab==NULL) return strlen(rest)<PC_COND_FP_MAX;
        if (tab==rest || (size_t)(tab-rest)>=PC_COND_FP_MAX) continue;
        /* Optional proof is legal only for the two existing proof-bearing tools. */
        { const char *tool=strchr(tail,'\t'); const char *start;
          tool=(tool ? strchr(tool+1,'\t') : NULL); tool=(tool ? strchr(tool+1,'\t') : NULL);
          start=(tool ? strchr(tool+1,'\t') : NULL);
          if (start!=NULL) { start++; if ((size_t)(strchr(start,'\t')-start)==9U && strncmp(start,"run_tests",9U)==0 && pc_calls_prefix(tab+1,"TEST_PROOF_V1")) return 1;
              if ((size_t)(strchr(start,'\t')-start)==11U && strncmp(start,"run_command",11U)==0 && pc_calls_prefix(tab+1,"COMMAND_PROOF_V1")) return 1; }
        }
    }
    return 0;
}

static pc_cond_io pc_calls_reconcile_header_impl(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context, int pin)
{
    char path[PC_COND_TEXT_MAX], tail[PC_COND_ID_MAX * 2 + PC_COND_FP_MAX + 64];
    struct stat st, original, current, after; pc_cond_io io; pc_slot *slots=NULL; size_t count=0U; int torn=0, fd, flags=O_RDONLY;
    unsigned int cursor, again; off_t boundary=0; FILE *file=NULL;
    if (fence == NULL || !fence(context)) return PC_IO_WRITE_FAILED;
    io=pc_calls_journal_path(owner,state_root,path,sizeof(path)); if(io != PC_IO_OK) return io;
    if (lstat(path,&st)!=0) return (errno==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE);
    if (!S_ISREG(st.st_mode) || fstat(pin,&current)!=0 || current.st_dev!=st.st_dev || current.st_ino!=st.st_ino) return PC_IO_UNREADABLE;
    if (st.st_nlink!=1) {
        io=pc_calls_reconcile_header_link(path,owner->investigation_id,fence,context,pin);
        if (io != PC_IO_OK) return io;
    }
    io=pc_calls_load(path,owner->investigation_id,&slots,&count,&st,&torn);
    free(slots);
    slots=NULL;
    if ((io==PC_IO_OK || (io==PC_IO_INCOMPLETE && torn)) && (fstat(pin,&current)!=0 || !pc_calls_same_file(&current,&st))) return PC_IO_UNREADABLE;
    if (io==PC_IO_INCOMPLETE && torn) {
        original=st;
        if (!fence(context) || !pc_calls_recovery_cursor(state_root,&cursor) || !fence(context)) return PC_IO_UNREADABLE;
        io=pc_calls_load_internal(path,owner->investigation_id,&slots,&count,&st,&torn,&file,&boundary,tail,sizeof(tail),NULL);
        if (io!=PC_IO_INCOMPLETE || file==NULL) { free(slots); return (io==PC_IO_OK ? PC_IO_UNREADABLE : io); }
        if (!pc_calls_same_file(&original,&st) || !pc_calls_torn_next(tail,slots,count,cursor) || boundary<=0 || boundary>=st.st_size ||
            !fence(context) || !pc_calls_recovery_cursor(state_root,&again) || again!=cursor ||
            fstat(fileno(file),&current)!=0 || !pc_calls_same_file(&st,&current) ||
            lstat(path,&current)!=0 || !pc_calls_same_file(&st,&current)) {
            free(slots); fclose(file); return PC_IO_INCOMPLETE;
        }
        free(slots); slots=NULL;
        if (!fence(context) || ftruncate(fileno(file),boundary)!=0 || pc_calls_flush(fileno(file))!=0 ||
            !fence(context) || !pc_calls_recovery_cursor(state_root,&again) || again!=cursor ||
            fstat(fileno(file),&after)!=0 || lstat(path,&current)!=0 || !pc_calls_same_file(&after,&current) ||
            after.st_dev!=st.st_dev || after.st_ino!=st.st_ino || after.st_size!=boundary) { fclose(file); return PC_IO_WRITE_FAILED; }
        if (fclose(file)!=0) return PC_IO_WRITE_FAILED;
        io=pc_calls_load(path,owner->investigation_id,&slots,&count,&st,&torn); free(slots); slots=NULL;
        if (io==PC_IO_OK && !pc_calls_same_file(&after,&st)) return PC_IO_UNREADABLE;
    }
    if (io != PC_IO_OK || torn) return io;
    /* A prior interrupted truncation may have reached disk without its sync.
     * Confirm the exact current inode before the recovery gate can succeed. */
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    if (!fence(context) || (fd=open(path,flags))<0) return PC_IO_UNREADABLE;
    if (fstat(fd,&current)!=0 || !pc_calls_same_file(&st,&current) || lstat(path,&current)!=0 ||
        !pc_calls_same_file(&st,&current) || pc_calls_flush(fd)!=0 || !fence(context) ||
        fstat(fd,&after)!=0 || lstat(path,&current)!=0 || !pc_calls_same_file(&after,&current) ||
        !pc_calls_same_file(&st,&after)) { close(fd); return PC_IO_WRITE_FAILED; }
    return (close(fd)==0 ? PC_IO_OK : PC_IO_WRITE_FAILED);
}

pc_cond_io pc_calls_reconcile_header_fenced(const pc_cond_record *owner, const char *root, pc_calls_fence_fn fence, void *context)
{
    int fd; pc_cond_io io; char path[PC_COND_TEXT_MAX];
    if (fence==NULL || !fence(context)) return PC_IO_WRITE_FAILED;
    io=pc_calls_journal_path(owner,root,path,sizeof(path)); if (io!=PC_IO_OK) return io;
    fd=pc_calls_pin(owner,root); if (fd<0) return errno==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE;
    io=pc_calls_reconcile_header_impl(owner,root,fence,context,fd); close(fd); return io;
}

/* A complete visible terminal append can have returned failure after writing.
 * Before recovery relies on it, validate, flush and recheck the same inode. */
static pc_cond_io pc_calls_reconfirm_impl(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure, int pin)
{
    char path[PC_COND_TEXT_MAX]; pc_slot *slots=NULL; size_t count=0U; int torn=0,fd,flags=O_RDWR; struct stat identity,opened,current,after; pc_cond_io io;
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    if (fence==NULL || !fence(context)) return pc_calls_failure_at(failure,"reconfirm_fence_before",0,-1);
    io=pc_calls_journal_path(owner,state_root,path,sizeof(path));
    if (io!=PC_IO_OK) { if (failure!=NULL) failure->stage="reconfirm_path"; return io; }
    io=pc_calls_load_ex(path,owner->investigation_id,&slots,&count,&identity,&torn,failure); free(slots);
    if (io!=PC_IO_OK || torn) { pc_calls_load_failure(failure,"reconfirm_load",0); return io!=PC_IO_OK ? io : PC_IO_MALFORMED; }
    if (fstat(pin,&opened)!=0) return pc_calls_failure_at(failure,"reconfirm_pin_fstat",errno,-1);
    if (!pc_calls_same_file(&identity,&opened)) return pc_calls_identity_failure(failure,"reconfirm_pin_identity",-1,&identity,&opened);
#ifdef O_NOFOLLOW
    flags|=O_NOFOLLOW;
#endif
    fd=open(path,flags);
    if (fd<0) return pc_calls_failure_at(failure,"reconfirm_open",errno,-1);
    if (fstat(fd,&opened)!=0) return pc_calls_failure_at(failure,"reconfirm_fstat_before",errno,fd);
    if (!pc_calls_same_file(&identity,&opened)) return pc_calls_failure_at(failure,"reconfirm_identity_before",0,fd);
    if (!fence(context)) return pc_calls_failure_at(failure,"reconfirm_fence_open",0,fd);
    if (pc_calls_flush(fd)!=0) return pc_calls_failure_at(failure,"reconfirm_flush",errno,fd);
    if (!fence(context)) return pc_calls_failure_at(failure,"reconfirm_fence_after",0,fd);
    if (fstat(fd,&after)!=0) return pc_calls_failure_at(failure,"reconfirm_fstat_after",errno,fd);
    if (lstat(path,&current)!=0) return pc_calls_failure_at(failure,"reconfirm_lstat_after",errno,fd);
    if (!pc_calls_same_file(&identity,&after) || !pc_calls_same_file(&after,&current)) return pc_calls_failure_at(failure,"reconfirm_identity_after",0,fd);
    if (close(fd)!=0) return pc_calls_failure_at(failure,"reconfirm_close",errno,-1);
    return PC_IO_OK;
}

static pc_cond_io pc_calls_initialize_impl(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context)
{
    char path[PC_COND_TEXT_MAX];
    char header[PC_COND_ID_MAX + 8];
    pc_slot *slots = NULL;
    size_t count = 0;
    int torn = 0;
    pc_cond_io io = pc_calls_journal_path(owner, state_root, path, sizeof(path));
    if (fence != NULL && !fence(context)) return PC_IO_WRITE_FAILED;
    if (io != PC_IO_OK) return io;
    io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, &torn);
    if (io == PC_IO_UNREADABLE && fence != NULL && pc_calls_reconcile_header_link(path, owner->investigation_id, fence, context, -1) == PC_IO_OK)
        io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, &torn);
    if (io == PC_IO_OK) { free(slots); return (torn ? PC_IO_MALFORMED : PC_IO_OK); }
    if (io != PC_IO_MISSING) return io;
    sprintf(header, "I\t%s\n", owner->investigation_id);
    return (fence != NULL ? pc_publish_header_fenced(path, header, fence, context) : pc_append_line(path, header, NULL, NULL, NULL, NULL, NULL));
}
#ifdef PC_CONDUCTOR_TESTING
pc_cond_io pc_calls_initialize(const pc_cond_record *owner, const char *state_root) { return pc_calls_initialize_impl(owner, state_root, NULL, NULL); }
#endif
pc_cond_io pc_calls_initialize_fenced(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context)
{ return (fence != NULL ? pc_calls_initialize_impl(owner, state_root, fence, context) : PC_IO_WRITE_FAILED); }

pc_cond_io pc_calls_reconfirm_fenced(const pc_cond_record *owner, const char *root, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure)
{
    int fd; pc_cond_io io; char path[PC_COND_TEXT_MAX];
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    if (fence==NULL || !fence(context)) return pc_calls_failure_at(failure,"reconfirm_fence_before",0,-1);
    io=pc_calls_journal_path(owner,root,path,sizeof(path)); if (io!=PC_IO_OK) { if (failure!=NULL) failure->stage="reconfirm_path"; return io; }
    fd=pc_calls_pin(owner,root); if (fd<0) { int saved=errno; pc_calls_failure_at(failure,"reconfirm_pin",saved,-1); return saved==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE; }
    io=pc_calls_reconfirm_impl(owner,root,fence,context,failure,fd); close(fd); return io;
}

/* The owner header is written and flushed before the first STARTED entry.  The same owner is checked on every
 * subsequent read.  This prevents a journal for investigation B being used as proof in investigation A. */
static pc_cond_io pc_calls_started_impl(const pc_cond_record *owner, const char *state_root, const char *call_id,
                            unsigned int turn, pc_effect_class cls, const char *tool, const char *args_sha256, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure, int pin)
{
    char path[PC_COND_TEXT_MAX];
    char line[PC_COND_ID_MAX * 2 + PC_COND_FP_MAX + 64];
    pc_slot *slots = NULL;
    size_t count = 0, i;
    pc_cond_io io; struct stat identity; const struct stat *expected = &identity; int torn = 0;
    const char *cn = pc_class_name(cls);
    if (fence != NULL && !fence(context)) return pc_calls_failure_at(failure,"standalone_fence",0,-1);
    if (pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK || cn == NULL ||
        !pc_field_ok(call_id, PC_COND_ID_MAX) || !pc_field_ok(tool, PC_COND_ID_MAX) ||
        !pc_field_ok(args_sha256, PC_COND_FP_MAX)) return pc_calls_failure_at(failure,"standalone_arguments",0,-1);
    io = pc_calls_load_ex(path, owner->investigation_id, &slots, &count, &identity, &torn, failure);
    if (io == PC_IO_MISSING) {
        expected = NULL;
        /* A live fenced owner initialized this journal at lineage creation. A missing
         * journal now is lost state, never permission to recreate an empty history. */
        if (fence != NULL) return PC_IO_MISSING;
        if (pc_calls_initialize_impl(owner, state_root, NULL, NULL) != PC_IO_OK) return PC_IO_WRITE_FAILED;
    } else if (io != PC_IO_OK) return io;
    if (torn) { free(slots); if (failure!=NULL) failure->stage="standalone_torn"; return PC_IO_MALFORMED; }
    if (pin>=0) { struct stat held; if (fstat(pin,&held)!=0) { int saved=errno; free(slots); return pc_calls_failure_at(failure,"standalone_pin_fstat",saved,-1); } if (!pc_calls_same_file(&identity,&held)) { free(slots); return pc_calls_identity_failure(failure,"standalone_pin_identity",-1,&identity,&held); } }
    for (i = 0; i < count; i++) {
        if (strcmp(slots[i].e.call_id, call_id) == 0) { free(slots); if (failure!=NULL) failure->stage="standalone_call_state"; return PC_IO_MALFORMED; }
    }
    free(slots);
    sprintf(line, "S\t%s\t%u\t%s\t%s\t%s%s\n", call_id, turn, cn, tool, args_sha256,
            strcmp(tool,"run_tests")==0 ? "\tTEST_PROOF_V1" : (strcmp(tool,"run_command")==0 ? "\tCOMMAND_PROOF_V1" : ""));
    return pc_append_line(path, line, fence, context, expected, NULL, failure);
}
#ifdef PC_CONDUCTOR_TESTING
pc_cond_io pc_calls_started(const pc_cond_record *owner, const char *state_root, const char *call_id, unsigned int turn, pc_effect_class cls, const char *tool, const char *args_sha256)
{ return pc_calls_started_impl(owner, state_root, call_id, turn, cls, tool, args_sha256, NULL, NULL, NULL, -1); }
#endif
pc_cond_io pc_calls_started_fenced(const pc_cond_record *owner, const char *state_root, const char *call_id, unsigned int turn, pc_effect_class cls, const char *tool, const char *args_sha256, pc_calls_fence_fn fence, void *context)
{ return pc_calls_started_fenced_ex(owner,state_root,call_id,turn,cls,tool,args_sha256,fence,context,NULL); }
pc_cond_io pc_calls_started_fenced_ex(const pc_cond_record *owner, const char *root, const char *call_id, unsigned int turn, pc_effect_class cls, const char *tool, const char *hash, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure)
{
    int fd; pc_cond_io io; char path[PC_COND_TEXT_MAX];
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    if (fence==NULL || !fence(context)) return pc_calls_failure_at(failure,"standalone_fence",0,-1);
    if (pc_calls_journal_path(owner,root,path,sizeof(path))!=PC_IO_OK) return pc_calls_failure_at(failure,"standalone_arguments",0,-1);
    fd=pc_calls_pin(owner,root); if (fd<0) { int saved=errno; pc_calls_failure_at(failure,"standalone_pin",saved,-1); return saved==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE; }
    io=pc_calls_started_impl(owner,root,call_id,turn,cls,tool,hash,fence,context,failure,fd); close(fd);
    if (io!=PC_IO_OK && failure!=NULL && failure->stage==NULL) failure->stage="standalone_validation_or_load";
    return io;
}

static pc_cond_io pc_calls_finished_impl(const pc_cond_record *owner, const char *state_root, const char *call_id,
                             int ok, const pc_call_facts *verified_facts, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure, int pin)
{
    pc_progress progress;
    char path[PC_COND_TEXT_MAX];
    char line[PC_COND_ID_MAX + 16];
    pc_slot *slots = NULL;
    size_t count = 0, i;
    pc_cond_io io; struct stat identity; int torn = 0;
    if (fence != NULL && !fence(context)) return pc_calls_failure_at(failure,"standalone_fence",0,-1);
    if (verified_facts == NULL || verified_facts->ok != (ok ? 1 : 0) ||
        verified_facts->cls < PC_TOOL_OBSERVATION || verified_facts->cls > PC_TOOL_INFORMATIONAL ||
        (verified_facts->valid != 0 && verified_facts->valid != 1) ||
        (verified_facts->distinct != 0 && verified_facts->distinct != 1) ||
        (verified_facts->outcome_established != 0 && verified_facts->outcome_established != 1) ||
        (verified_facts->tactical_advanced != 0 && verified_facts->tactical_advanced != 1) ||
        pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK ||
        !pc_field_ok(call_id, PC_COND_ID_MAX)) return pc_calls_failure_at(failure,"standalone_arguments",0,-1);
    progress = pc_progress_for_call(verified_facts);
    io = pc_calls_load_ex(path, owner->investigation_id, &slots, &count, &identity, &torn, failure);
    if (io != PC_IO_OK) { pc_calls_load_failure(failure,"standalone_load",0); return io; }
    if (torn) { free(slots); if (failure!=NULL) failure->stage="standalone_torn"; return PC_IO_MALFORMED; }
    if (pin>=0) { struct stat held; if (fstat(pin,&held)!=0) { int saved=errno; free(slots); return pc_calls_failure_at(failure,"standalone_pin_fstat",saved,-1); } if (!pc_calls_same_file(&identity,&held)) { free(slots); return pc_calls_identity_failure(failure,"standalone_pin_identity",-1,&identity,&held); } }
    for (i = 0; i < count; i++) if (strcmp(slots[i].e.call_id, call_id) == 0) break;
    if (i == count || slots[i].finished) { free(slots); if (failure!=NULL) failure->stage="standalone_call_state"; return PC_IO_MALFORMED; }
    free(slots);
    sprintf(line, "%c\t%s\t%d\n", ok ? 'D' : 'F', call_id, (int)progress);
    return pc_append_line(path, line, fence, context, &identity, NULL, failure);
}
#ifdef PC_CONDUCTOR_TESTING
pc_cond_io pc_calls_finished(const pc_cond_record *owner, const char *state_root, const char *call_id, int ok, const pc_call_facts *verified_facts)
{ return pc_calls_finished_impl(owner, state_root, call_id, ok, verified_facts, NULL, NULL, NULL, -1); }
#endif
pc_cond_io pc_calls_finished_fenced(const pc_cond_record *owner, const char *state_root, const char *call_id, int ok, const pc_call_facts *verified_facts, pc_calls_fence_fn fence, void *context)
{ return pc_calls_finished_fenced_ex(owner,state_root,call_id,ok,verified_facts,fence,context,NULL); }

pc_cond_io pc_calls_finished_fenced_ex(const pc_cond_record *owner, const char *state_root, const char *call_id, int ok, const pc_call_facts *facts, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure)
{
    pc_cond_io io; int fd; char path[PC_COND_TEXT_MAX];
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    if (fence==NULL) return pc_calls_failure_at(failure,"standalone_fence_missing",0,-1);
    if (!fence(context)) return pc_calls_failure_at(failure,"standalone_fence",0,-1);
    if (pc_calls_journal_path(owner,state_root,path,sizeof(path))!=PC_IO_OK) return pc_calls_failure_at(failure,"standalone_arguments",0,-1);
    fd=pc_calls_pin(owner,state_root); if (fd<0) { int saved=errno; pc_calls_failure_at(failure,"standalone_pin",saved,-1); return saved==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE; }
    errno=0; io=pc_calls_finished_impl(owner,state_root,call_id,ok,facts,fence,context,failure,fd); close(fd);
    if (io!=PC_IO_OK && failure!=NULL && failure->stage==NULL) { failure->stage="standalone_validation_or_load"; failure->error_number=errno; }
    return io;
}

/* A disposable per-run cache of a once-validated journal. The lineage owner remains the
 * only cursor authority; every append rechecks the epoch and file identity. */
struct pc_calls_session {
    char path[PC_COND_TEXT_MAX];
    struct stat identity;
    int journal_fd;
    pc_calls_fence_fn fence; void *fence_context;
    pc_calls_cursor_fn cursor; void *cursor_context;
    unsigned int committed_turn;
    unsigned char slots[32]; /* 0 absent, 1 started, 2 finished */
    int poisoned;
    char failure_detail[768];
};

static void pc_calls_session_poison(pc_calls_session *session)
{ if (session!=NULL) { session->poisoned=1; if (session->journal_fd>=0) { close(session->journal_fd); session->journal_fd=-1; } } }

static int pc_calls_session_current_ex(pc_calls_session *session, pc_calls_failure *failure)
{
    struct stat current; unsigned int turn=0U; const char *stage=NULL; int saved=0;
    if (session==NULL || session->poisoned) stage="session_unavailable";
    else if (!session->fence(session->fence_context)) stage="session_fence";
    else if (!session->cursor(session->cursor_context,&turn)) stage="session_cursor_read";
    else if (turn!=session->committed_turn) stage="session_cursor_changed";
    else if (lstat(session->path,&current)!=0) { stage="session_lstat"; saved=errno; }
    else if (!pc_calls_same_file(&session->identity,&current)) {
        stage="session_identity";
        pc_calls_identity_detail(session->failure_detail,sizeof(session->failure_detail),&session->identity,&current);
        if (failure!=NULL) pc_calls_identity_detail(failure->identity,sizeof(failure->identity),&session->identity,&current);
    }
    if (stage!=NULL) { pc_calls_session_poison(session); pc_calls_failure_at(failure,stage,saved,-1); return 0; }
    return 1;
}
static int pc_calls_session_current(pc_calls_session *session) { return pc_calls_session_current_ex(session,NULL); }
static pc_cond_io pc_calls_session_append(pc_calls_session *session, const char *line, pc_calls_failure *failure)
{
    struct stat published, current; pc_cond_io io; unsigned int turn=0U; const char *stage=NULL; int saved=0;
    io=pc_append_line(session->path,line,session->fence,session->fence_context,&session->identity,&published,failure);
    if (io!=PC_IO_OK) { if (failure!=NULL && failure->identity[0]!='\0') snprintf(session->failure_detail,sizeof(session->failure_detail),"%s",failure->identity); pc_calls_session_poison(session); return io; }
    if (lstat(session->path,&current)!=0) { stage="session_post_lstat"; saved=errno; }
    else if (!pc_calls_same_file(&published,&current)) { stage="session_post_identity"; pc_calls_identity_detail(session->failure_detail,sizeof(session->failure_detail),&published,&current); if (failure!=NULL) pc_calls_identity_detail(failure->identity,sizeof(failure->identity),&published,&current); }
    else if (!session->fence(session->fence_context)) stage="session_post_fence";
    else if (!session->cursor(session->cursor_context,&turn)) stage="session_post_cursor_read";
    else if (turn!=session->committed_turn) stage="session_post_cursor_changed";
    if (stage!=NULL) { pc_calls_session_poison(session); return pc_calls_failure_at(failure,stage,saved,-1); }
    session->identity=current; return PC_IO_OK;
}
pc_cond_io pc_calls_session_open(const pc_cond_record *owner, const char *state_root, unsigned int committed_turn,
                                 pc_calls_fence_fn fence, void *fence_context, pc_calls_cursor_fn cursor, void *cursor_context, pc_calls_session **out)
{
    char path[PC_COND_TEXT_MAX]; pc_slot *slots=NULL; size_t count=0U,i; struct stat identity, held; unsigned int actual=0U; int torn=0, fd; pc_cond_io io; pc_calls_session *session;
    if (out==NULL) return PC_IO_WRITE_FAILED;
    *out=NULL;
    if (fence==NULL || cursor==NULL || !fence(fence_context) || !cursor(cursor_context,&actual) || actual!=committed_turn || committed_turn==0xffffffffU ||
        pc_calls_journal_path(owner,state_root,path,sizeof(path))!=PC_IO_OK) return PC_IO_WRITE_FAILED;
    fd=pc_calls_pin(owner,state_root);
    if (fd<0) return errno==ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE;
    io=pc_calls_load(path,owner->investigation_id,&slots,&count,&identity,&torn);
    if (io != PC_IO_OK) { free(slots); close(fd); return io; }
    if (fstat(fd,&held)!=0 || !pc_calls_same_file(&held,&identity)) { free(slots); close(fd); return PC_IO_UNREADABLE; }
    for (i=0U;i<count;i++) {
        if (!slots[i].finished || slots[i].e.turn>committed_turn) { free(slots); close(fd); return PC_IO_INCOMPLETE; }
    }
    free(slots);
    session=(pc_calls_session *)calloc(1U,sizeof(*session)); if(session==NULL) { close(fd); return PC_IO_WRITE_FAILED; }
    session->journal_fd=fd;
    strcpy(session->path,path); session->identity=identity; session->fence=fence; session->fence_context=fence_context;
    session->cursor=cursor; session->cursor_context=cursor_context; session->committed_turn=committed_turn;
    if (!pc_calls_session_current(session)) { free(session); return PC_IO_WRITE_FAILED; }
    *out=session; return PC_IO_OK;
}
pc_cond_io pc_calls_session_started_ex(pc_calls_session *session,unsigned int turn,unsigned int index,pc_effect_class cls,const char *tool,const char *args_sha256,pc_calls_failure *failure)
{
    char line[PC_COND_ID_MAX * 2 + PC_COND_FP_MAX + 64], call_id[PC_COND_ID_MAX]; const char *class_name=pc_class_name(cls); pc_cond_io io;
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    if (!pc_calls_session_current_ex(session,failure)) return PC_IO_WRITE_FAILED;
    if (session->committed_turn==0xffffffffU || turn!=session->committed_turn+1U || index>=32U || session->slots[index]!=0 || class_name==NULL ||
        !pc_field_ok(tool,PC_COND_ID_MAX) || !pc_field_ok(args_sha256,PC_COND_FP_MAX)) return pc_calls_failure_at(failure,"session_arguments_or_call_state",0,-1);
    snprintf(call_id,sizeof(call_id),"t%uc%u",turn,index);
    snprintf(line,sizeof(line),"S\t%s\t%u\t%s\t%s\t%s%s\n",call_id,turn,class_name,tool,args_sha256,
             strcmp(tool,"run_tests")==0 ? "\tTEST_PROOF_V1" : (strcmp(tool,"run_command")==0 ? "\tCOMMAND_PROOF_V1" : ""));
    io=pc_calls_session_append(session,line,failure); if(io==PC_IO_OK) session->slots[index]=1; return io;
}
pc_cond_io pc_calls_session_started(pc_calls_session *session,unsigned int turn,unsigned int index,pc_effect_class cls,const char *tool,const char *args_sha256)
{ return pc_calls_session_started_ex(session,turn,index,cls,tool,args_sha256,NULL); }
const char *pc_calls_session_failure_detail(const pc_calls_session *session) { return session!=NULL ? session->failure_detail : ""; }
pc_cond_io pc_calls_session_finished_ex(pc_calls_session *session,unsigned int index,int ok,const pc_call_facts *facts,pc_calls_failure *failure)
{
    if (failure!=NULL) { failure->stage=NULL; failure->error_number=0; failure->identity[0]='\0'; }
    char line[PC_COND_ID_MAX + 16]; pc_progress progress; pc_cond_io io;
    if (!pc_calls_session_current_ex(session,failure)) return PC_IO_WRITE_FAILED;
    if (index>=32U || session->slots[index]!=1 || facts==NULL || facts->ok!=(ok ? 1 : 0) ||
        facts->cls<PC_TOOL_OBSERVATION || facts->cls>PC_TOOL_INFORMATIONAL || (facts->valid!=0 && facts->valid!=1) ||
        (facts->distinct!=0 && facts->distinct!=1) || (facts->outcome_established!=0 && facts->outcome_established!=1) ||
        (facts->tactical_advanced!=0 && facts->tactical_advanced!=1)) return pc_calls_failure_at(failure,"session_arguments_or_call_state",0,-1);
    progress=pc_progress_for_call(facts);
    snprintf(line,sizeof(line),"%c\tt%uc%u\t%d\n",ok ? 'D' : 'F',session->committed_turn+1U,index,(int)progress);
    io=pc_calls_session_append(session,line,failure); if(io==PC_IO_OK) session->slots[index]=2;
    if (io!=PC_IO_OK && failure!=NULL && failure->stage==NULL) { failure->stage="session_post_append_validation"; failure->error_number=errno; }
    return io;
}
pc_cond_io pc_calls_session_finished(pc_calls_session *session,unsigned int index,int ok,const pc_call_facts *facts)
{ return pc_calls_session_finished_ex(session,index,ok,facts,NULL); }
pc_cond_io pc_calls_session_advance(pc_calls_session *session,unsigned int committed_turn)
{
    unsigned int actual=0U,i; struct stat current;
    if (session==NULL || session->poisoned || session->committed_turn==0xffffffffU || committed_turn!=session->committed_turn+1U) return PC_IO_WRITE_FAILED;
    if (!session->fence(session->fence_context) || !session->cursor(session->cursor_context,&actual) || actual!=committed_turn ||
        lstat(session->path,&current)!=0 || !pc_calls_same_file(&session->identity,&current)) { pc_calls_session_poison(session); return PC_IO_WRITE_FAILED; }
    for(i=0U;i<32U;i++) if(session->slots[i]==1) return PC_IO_INCOMPLETE;
    session->committed_turn=committed_turn; memset(session->slots,0,sizeof(session->slots)); return PC_IO_OK;
}
void pc_calls_session_close(pc_calls_session *session) { if (session!=NULL) { if (session->journal_fd>=0) close(session->journal_fd); free(session); } }

pc_cond_io pc_calls_open_after_crash(const pc_cond_record *owner, const char *state_root,
                                      pc_call_entry *out, size_t cap, size_t *n, size_t *total)
{
    pc_slot *slots = NULL;
    size_t count = 0, i;
    pc_cond_io io;
    char path[PC_COND_TEXT_MAX];
    if (n == NULL || total == NULL ||
        pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK) return PC_IO_MALFORMED;
    *n = 0;
    *total = 0;
    io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, NULL);
    if (io != PC_IO_OK) return io;
    for (i = 0; i < count; i++) {
        if (slots[i].finished) continue;
        if (*n < cap && out != NULL) {
            out[*n] = slots[i].e;
            out[*n].outcome = pc_open_outcome(slots[i].e.cls);
            (*n)++;
        }
        (*total)++;
    }
    free(slots);
    return PC_IO_OK;
}

pc_cond_io pc_calls_after_committed_turn(const pc_cond_record *owner, const char *state_root,
                                         unsigned int committed_turn, size_t *count_out)
{
    pc_slot *slots = NULL;
    size_t count = 0U, i, later = 0U;
    char path[PC_COND_TEXT_MAX];
    pc_cond_io io;
    if (count_out == NULL ||
        pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK)
        return PC_IO_MALFORMED;
    *count_out = 0U;
    io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, NULL);
    if (io != PC_IO_OK) return io;
    for (i = 0U; i < count; i++)
        if (slots[i].e.turn > committed_turn) later++;
    free(slots);
    *count_out = later;
    return PC_IO_OK;
}

static void pc_calls_fact_from_slot(const pc_slot *slot, pc_call_fact *fact)
{
    memset(fact, 0, sizeof(*fact));
    fact->state = (slot->finished ? slot->e.outcome : pc_open_outcome(slot->e.cls));
    fact->progress = (slot->finished ? slot->progress : PC_PROGRESS_NONE);
    fact->turn = slot->e.turn;
    fact->cls = slot->e.cls;
    fact->test_proof_required = slot->test_proof_required;
    strcpy(fact->tool, slot->e.tool);
    strcpy(fact->args_sha256, slot->args_sha256);
}

pc_cond_io pc_calls_copy_tool_facts(const pc_cond_record *owner, const char *state_root,
                                   const char *tool, pc_call_fact_record **records, size_t *out_count)
{
    pc_slot *slots = NULL;
    pc_call_fact_record *result = NULL;
    size_t count = 0U, matching = 0U, i, n = 0U;
    pc_cond_io io;
    char path[PC_COND_TEXT_MAX];
    if (records == NULL || out_count == NULL) return PC_IO_MALFORMED;
    *records = NULL; *out_count = 0U;
    if (!pc_field_ok(tool, PC_COND_ID_MAX) ||
        pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK) return PC_IO_MALFORMED;
    io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, NULL);
    if (io != PC_IO_OK) return io;
    for (i = 0U; i < count; i++) if (strcmp(slots[i].e.tool, tool) == 0) matching++;
    if (matching > (size_t)-1 / sizeof(*result)) { free(slots); return PC_IO_UNREADABLE; }
    if (matching != 0U) {
        result = (pc_call_fact_record *)calloc(matching, sizeof(*result));
        if (result == NULL) { free(slots); return PC_IO_UNREADABLE; }
    }
    for (i = 0U; i < count; i++) {
        if (strcmp(slots[i].e.tool, tool) != 0) continue;
        strcpy(result[n].call_id, slots[i].e.call_id);
        pc_calls_fact_from_slot(&slots[i], &result[n].fact);
        n++;
    }
    free(slots);
    *records = result; *out_count = matching;
    return PC_IO_OK;
}

pc_cond_io pc_calls_call_fact(const pc_cond_record *owner, const char *state_root,
                               const char *call_id, pc_call_fact *fact)
{
    pc_slot *slots = NULL;
    size_t count = 0, i;
    pc_cond_io io;
    char path[PC_COND_TEXT_MAX];
    if (fact == NULL || !pc_field_ok(call_id, PC_COND_ID_MAX) ||
        pc_calls_journal_path(owner, state_root, path, sizeof(path)) != PC_IO_OK) return PC_IO_MALFORMED;
    memset(fact, 0, sizeof(*fact));
    fact->state = PC_CALL_NOT_STARTED;
    io = pc_calls_load(path, owner->investigation_id, &slots, &count, NULL, NULL);
    if (io != PC_IO_OK) return io;
    for (i = 0; i < count; i++) {
        if (strcmp(slots[i].e.call_id, call_id) != 0) continue;
        pc_calls_fact_from_slot(&slots[i], fact);
        break;
    }
    free(slots);
    return PC_IO_OK;
}
