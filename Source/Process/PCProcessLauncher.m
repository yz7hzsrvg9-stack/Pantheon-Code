#import "PCProcessLauncher.h"
#import "../Tools/PCRefusalDeclaration.h"
#include <signal.h>
#include <pthread.h>
#import "PCProcessSpawn.h"
#include "../Stage16/PCLineageCore.h"
#include "../Stage16/PCIdentity.h"
#include "../Stage16/PCMutationJournal.h"
#include "../Changes/PCDurableFile.h"
#include "../Stage16/PCFaultPoint.h"   /* Rev6 V1: Debug-only named fault points ((void)0 / 0 in Release) */
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <mach/mach_time.h>   /* instrumentation: PIPE_GRACE timing (monotonic) */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#include <sys/proc.h>
#endif

/* Rev6 CE (A5): the registry of owner-scoped Binary Lab runs (see the header).  A static mutex: no lazily created lock object. */
static pthread_mutex_t PCBLActiveRunsLock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableArray *PCBLStoppedOwners = nil;
static NSMutableArray *PCBLActiveRuns = nil;   /* entries: [NSValue owner, PCProcessLauncher] */
static NSString *const PCBLProcessOwnerKey = @"PCBinaryLabProcessOwner";

const void *PCProcessSetOwnerForCurrentThread(const void *owner)
{
    NSMutableDictionary *td = [[NSThread currentThread] threadDictionary];
    NSValue *previous = [[[td objectForKey:PCBLProcessOwnerKey] retain] autorelease];
    if (owner != 0) [td setObject:[NSValue valueWithPointer:owner] forKey:PCBLProcessOwnerKey];
    else [td removeObjectForKey:PCBLProcessOwnerKey];
    return (previous != nil ? [previous pointerValue] : 0);
}

NSArray *PCProcessRegisterOwnedLauncher(PCProcessLauncher *launcher)
{
    NSValue *owner = [[[NSThread currentThread] threadDictionary] objectForKey:PCBLProcessOwnerKey];
    NSArray *entry;
    BOOL stopped = NO; NSUInteger i;
    if (owner == nil || launcher == nil) return nil;
    entry = [NSArray arrayWithObjects:owner, launcher, nil];
    pthread_mutex_lock(&PCBLActiveRunsLock);
    if (PCBLActiveRuns == nil) PCBLActiveRuns = [[NSMutableArray alloc] init];
    [PCBLActiveRuns addObject:entry];
    for (i=0U; i<[PCBLStoppedOwners count]; i++)
        if ([[PCBLStoppedOwners objectAtIndex:i] pointerValue] == [owner pointerValue]) { stopped=YES; break; }
    pthread_mutex_unlock(&PCBLActiveRunsLock);
    if (stopped) [launcher cancel];
    return entry;
}

void PCProcessUnregisterOwnedLauncher(NSArray *entry)
{
    if (entry == nil) return;
    pthread_mutex_lock(&PCBLActiveRunsLock);
    [PCBLActiveRuns removeObjectIdenticalTo:entry];
    pthread_mutex_unlock(&PCBLActiveRunsLock);
}

void PCProcessCancelForOwner(const void *owner)
{
    NSAutoreleasePool *pool;
    NSMutableArray *targets;
    NSUInteger i, n;
    if (owner == 0) return;
    pool = [[NSAutoreleasePool alloc] init];
    targets = [NSMutableArray array];
    pthread_mutex_lock(&PCBLActiveRunsLock);
    if (PCBLStoppedOwners == nil) PCBLStoppedOwners = [[NSMutableArray alloc] init];
    for (i=0U; i<[PCBLStoppedOwners count]; i++)
        if ([[PCBLStoppedOwners objectAtIndex:i] pointerValue] == owner) break;
    if (i == [PCBLStoppedOwners count]) [PCBLStoppedOwners addObject:[NSValue valueWithPointer:owner]];
    n = [PCBLActiveRuns count];
    for (i = 0U; i < n; i++) {
        NSArray *entry = [PCBLActiveRuns objectAtIndex:i];
        if ([[entry objectAtIndex:0] pointerValue] == owner) [targets addObject:[entry objectAtIndex:1]];
    }
    pthread_mutex_unlock(&PCBLActiveRunsLock);
    n = [targets count];   /* cancel outside the lock: cancel signals and may detach the bounded force-kill thread */
    for (i = 0U; i < n; i++) [(PCProcessLauncher *)[targets objectAtIndex:i] cancel];
    [pool drain];
}


void PCProcessClearStoppedOwner(const void *owner)
{
    NSUInteger i;
    if (owner == 0) return;
    pthread_mutex_lock(&PCBLActiveRunsLock);
    for (i=[PCBLStoppedOwners count]; i>0U; i--)
        if ([[PCBLStoppedOwners objectAtIndex:i-1U] pointerValue] == owner) [PCBLStoppedOwners removeObjectAtIndex:i-1U];
    pthread_mutex_unlock(&PCBLActiveRunsLock);
}

NSString *PCProcessIncarnationToken(void)
{
    static NSString *token = nil;
    static pid_t tokenPID = 0;
    NSString *result = nil;
    @synchronized([PCProcessLauncher class]) {
        if (token == nil || tokenPID != getpid()) {
            [token release];
            token = [[NSString alloc] initWithFormat:@"%d:%@", (int)getpid(),
                [[NSProcessInfo processInfo] globallyUniqueString]];
            tokenPID = getpid();
        }
        result = [[token retain] autorelease];
    }
    return result;
}


/* ------------------------------------------------------------------ */
/* D18-09 canonical spawn primitive (declared in PCProcessSpawn.h)      */
/* ------------------------------------------------------------------ */

static void PCSpawnChildRecord(int fd, unsigned char stage, int err)
{
    unsigned char record[5];
    record[0] = stage;
    record[1] = (unsigned char)((err >> 24) & 0xff);
    record[2] = (unsigned char)((err >> 16) & 0xff);
    record[3] = (unsigned char)((err >> 8) & 0xff);
    record[4] = (unsigned char)(err & 0xff);
    if (fd >= 0) {
        size_t offset=0U;
        while (offset<sizeof(record)) {
            ssize_t count=write(fd,record+offset,sizeof(record)-offset);
            if (count>0) { offset+=(size_t)count; continue; }
            if (count<0 && errno==EINTR) continue;
            break;
        }
    }
}

static void PCSpawnChildFail(int fd, unsigned char stage, int exitCode)
{
    PCSpawnChildRecord(fd, stage, errno);
    _exit(exitCode);
}

static int PCSpawnChildStandardFD(int requested, int target, int flags)
{
    int fd = requested;
    if (fd < 0) {
        fd = open("/dev/null", flags);
        if (fd < 0) return -1;
    }
    if (fd != target && dup2(fd, target) < 0) return -1;
    if (requested < 0 && fd != target) close(fd);
    return 0;
}

int PCProcessSpawn(const PCProcessSpawnSpec *spec, PCProcessSpawnHandle *handle)
{
    int statusPipe[2] = {-1, -1};
    int descriptorLimit;
    pid_t pid;

    if (handle == NULL) return 0;
    handle->pid = -1L;
    handle->forkErrno = 0;
    handle->statusFD = -1;
    if (spec == NULL || spec->path == NULL || spec->argv == NULL || spec->envp == NULL)
        return 0;
    if (pipe(statusPipe) != 0) { handle->forkErrno = errno; return 0; }
    if (statusPipe[1] <= STDERR_FILENO) {
        int writer=fcntl(statusPipe[1],F_DUPFD,STDERR_FILENO+1);
        if (writer<0) { handle->forkErrno=errno; close(statusPipe[0]); close(statusPipe[1]); return 0; }
        close(statusPipe[1]); statusPipe[1]=writer;
    }
    if (fcntl(statusPipe[1], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(statusPipe[0], F_SETFD, FD_CLOEXEC) != 0) {
        handle->forkErrno = errno;
        close(statusPipe[0]); close(statusPipe[1]);
        return 0;
    }
    /* computed before fork(): getdtablesize() is not async-signal-safe */
    descriptorLimit = getdtablesize();
    if (descriptorLimit <= 0 || descriptorLimit > 4096) descriptorLimit = 4096;

    pid = fork();
    if (pid == 0) {
        int fd;
        unsigned int k;
        close(statusPipe[0]);
        if (spec->newSession) {
            if (setsid() < 0) PCSpawnChildFail(statusPipe[1], 2, 126);
        } else {
            setpgid(0, 0);
        }
        if (spec->workingDirectory != NULL && chdir(spec->workingDirectory) != 0)
            PCSpawnChildFail(statusPipe[1], 1, 126);
        if (spec->controllingTerminal != NULL) {
            int tty = open(spec->controllingTerminal, O_RDWR);
            if (tty < 0) PCSpawnChildFail(statusPipe[1], 2, 126);
#ifdef TIOCSCTTY
            (void)ioctl(tty, TIOCSCTTY, 0);
#endif
            if (dup2(tty, STDIN_FILENO) < 0 || dup2(tty, STDOUT_FILENO) < 0 ||
                dup2(tty, STDERR_FILENO) < 0)
                PCSpawnChildFail(statusPipe[1], 2, 126);
            if (tty > STDERR_FILENO) close(tty);
        } else {
            if (PCSpawnChildStandardFD(spec->standardInputFD, STDIN_FILENO, O_RDONLY) != 0 ||
                PCSpawnChildStandardFD(spec->standardOutputFD, STDOUT_FILENO, O_WRONLY) != 0 ||
                PCSpawnChildStandardFD(spec->standardErrorFD, STDERR_FILENO, O_WRONLY) != 0)
                PCSpawnChildFail(statusPipe[1], 2, 126);
        }
        for (k = 0U; k < spec->limitCount; k++) {
            struct rlimit limit;
            limit.rlim_cur = (rlim_t)spec->limits[k].value;
            limit.rlim_max = (rlim_t)spec->limits[k].value;
            if (setrlimit(spec->limits[k].resource, &limit) != 0)
                PCSpawnChildRecord(statusPipe[1], 4, errno);
        }
        /* D18-05: no child inherits any other application descriptor. */
        for (fd = STDERR_FILENO + 1; fd < descriptorLimit; fd++)
            if (fd != statusPipe[1]) close(fd);
        execve(spec->path, spec->argv, spec->envp);
        PCSpawnChildFail(statusPipe[1], 3, 127);
    }

    close(statusPipe[1]);
    if (pid < 0) {
        handle->forkErrno = errno;
        close(statusPipe[0]);
        return 0;
    }
    if (!spec->newSession)
        setpgid(pid, pid);   /* close the race where the parent establishes the group first */
    handle->pid = (long)pid;
    handle->statusFD = statusPipe[0];
    return 1;
}

void PCProcessSpawnCollectStatus(PCProcessSpawnHandle *handle, PCProcessSpawnStatus *status)
{
    unsigned char records[64];
    size_t total = 0U;
    size_t offset;
    int flags;

    if (status != NULL) memset(status, 0, sizeof(*status));
    if (handle == NULL || handle->statusFD < 0) return;
    /* Blocking read to EOF: the write end is close-on-exec and every other
     * child is created here and closes foreign descriptors, so EOF arrives
     * exactly when the image was executed or the child exited. */
    flags = fcntl(handle->statusFD, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) != 0) (void)fcntl(handle->statusFD, F_SETFL, flags & ~O_NONBLOCK);
    while (total < sizeof(records)) {
        ssize_t count = read(handle->statusFD, records + total, sizeof(records) - total);
        if (count > 0) { total += (size_t)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        break;
    }
    close(handle->statusFD);
    handle->statusFD = -1;
    if (status == NULL) return;
    for (offset = 0U; offset + 5U <= total; offset += 5U) {
        int err = ((int)records[offset + 1] << 24) | ((int)records[offset + 2] << 16) |
                  ((int)records[offset + 3] << 8) | (int)records[offset + 4];
        if (records[offset] == 4U) {
            status->limitSetupFailed = 1;
        } else if (records[offset] >= 1U && records[offset] <= 3U) {
            status->execFailed = 1;
            status->stage = (int)records[offset];
            status->execErrno = err;
        }
    }
}

/* Incrementally consume the private child status pipe without waiting for exec. */
static void PCLauncherReadStartup(PCProcessSpawnHandle *handle, PCProcessSpawnStatus *status,
                                  unsigned char *record, size_t *used, BOOL *done, BOOL *invalid)
{
    unsigned char bytes[64]; unsigned int reads=0U;
    while (!*done && reads++<4U) {
        ssize_t n=read(handle->statusFD,bytes,sizeof(bytes));
        if (n>0) {
            ssize_t i;
            for (i=0;i<n;i++) {
                record[(*used)++]=bytes[i];
                if (*used==5U) {
                    unsigned int e=((unsigned int)record[1]<<24)|((unsigned int)record[2]<<16)|((unsigned int)record[3]<<8)|record[4];
                    if (record[0]==4U && !status->execFailed) status->limitSetupFailed=1;
                    else if (record[0]>=1U && record[0]<=3U && !status->execFailed) {
                        status->execFailed=1; status->stage=record[0]; status->execErrno=(int)e;
                    } else *invalid=YES;
                    *used=0U;
                }
            }
            continue;
        }
        if (n==0) { if (*used!=0U) *invalid=YES; *done=YES; PCProcessSpawnRelease(handle); return; }
        if (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK) return;
        *invalid=YES; *done=YES; PCProcessSpawnRelease(handle); return;
    }
}

void PCProcessSpawnRelease(PCProcessSpawnHandle *handle)
{
    if (handle != NULL && handle->statusFD >= 0) {
        close(handle->statusFD);
        handle->statusFD = -1;
    }
}

static void PCCloseFD(int *fd)
{
    if (fd != NULL && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static BOOL PCBuildLogOriginalParentMatches(int parentFD, NSString *path)
{
    struct stat pinned, named;
    NSString *directory=[path stringByDeletingLastPathComponent];
    return (parentFD>=0 && fstat(parentFD,&pinned)==0 && S_ISDIR(pinned.st_mode) &&
        lstat([directory fileSystemRepresentation],&named)==0 && S_ISDIR(named.st_mode) && pinned.st_dev==named.st_dev && pinned.st_ino==named.st_ino);
}

/* F_GETPATH only locates the already-pinned physical parent; it is not authority. */
static BOOL PCBuildLogPinMatches(int parentFD, NSString *leaf, const struct stat *opened, unsigned long long expectedBytes)
{
    char locator[PATH_MAX]; struct stat pinned, namedParent, named;
    NSString *parent, *path;
    if (parentFD<0 || fcntl(parentFD,F_GETPATH,locator)<0 || fstat(parentFD,&pinned)!=0 || !S_ISDIR(pinned.st_mode) ||
        lstat(locator,&namedParent)!=0 || !S_ISDIR(namedParent.st_mode) || pinned.st_dev!=namedParent.st_dev || pinned.st_ino!=namedParent.st_ino) return NO;
    parent=[NSString stringWithUTF8String:locator]; path=[parent stringByAppendingPathComponent:leaf];
    return (parent!=nil && lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(named.st_mode) &&
        opened->st_dev==named.st_dev && opened->st_ino==named.st_ino && named.st_size>=0 && (unsigned long long)named.st_size==expectedBytes);
}

static BOOL PCFinishCapturedLog(int *fd, int *parentFD, NSString *path, BOOL complete, unsigned long long expectedBytes)
{
    int syncResult=-1, closeResult=-1, parentSync=-1, parentClose=0;
    struct stat opened, named, finalNamed;
    BOOL moved=NO, bound=NO, finalBound=NO;
    if (*fd>=0 && [path length]>0 && fstat(*fd,&opened)==0 && S_ISREG(opened.st_mode) && opened.st_size>=0 && (unsigned long long)opened.st_size==expectedBytes) {
        bound=(lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(named.st_mode) && opened.st_dev==named.st_dev && opened.st_ino==named.st_ino && named.st_size==opened.st_size);
        if (*parentFD>=0 && (!bound || !PCBuildLogOriginalParentMatches(*parentFD,path))) {
            moved=PCBuildLogPinMatches(*parentFD,[path lastPathComponent],&opened,expectedBytes); bound=moved;
        }
    }
    if (*fd>=0) {
        pc_mj_labelled_enter(); syncResult=pc_ln_durable_sync(*fd); pc_mj_labelled_leave();
        closeResult=close(*fd); *fd=-1;
    }
    if (complete && moved && bound && syncResult==0 && closeResult==0) {
        pc_mj_labelled_enter(); parentSync=pc_ln_durable_sync(*parentFD); pc_mj_labelled_leave();
        finalBound=(parentSync==0 && PCBuildLogPinMatches(*parentFD,[path lastPathComponent],&opened,expectedBytes));
    } else if (complete && !moved && bound && syncResult==0 && closeResult==0) {
        parentSync=pc_df_confirm_parent_directory([path fileSystemRepresentation]);
        finalBound=(parentSync==0 && lstat([path fileSystemRepresentation],&finalNamed)==0 && S_ISREG(finalNamed.st_mode) &&
            opened.st_dev==finalNamed.st_dev && opened.st_ino==finalNamed.st_ino && finalNamed.st_size>=0 && (unsigned long long)finalNamed.st_size==expectedBytes);
    }
    if (*parentFD>=0) { parentClose=close(*parentFD); *parentFD=-1; }
    return complete && bound && syncResult==0 && closeResult==0 && parentSync==0 && finalBound && parentClose==0;
}

static int PCOpenBoundOutputFile(const char *path)
{
    struct stat before;
    struct stat opened;
    int descriptor;

    if (path == NULL || path[0] == '\0')
        return -1;

    if (lstat(path, &before) == 0) {
        if (!S_ISREG(before.st_mode))
            return -1;
        descriptor = open(path, O_WRONLY | O_NONBLOCK);
        if (descriptor < 0)
            return -1;
        if (fstat(descriptor, &opened) != 0 ||
            !S_ISREG(opened.st_mode) ||
            before.st_dev != opened.st_dev ||
            before.st_ino != opened.st_ino) {
            close(descriptor);
            return -1;
        }
        if (ftruncate(descriptor, (off_t)0) != 0) {
            close(descriptor);
            return -1;
        }
        return descriptor;
    }

    if (errno != ENOENT)
        return -1;
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0)
        return -1;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        close(descriptor);
        return -1;
    }
    return descriptor;
}

/* The Build owner supplies the physical directory opened at admission.  A locator
 * is only used after rejoining it to that descriptor; existing names are never truncated. */
static int PCOpenPinnedBuildLog(int parentFD, NSString *originalPath, int *duplicateParent)
{
    char locator[PATH_MAX]; struct stat pinned, namedParent, leaf, after; NSString *directory, *path, *name; int fd=-1, copy=-1;
    *duplicateParent=-1;
    name=[originalPath lastPathComponent];
    if (parentFD<0 || ![name hasPrefix:@"build-BUILD-"] || !([[originalPath stringByDeletingLastPathComponent] lastPathComponent] && [[[originalPath stringByDeletingLastPathComponent] lastPathComponent] isEqual:@"BuildLogs"]) ||
        fcntl(parentFD,F_GETPATH,locator)<0 || fstat(parentFD,&pinned)!=0 || !S_ISDIR(pinned.st_mode) || lstat(locator,&namedParent)!=0 || !S_ISDIR(namedParent.st_mode) ||
        pinned.st_dev!=namedParent.st_dev || pinned.st_ino!=namedParent.st_ino) return -1;
    directory=[NSString stringWithUTF8String:locator]; path=[directory stringByAppendingPathComponent:name];
    if (directory==nil || path==nil) return -1;
    fd=open([path fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if (fd<0) return -1;
    if (fstat(fd,&leaf)!=0 || !S_ISREG(leaf.st_mode) || lstat(locator,&after)!=0 || !S_ISDIR(after.st_mode) ||
        pinned.st_dev!=after.st_dev || pinned.st_ino!=after.st_ino || !PCBuildLogPinMatches(parentFD,name,&leaf,0ULL)) {
        /* O_EXCL created this still-empty name. Remove it only while the named
         * leaf still joins the descriptor; never truncate an existing file. */
        struct stat opened, named;
        if (fstat(fd,&opened)==0 && S_ISREG(opened.st_mode) && opened.st_uid==getuid() && opened.st_nlink==1 && opened.st_size==0 &&
            lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(named.st_mode) && named.st_dev==opened.st_dev && named.st_ino==opened.st_ino && named.st_size==0) {
            if (unlink([path fileSystemRepresentation])==0) (void)pc_df_sync_parent_directory([path fileSystemRepresentation]);
        }
        close(fd); return -1;
    }
    copy=dup(parentFD);
    if (copy<0 || fcntl(copy,F_SETFD,FD_CLOEXEC)<0) { if(copy>=0)close(copy); close(fd); return -1; }
    *duplicateParent=copy; return fd;
}

/* Audit RP-01: a write to a pipe whose reader (a child process) has already exited raises SIGPIPE, whose default action
 * terminates Pantheon.  SIGPIPE is blocked for this thread around the write only, so the write fails with EPIPE through
 * the caller's normal failure path; a SIGPIPE the write itself left pending is consumed before the mask is restored.
 * Nothing process-wide changes, so children keep the default SIGPIPE behaviour. */
ssize_t PCWriteNoSigPipe(int fd, const void *bytes, size_t length)
{
    sigset_t pipeOnly, previous, pending;
    ssize_t written;
    int savedErrno, delivered;
    sigemptyset(&pipeOnly);
    sigaddset(&pipeOnly, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &pipeOnly, &previous) != 0)
        return write(fd, bytes, length);
    written = write(fd, bytes, length);
    savedErrno = errno;
    if (written < 0 && savedErrno == EPIPE && !sigismember(&previous, SIGPIPE) &&
        sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE))
        (void)sigwait(&pipeOnly, &delivered);
    (void)pthread_sigmask(SIG_SETMASK, &previous, NULL);
    errno = savedErrno;
    return written;
}

static BOOL PCWriteAll(int fd, const unsigned char *bytes, size_t length)
{
    if (fd < 0 || bytes == NULL)
        return NO;

    unsigned int interruptions=0U;
    while (length > 0) {
        ssize_t written = PCWriteNoSigPipe(fd, bytes, length);
        if (written > 0) {
            bytes += written;
            length -= (size_t)written;
            interruptions=0U;
        }
        else if (written < 0 && errno == EINTR && ++interruptions<16U) {
            continue;
        }
        else {
            return NO;
        }
    }
    return YES;
}

/* PROCESS_GROUP_ACCOUNTING.
 * A process group outlives its leader while any member remains.  The group
 * identifier cannot be reused while it has members, so signalling -pgid is
 * safe exactly while PCProcessGroupHasMembers() is true. */
/* YES when the group has at least one member that is not a zombie, NO when
 * every member is a zombie, -1 when the members cannot be enumerated.  A
 * zombie cannot execute or touch the workspace; it only waits to be reaped by
 * whichever process inherited it (launchd/init), which may be arbitrarily
 * lazy, so it must not count as a live member of the run's process tree. */
static int PCProcessGroupHasLiveMember(pid_t processGroup)
{
#ifdef __APPLE__
    int mib[4];
    size_t size = 0;
    struct kinfo_proc *procs = NULL;
    size_t count, i;
    int attempt, live = -1;
    mib[0] = CTL_KERN; mib[1] = KERN_PROC; mib[2] = KERN_PROC_PGRP; mib[3] = (int)processGroup;
    for (attempt = 0; attempt < 3 && live < 0; attempt++) {
        if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0)
            return -1;
        size += 8U * sizeof(struct kinfo_proc);
        procs = (struct kinfo_proc *)malloc(size);
        if (procs == NULL)
            return -1;
        if (sysctl(mib, 4, procs, &size, NULL, 0) == 0) {
            live = 0;
            count = size / sizeof(struct kinfo_proc);
            for (i = 0; i < count; i++) {
                if (procs[i].kp_eproc.e_pgid == processGroup && procs[i].kp_proc.p_stat != SZOMB) {
                    live = 1;
                    break;
                }
            }
        } else if (errno != ENOMEM) {
            free(procs);
            return -1;
        }
        free(procs);
        procs = NULL;
    }
    return live;
#else
#error PCProcessLauncher targets Mac OS X only (D18-15: no modern-host branch in production).
#endif
}

/* instrumentation helper: monotonic ticks to seconds (measurement only) */
static double PCInstrSeconds(unsigned long long ticks)
{
    mach_timebase_info_data_t timebase;
    if (mach_timebase_info(&timebase) != KERN_SUCCESS || timebase.denom == 0U) return 0.0;
    return (double)ticks * ((double)timebase.numer / (double)timebase.denom) / 1.0e9;
}

/* 1 live, 0 positively empty, -1 unavailable. */
static int PCProcessGroupState(pid_t processGroup)
{
    int live;
    if (processGroup <= 1)
        return 0;
    if (kill(-processGroup, 0) != 0 && errno != EPERM)
        return (errno==ESRCH ? 0 : -1);
    /* The group exists.  Only live (non-zombie) members count; if they cannot
     * be enumerated, fail closed and treat the group as occupied. */
    live = PCProcessGroupHasLiveMember(processGroup);
    return live;
}

static BOOL PCProcessGroupHasMembers(pid_t processGroup)
{ return PCProcessGroupState(processGroup)!=0; }

static BOOL PCProcessGroupWaitUntilEmpty(pid_t processGroup, unsigned int tenthsOfSecond, unsigned long long stopTicks)
{
    unsigned int i;
    for (i = 0; i < tenthsOfSecond && PCInstrSeconds(mach_absolute_time()-stopTicks)<10.0; i++) {
        if (!PCProcessGroupHasMembers(processGroup))
            return YES;
        usleep(100000);
    }
    return !PCProcessGroupHasMembers(processGroup);
}

/* Terminate every remaining member using the same monotonic Stop budget. */
static BOOL PCTerminateProcessGroup(pid_t processGroup, unsigned long long stopTicks)
{
    if (!PCProcessGroupHasMembers(processGroup))
        return YES;
    kill(-processGroup, SIGTERM);
    if (PCProcessGroupWaitUntilEmpty(processGroup, 20U, stopTicks))
        return YES;
    kill(-processGroup, SIGKILL);
    return PCProcessGroupWaitUntilEmpty(processGroup, 20U, stopTicks);
}

@interface PCProcessLauncher (Private)
- (void)forceKillThread:(NSNumber *)processGroupObject;
- (void)stopForObserverException;
- (int)ownedProcessGroupState;
- (NSDictionary *)launchFailure:(NSString *)message;
- (void)deliverOutput:(const unsigned char *)bytes length:(size_t)length fromStandardError:(BOOL)isError observer:(id)observer stdinWriteFD:(int)stdinWriteFD;
@end

@implementation PCProcessLauncher

- (id)init
{
    self = [super init];
    if (self) {
        _activePID = -1;
        _activeProcessGroup = -1;
        _running = NO;
        _cancelRequested = NO;
    }
    return self;
}

- (BOOL)isRunning
{
    BOOL running = NO;
    @synchronized(self) {
        running = (_running && _activePID>1);
    }
    return running;
}

- (int)processIdentifier
{
    int processIdentifier = -1;
    @synchronized(self) {
        processIdentifier = _activePID;
    }
    return processIdentifier;
}

- (int)ownedProcessGroupState
{
    int state;
    @synchronized(self) {
        state=PCProcessGroupState(_activeProcessGroup);
        if (state==0 && !_running) _activeProcessGroup=-1;
    }
    return state;
}

- (void)cancel
{
    int processGroup = -1;
    BOOL escalate = NO;

    @synchronized(self) {
        if (_running || _activeProcessGroup<=1) _cancelRequested = YES;
        processGroup = _activeProcessGroup;
    }

    if (processGroup > 1) {
        /* Negative PID targets the complete process group. */
        @synchronized(self) {
            if (_activeProcessGroup == processGroup) {
                int state=PCProcessGroupState(processGroup);
                if (state==0 && !_running) _activeProcessGroup=-1;
                else {
                    if (state!=0) (void)kill((pid_t)-processGroup, SIGTERM);
                    escalate=YES;
                }
            }
        }
        if (escalate) [NSThread detachNewThreadSelector:@selector(forceKillThread:)
                                 toTarget:self
                               withObject:[NSNumber numberWithInt:processGroup]];
    }
}

/* A host observer failure must not impersonate a user cancellation. */
- (void)stopForObserverException
{
    int processGroup=-1;
    @synchronized(self) { processGroup=_activeProcessGroup; }
    if (processGroup>1) {
        @synchronized(self) {
            if (kill((pid_t)-processGroup,SIGTERM)<0 && errno==ESRCH && _activePID == -1 && _activeProcessGroup == processGroup)
                kill((pid_t)processGroup,SIGTERM);
        }
        [NSThread detachNewThreadSelector:@selector(forceKillThread:) toTarget:self withObject:[NSNumber numberWithInt:processGroup]];
    }
}

- (void)forceKillThread:(NSNumber *)processGroupObject
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    int processGroup = [processGroupObject intValue];

    [NSThread sleepForTimeInterval:2.0];

    @synchronized(self) {
        if (_activeProcessGroup == processGroup && processGroup > 1) {
            int state=PCProcessGroupState(processGroup);
            if (state==0 && !_running) _activeProcessGroup=-1;
            else if (kill((pid_t)-processGroup, SIGKILL)<0 && errno==ESRCH && _running && _activePID == -1)
                kill((pid_t)processGroup,SIGKILL);
        }
    }

    [pool drain];
}

static char **PCLauncherCStringArray(NSArray *strings, NSUInteger *countOut)
{
    NSUInteger count = [strings count];
    NSUInteger i;
    char **array = (char **)calloc(count + 1, sizeof(char *));
    if (countOut != NULL) *countOut = count;
    if (array == NULL) return NULL;
    for (i = 0; i < count; i++) {
        id value = [strings objectAtIndex:i];
        NSString *text = ([value isKindOfClass:[NSString class]] ? (NSString *)value : [value description]);
        const char *utf8 = [text UTF8String];
        array[i] = (utf8 != NULL ? strdup(utf8) : NULL);
        if (array[i] == NULL) {
            NSUInteger j;
            for (j = 0; j < i; j++) free(array[j]);
            free(array);
            return NULL;
        }
    }
    array[count] = NULL;
    return array;
}

static void PCLauncherFreeCStringArray(char **array, NSUInteger count)
{
    NSUInteger i;
    if (array == NULL) return;
    for (i = 0; i < count; i++) if (array[i] != NULL) free(array[i]);
    free(array);
}

static NSArray *PCLauncherEnvironmentEntries(NSDictionary *environment)
{
    NSMutableArray *entries = [NSMutableArray array];
    NSEnumerator *keys = [environment keyEnumerator];
    id key;
    while ((key = [keys nextObject]) != nil)
        [entries addObject:[NSString stringWithFormat:@"%@=%@", key, [environment objectForKey:key]]];
    return entries;
}

- (NSDictionary *)launchFailure:(NSString *)message
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO], @"launched",
        message, @"launch_error",
        [NSNumber numberWithInt:-1], @"exit_status", nil];
}

/* Delivers one output chunk to the observer and writes any reply to the
 * child's standard input (interactive runs only). */
- (void)deliverOutput:(const unsigned char *)bytes
               length:(size_t)length
      fromStandardError:(BOOL)isError
             observer:(id)observer
         stdinWriteFD:(int)stdinWriteFD
{
    if (observer == nil ||
        ![observer respondsToSelector:@selector(processLauncher:didReadOutput:fromStandardError:)])
        return;
    NSData *reply = [observer processLauncher:self
                                didReadOutput:[NSData dataWithBytes:bytes length:length]
                            fromStandardError:isError];
    if ([reply length] > 0U && stdinWriteFD >= 0)
        (void)PCWriteAll(stdinWriteFD, (const unsigned char *)[reply bytes], [reply length]);
}

- (NSDictionary *)runExecutable:(NSString *)executable
                      arguments:(NSArray *)arguments
               currentDirectory:(NSString *)currentDirectory
                  stdoutLogPath:(NSString *)stdoutLogPath
                  stderrLogPath:(NSString *)stderrLogPath
                combinedLogPath:(NSString *)combinedLogPath
                        options:(NSDictionary *)options
{
    id buildParentOption; int admittedBuildParent, stdoutParentFD=-1, stderrParentFD=-1, combinedParentFD=-1; BOOL buildParentRequired;
    if ([executable length] == 0)
        return [self launchFailure:@"No executable was supplied."];
    if (PCInstrSeconds(1ULL)<=0.0) return [self launchFailure:@"Monotonic timing is unavailable."];

    {
        /* G5C10 (RC1-PRE GCC 4.0 hazard): the admission decision is taken under the lock and returned after it; GCC 4.0 must
         * never see a value return inside @synchronized.  Behaviour is unchanged. */
        BOOL alreadyRunning = NO, cancelledBeforeStart = NO;
        @synchronized(self) {
            if (_running || (_activeProcessGroup>1 && [self ownedProcessGroupState]!=0)) {
                alreadyRunning = YES;
            } else {
                /*
                 * Preserve a cancellation that arrives after an owner registers this
                 * launcher but before the detached launcher thread reaches fork().
                 */
                cancelledBeforeStart = _cancelRequested;
                _cancelRequested = NO;
                if (!cancelledBeforeStart) _running=YES;
            }
        }
        if (alreadyRunning)
            return [self launchFailure:@"A process is already running through this launcher."];
        if (cancelledBeforeStart)
            return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:NO], @"launched",
                [NSNumber numberWithBool:YES], @"cancelled",
                @"Launch cancelled before process start.", @"launch_error",
                [NSNumber numberWithInt:-1], @"exit_status", nil];
    }

    /* Options (all optional):
     *   timeout_seconds        NSNumber  monotonic elapsed-time bound; the group is terminated and timed_out reported
     *   output_limit_bytes     NSNumber  combined stdout+stderr bound; the group is terminated and output_limit_exceeded reported
     *   environment            NSDictionary  replaces the inherited environment
     *   resource_limits        NSArray of 2-element NSArrays (RLIMIT_* resource, value)
     *   interactive_input      NSNumber BOOL  give the child a stdin pipe for observer replies (else /dev/null)
     *   terminate_residual_group NSNumber BOOL  host-owned helper: group members that outlive the leader are terminated
     *                          (residual_group_members_terminated reports it; process_group_residual stays YES only when
     *                          they could not be).  Never set for user commands, which may background work on purpose.
     *   observer               id   informal PCProcessLauncherObserver */
    NSTimeInterval timeoutSeconds = [[options objectForKey:@"timeout_seconds"] doubleValue];
    unsigned long long outputLimit = [[options objectForKey:@"output_limit_bytes"] unsignedLongLongValue];
    NSDictionary *environment = [options objectForKey:@"environment"];
    if (![environment isKindOfClass:[NSDictionary class]])
        environment = [[NSProcessInfo processInfo] environment];
    NSArray *limitSpecs = [options objectForKey:@"resource_limits"];
    BOOL interactive = [[options objectForKey:@"interactive_input"] boolValue];
    BOOL terminateResidualGroup = [[options objectForKey:@"terminate_residual_group"] boolValue];   /* F2-006/B6-012 */
    id observer = [options objectForKey:@"observer"];
    BOOL commandObserverSettlement = [[options objectForKey:@"command_observer_exception_settlement"] boolValue];

    NSMutableArray *argumentStrings = [NSMutableArray arrayWithObject:executable];
    if (arguments != nil) [argumentStrings addObjectsFromArray:arguments];
    NSUInteger argvCount = 0, envCount = 0, i;
    char **argv = PCLauncherCStringArray(argumentStrings, &argvCount);
    char **envp = PCLauncherCStringArray(PCLauncherEnvironmentEntries(environment), &envCount);
    NSString *cwd = ([currentDirectory length] > 0 ? currentDirectory : @"/");
    const char *cwdFS = [cwd fileSystemRepresentation];
    char *cwdCopy = (cwdFS != NULL ? strdup(cwdFS) : NULL);
    const char *pathFS = [executable fileSystemRepresentation];
    char *pathCopy = (pathFS != NULL ? strdup(pathFS) : NULL);
    NSUInteger limitCount = ([limitSpecs isKindOfClass:[NSArray class]] ? [limitSpecs count] : 0U);
    PCProcessSpawnLimit *limits = (limitCount > 0U
        ? (PCProcessSpawnLimit *)calloc(limitCount, sizeof(PCProcessSpawnLimit)) : NULL);
    BOOL argumentFailure = (argv == NULL || envp == NULL || cwdCopy == NULL || pathCopy == NULL ||
                            (limitCount > 0U && limits == NULL));
    for (i = 0; i < limitCount && !argumentFailure; i++) {
        NSArray *pair = [limitSpecs objectAtIndex:i];
        if (![pair isKindOfClass:[NSArray class]] || [pair count] != 2U) { argumentFailure = YES; break; }
        limits[i].resource = [[pair objectAtIndex:0] intValue];
        limits[i].value = [[pair objectAtIndex:1] unsignedLongValue];
    }

    int stdoutPipe[2] = {-1, -1};
    int stderrPipe[2] = {-1, -1};
    int stdinPipe[2] = {-1, -1};
    if (!argumentFailure && (pipe(stdoutPipe) != 0 || pipe(stderrPipe) != 0))
        argumentFailure = YES;
    if (!argumentFailure && interactive && pipe(stdinPipe) != 0)
        argumentFailure = YES;

    buildParentOption=[options objectForKey:@"build_log_parent_fd"];
    admittedBuildParent=([buildParentOption isKindOfClass:[NSNumber class]] ? [buildParentOption intValue] : -1);
    buildParentRequired=(buildParentOption!=nil);
    int stdoutLogFD = -1;
    int stderrLogFD = -1;
    int combinedLogFD = -1;
    if (!argumentFailure && [stdoutLogPath length] > 0)
        stdoutLogFD = (buildParentRequired ? PCOpenPinnedBuildLog(admittedBuildParent,stdoutLogPath,&stdoutParentFD) : PCOpenBoundOutputFile([stdoutLogPath fileSystemRepresentation]));
    if (!argumentFailure && [stderrLogPath length] > 0)
        stderrLogFD = (buildParentRequired ? PCOpenPinnedBuildLog(admittedBuildParent,stderrLogPath,&stderrParentFD) : PCOpenBoundOutputFile([stderrLogPath fileSystemRepresentation]));
    if (!argumentFailure && [combinedLogPath length] > 0)
        combinedLogFD = (buildParentRequired ? PCOpenPinnedBuildLog(admittedBuildParent,combinedLogPath,&combinedParentFD) : PCOpenBoundOutputFile([combinedLogPath fileSystemRepresentation]));


    BOOL stdoutLogComplete = (stdoutLogFD >= 0);
    BOOL stderrLogComplete = (stderrLogFD >= 0);
    BOOL combinedLogRequested = ([combinedLogPath length] > 0);
    BOOL combinedLogComplete = (combinedLogRequested && combinedLogFD >= 0);

    PCProcessSpawnHandle handle;
    memset(&handle, 0, sizeof(handle));
    handle.pid = -1L;
    handle.statusFD = -1;
    BOOL spawned = NO, cancelledDuringPreparation = NO;
    /* Creation boundary: later Stop stays latched until the new PID is published. */
    @synchronized(self) { cancelledDuringPreparation=_cancelRequested; }
    if (!cancelledDuringPreparation && !argumentFailure && stdoutLogFD >= 0 && stderrLogFD >= 0) {
        PCProcessSpawnSpec spec;
        memset(&spec, 0, sizeof(spec));
        spec.path = pathCopy;
        spec.argv = argv;
        spec.envp = envp;
        spec.workingDirectory = cwdCopy;
        spec.standardInputFD = (interactive ? stdinPipe[0] : -1);   /* D18-05: never the app's stdin */
        spec.standardOutputFD = stdoutPipe[1];
        spec.standardErrorFD = stderrPipe[1];
        spec.newSession = 0;
        spec.controllingTerminal = NULL;
        spec.limits = limits;
        spec.limitCount = (unsigned int)limitCount;
        spawned = (PCProcessSpawn(&spec, &handle) != 0);
    }
    PCCloseFD(&stdoutPipe[1]);
    PCCloseFD(&stderrPipe[1]);
    PCCloseFD(&stdinPipe[0]);
    PCLauncherFreeCStringArray(argv, argvCount);
    PCLauncherFreeCStringArray(envp, envCount);
    if (cwdCopy != NULL) free(cwdCopy);
    if (pathCopy != NULL) free(pathCopy);
    if (limits != NULL) free(limits);

    if (!spawned) {
        @synchronized(self) { if (_cancelRequested) cancelledDuringPreparation=YES; _running=NO; _cancelRequested=NO; }
        PCCloseFD(&stdoutPipe[0]); PCCloseFD(&stderrPipe[0]); PCCloseFD(&stdinPipe[1]);
        PCCloseFD(&stdoutLogFD); PCCloseFD(&stderrLogFD); PCCloseFD(&combinedLogFD);
        PCCloseFD(&stdoutParentFD); PCCloseFD(&stderrParentFD); PCCloseFD(&combinedParentFD);
        if (cancelledDuringPreparation) return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"launched", [NSNumber numberWithBool:YES], @"cancelled",
            @"Launch cancelled before process start.", @"launch_error", [NSNumber numberWithInt:-1], @"exit_status", nil];
        if (handle.forkErrno != 0)
            return [self launchFailure:[NSString stringWithFormat:@"Process startup preparation failed: %s", strerror(handle.forkErrno)]];
        return [self launchFailure:@"Could not prepare the process pipes/logs or POSIX launch state."];
    }
    BOOL stdinSetupFailed=NO;
    if (stdinPipe[1] >= 0) {
        int flags = fcntl(stdinPipe[1], F_GETFL, 0);
        if (flags<0 || fcntl(stdinPipe[1],F_SETFL,flags|O_NONBLOCK)<0 || fcntl(stdinPipe[1],F_SETFD,FD_CLOEXEC)<0) {
            stdinSetupFailed=YES; stdoutLogComplete=NO; stderrLogComplete=NO; combinedLogComplete=NO; PCCloseFD(&stdinPipe[1]);
        }
    }

    pid_t pid = (pid_t)handle.pid;
    BOOL cancelImmediately = NO;
    @synchronized(self) {
        _activePID = -1;
        _activeProcessGroup = (int)pid;
        _running = YES;
        cancelImmediately = _cancelRequested;
    }
    if (cancelImmediately) {
        if (kill((pid_t)-pid, SIGTERM)<0 && errno==ESRCH) kill(pid,SIGTERM);
        [NSThread detachNewThreadSelector:@selector(forceKillThread:)
                                 toTarget:self
                               withObject:[NSNumber numberWithInt:(int)pid]];
    }

    PCProcessSpawnStatus spawnStatus;
    unsigned char startupRecord[5]; size_t startupUsed=0U;
    BOOL startupDone=NO, startupInvalid=NO, startupAcknowledged=NO, startupObservedEOF=NO;
    memset(&spawnStatus,0,sizeof(spawnStatus));
    { int flags=fcntl(handle.statusFD,F_GETFL,0);
      if (flags<0 || fcntl(handle.statusFD,F_SETFL,flags|O_NONBLOCK)<0) {
          startupInvalid=YES; startupDone=YES; PCProcessSpawnRelease(&handle);
      }
    }
    BOOL stdoutOpen = YES;
    BOOL stderrOpen = YES;
    BOOL childExited = NO;
    /* WAIT_STATUS_TRUTH: waitStatus is meaningful only when waitpid() actually
     * returned this pid; a lost status is an unknown outcome, never "exited 0". */
    int waitStatus = 0;
    BOOL waitStatusLost = NO;
    int waitStatusErrno = 0;
    unsigned long long stdoutBytes = 0;
    unsigned long long stderrBytes = 0;
    unsigned char buffer[8192];
    unsigned long long startedTicks = mach_absolute_time();
    BOOL stopIssued = NO;
    BOOL timedOut = NO;
    BOOL outputLimitExceeded = NO;
    BOOL observerStopped = NO;
    BOOL observerException = NO;
    unsigned long long stopIssuedTicks = 0ULL;
    BOOL capturePollFailed = stdinSetupFailed;
    BOOL terminationFailed = NO;

    /* Rev6 V1 (R6-009): REV6.LAUNCH.LEADER_UNREAPABLE makes the leader look unreaped for the whole run (waitpid keeps answering
     * "still running"), the state of a leader stuck in uninterruptible I/O.  Read once; the run then takes the production paths only:
     * a timeout or the user's Stop arms stopIssued and the 10 s bail-out reports termination_failed.  Debug builds only. */
    BOOL faultLeaderUnreapable = (PC_FAULT_FAILS("REV6.LAUNCH.LEADER_UNREAPABLE") ? YES : NO);
    /* D18-05: after the leader exits, pipe EOF is awaited for a bounded grace only. */
    BOOL pipesAbandonedAfterLeaderExit = NO;
    unsigned long long instrLeaderExitTicks = 0ULL;   /* instrumentation: leader exit observed (monotonic) */
    { int flags=fcntl(stdoutPipe[0],F_GETFL,0); if (stdoutPipe[0]>=FD_SETSIZE || flags<0 || fcntl(stdoutPipe[0],F_SETFL,flags|O_NONBLOCK)<0) { stdoutLogComplete=NO; combinedLogComplete=NO; PCCloseFD(&stdoutPipe[0]); stdoutOpen=NO; capturePollFailed=YES; } }
    { int flags=fcntl(stderrPipe[0],F_GETFL,0); if (stderrPipe[0]>=FD_SETSIZE || flags<0 || fcntl(stderrPipe[0],F_SETFL,flags|O_NONBLOCK)<0) { stderrLogComplete=NO; combinedLogComplete=NO; PCCloseFD(&stderrPipe[0]); stderrOpen=NO; capturePollFailed=YES; } }
    while (stdoutOpen || stderrOpen || !childExited || !startupDone) {
        if (childExited && (stdoutOpen || stderrOpen || !startupDone) && instrLeaderExitTicks!=0ULL &&
            PCInstrSeconds(mach_absolute_time()-instrLeaderExitTicks)>=3.0) {
            if (!startupDone) startupInvalid=YES;
            if (stdoutOpen || stderrOpen) {
                if (!waitStatusLost) pipesAbandonedAfterLeaderExit=YES;
                else { capturePollFailed=YES; stdoutLogComplete=NO; stderrLogComplete=NO; combinedLogComplete=NO; }
            }
            break;
        }
        if (outputLimit>0ULL && stdoutBytes+stderrBytes>outputLimit) outputLimitExceeded=YES;
        if (!stopIssued) {
            NSTimeInterval elapsed = PCInstrSeconds(mach_absolute_time()-startedTicks);
            if (!childExited && timeoutSeconds > 0.0 && elapsed >= timeoutSeconds)
                timedOut = YES;
            if (!timedOut && !outputLimitExceeded && !childExited && observer != nil) {
                @try {
                    if ([observer respondsToSelector:@selector(processLauncher:shouldStopAfterElapsed:)] &&
                        [observer processLauncher:self shouldStopAfterElapsed:elapsed]) observerStopped = YES;
                } @catch (id exception) {
                    if (!commandObserverSettlement) @throw;
                    (void)exception; observerException=YES; observer=nil;
                }
            }
            if (timedOut || outputLimitExceeded || observerStopped || observerException || capturePollFailed) {
                stopIssued = YES;
                stopIssuedTicks = mach_absolute_time();
                if ((observerException || capturePollFailed) && !timedOut && !outputLimitExceeded && !observerStopped) [self stopForObserverException];
                else [self cancel];   /* SIGTERM to the group, bounded SIGKILL escalation */
            }
            else {
                /* A stop issued from outside this loop (the user's Stop through cancel, or a cancel that arrived before the
                 * child started) has already sent SIGTERM and armed the SIGKILL escalation.  It is armed here too so the
                 * bail-out below bounds it: a leader that survives SIGKILL (uninterruptible I/O wait) is reported as
                 * termination_failed instead of holding the caller forever. */
                BOOL cancelPending = NO;
                @synchronized(self) { cancelPending = _cancelRequested; }
                if (cancelPending) {
                    stopIssued = YES;
                    stopIssuedTicks = mach_absolute_time();
                }
            }
        }
        /* A child that survives bounded SIGTERM/SIGKILL (e.g. stuck in the
         * kernel) is reported, never waited on forever. */
        if (stopIssued && PCInstrSeconds(mach_absolute_time()-stopIssuedTicks) >= 10.0) {
            if (!childExited) { terminationFailed=YES; waitStatusLost=YES; }
            if (stdoutOpen || stderrOpen) { if (childExited && !waitStatusLost) pipesAbandonedAfterLeaderExit=YES; else { capturePollFailed=YES; stdoutLogComplete=NO; stderrLogComplete=NO; combinedLogComplete=NO; } }
            break;
        }
        if (stopIssued && outputLimitExceeded && (stdoutOpen || stderrOpen)) {
            stdoutLogComplete=NO; stderrLogComplete=NO; combinedLogComplete=NO;
            if (childExited && !waitStatusLost) pipesAbandonedAfterLeaderExit=YES;
            capturePollFailed=YES; /* closing before EOF does not prove the process tree is gone */
            PCCloseFD(&stdoutPipe[0]); stdoutOpen=NO; PCCloseFD(&stderrPipe[0]); stderrOpen=NO;
        }

        if (!startupDone) PCLauncherReadStartup(&handle,&spawnStatus,startupRecord,&startupUsed,&startupDone,&startupInvalid);
        if (startupInvalid) capturePollFailed=YES;
        BOOL startupWaitKnown=childExited && !waitStatusLost;
        if (!childExited) {
            pid_t waited; int waitError=0;
            @synchronized(self) {
                waited = (faultLeaderUnreapable ? (pid_t)0 : waitpid(pid, &waitStatus, WNOHANG));
                if (waited<0) waitError=errno;
                if (waited==pid || (waited<0 && waitError!=EINTR)) {
                    if (_activePID == -1) _activePID=-2;
                }
            }
            if (waited==0 || waited==pid) startupWaitKnown=YES;
            if (waited == pid) {
                childExited = YES;
                instrLeaderExitTicks = mach_absolute_time();   /* instrumentation */
            }
            else if (waited < 0 && waitError != EINTR) {
                childExited = YES;
                waitStatusLost = YES;
                waitStatusErrno = waitError;
                instrLeaderExitTicks=mach_absolute_time();
            }
        }
        if (startupDone && !startupInvalid && !spawnStatus.execFailed && !startupAcknowledged) {
            if (startupObservedEOF || (childExited && WIFEXITED(waitStatus))) {
                @synchronized(self) {
                    if (!_cancelRequested && !stopIssued && !timedOut && !waitStatusLost && startupWaitKnown &&
                        (!childExited || WIFEXITED(waitStatus))) {
                        startupAcknowledged=YES;
                        if (!childExited) _activePID=(int)pid;
                    }
                }
            }
            startupObservedEOF=YES;
        }
        fd_set readSet;
        FD_ZERO(&readSet);
        int maxFD = -1;
        if (stdoutOpen) { FD_SET(stdoutPipe[0], &readSet); if (stdoutPipe[0] > maxFD) maxFD = stdoutPipe[0]; }
        if (stderrOpen) { FD_SET(stderrPipe[0], &readSet); if (stderrPipe[0] > maxFD) maxFD = stderrPipe[0]; }

        struct timeval timeout;
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000;

        int ready = 0;
        if (maxFD >= 0)
            ready = select(maxFD + 1, &readSet, NULL, NULL, &timeout);
        else
            usleep(100000);

        if (ready < 0 && errno != EINTR) {
            if (stdoutOpen) stdoutLogComplete = NO;
            if (stderrOpen) stderrLogComplete = NO;
            combinedLogComplete = NO;
            PCCloseFD(&stdoutPipe[0]); stdoutOpen=NO;
            PCCloseFD(&stderrPipe[0]); stderrOpen=NO;
            capturePollFailed=YES;
            if (!stopIssued) { stopIssued=YES; stopIssuedTicks=mach_absolute_time(); [self stopForObserverException]; }
            continue;
        }

        { BOOL pending=NO; @synchronized(self) { pending=_cancelRequested; }
          if ((!stopIssued && pending) || (!outputLimitExceeded && outputLimit>0ULL && stdoutBytes+stderrBytes>outputLimit) ||
              (!stopIssued && !childExited && timeoutSeconds>0.0 && PCInstrSeconds(mach_absolute_time()-startedTicks)>=timeoutSeconds) ||
              (stopIssued && PCInstrSeconds(mach_absolute_time()-stopIssuedTicks)>=10.0) ||
              (childExited && instrLeaderExitTicks!=0ULL && PCInstrSeconds(mach_absolute_time()-instrLeaderExitTicks)>=3.0)) continue; }
        if (stdoutOpen && (ready > 0 && FD_ISSET(stdoutPipe[0], &readSet))) {
            ssize_t count = read(stdoutPipe[0], buffer, sizeof(buffer));
            if (count > 0) {
                if (!PCWriteAll(stdoutLogFD, buffer, (size_t)count))
                    stdoutLogComplete = NO;
                if (combinedLogRequested &&
                    !PCWriteAll(combinedLogFD, buffer, (size_t)count))
                    combinedLogComplete = NO;
                stdoutBytes += (unsigned long long)count;
                @try { [self deliverOutput:buffer length:(size_t)count fromStandardError:NO observer:observer stdinWriteFD:stdinPipe[1]]; }
                @catch (id exception) {
                    if (!commandObserverSettlement) @throw;
                    (void)exception; observerException=YES; observer=nil;
                    if (!stopIssued) { stopIssued=YES; stopIssuedTicks=mach_absolute_time(); [self stopForObserverException]; }
                }
            }
            else if (count == 0 || (count < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                if (count < 0) {
                    stdoutLogComplete = NO;
                    combinedLogComplete = NO; capturePollFailed=YES;
                }
                PCCloseFD(&stdoutPipe[0]); stdoutOpen = NO;
            }
        }

        { BOOL pending=NO; @synchronized(self) { pending=_cancelRequested; }
          if ((!stopIssued && pending) || (!outputLimitExceeded && outputLimit>0ULL && stdoutBytes+stderrBytes>outputLimit) ||
              (!stopIssued && !childExited && timeoutSeconds>0.0 && PCInstrSeconds(mach_absolute_time()-startedTicks)>=timeoutSeconds) ||
              (stopIssued && PCInstrSeconds(mach_absolute_time()-stopIssuedTicks)>=10.0) ||
              (childExited && instrLeaderExitTicks!=0ULL && PCInstrSeconds(mach_absolute_time()-instrLeaderExitTicks)>=3.0)) continue; }

        if (stderrOpen && (ready > 0 && FD_ISSET(stderrPipe[0], &readSet))) {
            ssize_t count = read(stderrPipe[0], buffer, sizeof(buffer));
            if (count > 0) {
                if (!PCWriteAll(stderrLogFD, buffer, (size_t)count))
                    stderrLogComplete = NO;
                if (combinedLogRequested &&
                    !PCWriteAll(combinedLogFD, buffer, (size_t)count))
                    combinedLogComplete = NO;
                stderrBytes += (unsigned long long)count;
                @try { [self deliverOutput:buffer length:(size_t)count fromStandardError:YES observer:observer stdinWriteFD:stdinPipe[1]]; }
                @catch (id exception) {
                    if (!commandObserverSettlement) @throw;
                    (void)exception; observerException=YES; observer=nil;
                    if (!stopIssued) { stopIssued=YES; stopIssuedTicks=mach_absolute_time(); [self stopForObserverException]; }
                }
            }
            else if (count == 0 || (count < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                if (count < 0) {
                    stderrLogComplete = NO;
                    combinedLogComplete = NO; capturePollFailed=YES;
                }
                PCCloseFD(&stderrPipe[0]); stderrOpen = NO;
            }
        }


    }
    PCCloseFD(&stdinPipe[1]);

    if (instrLeaderExitTicks != 0ULL)   /* instrumentation: leader exit -> loop exit (pipe grace when pipes stayed open) */
        NSLog(@"PANTHEON_PERF PIPE_GRACE path=PROCESS_EXIT seconds=%.4f abandoned=%d stdout_open=%d stderr_open=%d",
            PCInstrSeconds(mach_absolute_time() - instrLeaderExitTicks), (pipesAbandonedAfterLeaderExit ? 1 : 0),
            (stdoutOpen ? 1 : 0), (stderrOpen ? 1 : 0));

    if (pipesAbandonedAfterLeaderExit) {
        if (stdoutOpen) stdoutLogComplete = NO;
        if (stderrOpen) stderrLogComplete = NO;
        combinedLogComplete = NO;
    }

    /* PROCESS_GROUP_ACCOUNTING: a cancelled or stopped run must not return
     * until the whole group is gone (or report that it could not prove so). */
    BOOL cancellationRequestedAtExit = NO;
    @synchronized(self) {
        cancellationRequestedAtExit = _cancelRequested;
    }
    BOOL processGroupResidual = NO;
    BOOL residualMembersTerminated = NO;
    if (cancellationRequestedAtExit || outputLimitExceeded || observerException || capturePollFailed || waitStatusLost) {  /* B6-009 */
        if (stopIssuedTicks==0ULL) stopIssuedTicks=mach_absolute_time();
        processGroupResidual = !PCTerminateProcessGroup(pid,stopIssuedTicks);
    }
    else {
        processGroupResidual = PCProcessGroupHasMembers(pid);
        if (processGroupResidual && terminateResidualGroup) {
            if (stopIssuedTicks==0ULL) stopIssuedTicks=mach_absolute_time();
            processGroupResidual = !PCTerminateProcessGroup(pid,stopIssuedTicks);
            residualMembersTerminated = !processGroupResidual;
        }
    }

    PCCloseFD(&stdoutPipe[0]); PCCloseFD(&stderrPipe[0]);
    stdoutLogComplete=PCFinishCapturedLog(&stdoutLogFD,&stdoutParentFD,stdoutLogPath,stdoutLogComplete,stdoutBytes);
    stderrLogComplete=PCFinishCapturedLog(&stderrLogFD,&stderrParentFD,stderrLogPath,stderrLogComplete,stderrBytes);
    combinedLogComplete=PCFinishCapturedLog(&combinedLogFD,&combinedParentFD,combinedLogPath,
        combinedLogComplete && stdoutBytes<=ULLONG_MAX-stderrBytes,stdoutBytes+stderrBytes);

    if (!startupDone) PCLauncherReadStartup(&handle,&spawnStatus,startupRecord,&startupUsed,&startupDone,&startupInvalid);
    if (startupDone && !startupInvalid && !spawnStatus.execFailed && !startupAcknowledged &&
        !stopIssued && !timedOut && !waitStatusLost && childExited &&
        (WIFEXITED(waitStatus) || (WIFSIGNALED(waitStatus) && (stdoutBytes>0ULL || stderrBytes>0ULL)))) {
        /* Child setup never writes these streams; captured output proves the image ran even if it died before acknowledgement. */
        @synchronized(self) { if (!_cancelRequested) startupAcknowledged=YES; }
    }
    PCProcessSpawnRelease(&handle);
    BOOL execFailed = (spawnStatus.execFailed != 0);
    int execErrno = spawnStatus.execErrno;
    int execStage = spawnStatus.stage;

    BOOL cancelled = NO, cancellationSettled=cancellationRequestedAtExit;
    for (;;) {
        BOOL finished=NO;
        @synchronized(self) {
            if (_cancelRequested && !cancellationSettled) cancellationSettled=YES;
            else { cancelled=_cancelRequested; _cancelRequested=NO; _activePID=-1; _activeProcessGroup=(processGroupResidual ? pid : -1); _running=NO; finished=YES; }
        }
        if (finished) break;
        if (stopIssuedTicks==0ULL) stopIssuedTicks=mach_absolute_time();
        processGroupResidual = !PCTerminateProcessGroup(pid,stopIssuedTicks);
    }
    /* A host-imposed bound is its own typed outcome, not a user cancellation. */
    if (timedOut || outputLimitExceeded)
        cancelled = NO;

    int exitStatus = -1;
    int signalNumber = 0;
    if (!waitStatusLost) {
        if (WIFEXITED(waitStatus))
            exitStatus = WEXITSTATUS(waitStatus);
        else if (WIFSIGNALED(waitStatus)) {
            signalNumber = WTERMSIG(waitStatus);
            exitStatus = 128 + signalNumber;
        }
    }
    if (execFailed) {
        /* The image never executed: its placeholder exit code is not an observation. */
        exitStatus = -1;
        signalNumber = 0;
    }

    BOOL diagnosticCaptureComplete =
        (combinedLogComplete || (stdoutLogComplete && stderrLogComplete));

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:startupAcknowledged], @"launched",
        [NSNumber numberWithBool:cancelled], @"cancelled",
        [NSNumber numberWithBool:timedOut], @"timed_out",
        [NSNumber numberWithBool:outputLimitExceeded], @"output_limit_exceeded",
        [NSNumber numberWithBool:terminationFailed], @"termination_failed",
        [NSNumber numberWithBool:observerException], @"observer_exception",
        [NSNumber numberWithBool:(spawnStatus.limitSetupFailed != 0)], @"resource_limit_setup_failed",
        [NSNumber numberWithInt:exitStatus], @"exit_status",
        [NSNumber numberWithInt:signalNumber], @"signal",
        [NSNumber numberWithInt:(int)pid], @"pid",
        [NSNumber numberWithUnsignedLongLong:stdoutBytes], @"stdout_bytes",
        [NSNumber numberWithUnsignedLongLong:stderrBytes], @"stderr_bytes",
        [NSNumber numberWithBool:stdoutLogComplete], @"stdout_log_complete",
        [NSNumber numberWithBool:stderrLogComplete], @"stderr_log_complete",
        [NSNumber numberWithBool:combinedLogComplete], @"combined_log_complete",
        [NSNumber numberWithBool:diagnosticCaptureComplete], @"diagnostic_capture_complete",
        [NSNumber numberWithBool:waitStatusLost], @"wait_status_lost",
        [NSNumber numberWithBool:pipesAbandonedAfterLeaderExit], @"pipes_abandoned_after_leader_exit",
        [NSNumber numberWithBool:processGroupResidual], @"process_group_residual",
        /* B6-005: the group check cannot see a descendant that left the group (setsid) while holding the output
         * pipes.  Abandoned pipes prove a live writer somewhere, so the tree is not proven terminated. */
        [NSNumber numberWithBool:(!waitStatusLost && !terminationFailed && !capturePollFailed && !processGroupResidual && !pipesAbandonedAfterLeaderExit)], @"process_tree_terminated",
        [NSNumber numberWithBool:(!capturePollFailed && !processGroupResidual && pipesAbandonedAfterLeaderExit)], @"pipe_holder_outside_process_group",
        [NSNumber numberWithBool:residualMembersTerminated], @"residual_group_members_terminated",
        nil];
    [result setObject:[NSNumber numberWithBool:execFailed] forKey:@"exec_failed"];
    if (execFailed) {
        NSString *stageName = (execStage == 1 ? @"chdir" : (execStage == 2 ? @"stdio setup" : @"execve"));
        [result setObject:[NSNumber numberWithInt:execErrno] forKey:@"exec_errno"];
        [result setObject:stageName forKey:@"exec_failure_stage"];
        [result setObject:[NSString stringWithFormat:
            @"The process was not launched: %@ failed in the child before the executable ran (%s).",
            stageName, strerror(execErrno)] forKey:@"launch_error"];
    }
    if (!startupAcknowledged && !execFailed)
        [result setObject:@"Process startup could not be confirmed before termination or cancellation." forKey:@"launch_error"];
    if (waitStatusLost)
        [result setObject:[NSString stringWithFormat:
            @"The child's wait status could not be collected (%s); its outcome is unknown and is reported as exit_status -1, never as success.",
            (waitStatusErrno != 0 ? strerror(waitStatusErrno) : "no status")]
                   forKey:@"wait_status_error"];
    return result;
}

/* D18-09: batch capture for host probes and tools that need the output bytes
 * rather than retained logs.  Output passes through the same run as every
 * other batch process; the temporary logs are removed afterwards. */
+ (NSDictionary *)runCapturedExecutable:(NSString *)executable
                              arguments:(NSArray *)arguments
                       currentDirectory:(NSString *)currentDirectory
                                options:(NSDictionary *)options
{
    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"PantheonProcess-%@", [[NSProcessInfo processInfo] globallyUniqueString]]];
    NSString *stdoutPath = [base stringByAppendingString:@".stdout"];
    NSString *stderrPath = [base stringByAppendingString:@".stderr"];
    PCProcessLauncher *launcher = [[[PCProcessLauncher alloc] init] autorelease];
    /* F2-006/B6-012: batch capture serves host-owned helpers, so a helper's leftover group members are terminated by
     * default (a caller may still pass terminate_residual_group NO explicitly). */
    NSMutableDictionary *effectiveOptions = [NSMutableDictionary dictionaryWithDictionary:(options != nil ? options : [NSDictionary dictionary])];
    if ([effectiveOptions objectForKey:@"terminate_residual_group"] == nil)
        [effectiveOptions setObject:[NSNumber numberWithBool:YES] forKey:@"terminate_residual_group"];
    NSMutableDictionary *result;
    NSArray *registration = ([[effectiveOptions objectForKey:@"owner_cancellation"] boolValue] ? PCProcessRegisterOwnedLauncher(launcher) : nil);
    @try {
        result = [NSMutableDictionary dictionaryWithDictionary:
        [launcher runExecutable:executable
                      arguments:arguments
               currentDirectory:currentDirectory
                  stdoutLogPath:stdoutPath
                  stderrLogPath:stderrPath
                combinedLogPath:nil
                        options:effectiveOptions]];
    } @finally {
        PCProcessUnregisterOwnedLauncher(registration);
    }
    NSData *stdoutData = [NSData dataWithContentsOfFile:stdoutPath];
    NSData *stderrData = [NSData dataWithContentsOfFile:stderrPath];
    /* G5C10 F-3: the bytes handed back are exactly the bytes the child wrote, or the capture is reported incomplete.  The
     * launcher's own completeness facts (log written without error) and byte counts (read from the pipes) are checked against
     * what was read back; an unreadable log is never an empty result.  Callers must test capture_complete before using output. */
    NSString *captureFailureDetail = nil;
    if (![[result objectForKey:@"stdout_log_complete"] boolValue] || ![[result objectForKey:@"stderr_log_complete"] boolValue])
        captureFailureDetail = @"TRUNCATED";
    else if (stdoutData == nil || stderrData == nil)
        captureFailureDetail = @"UNREADABLE";
    else if ((unsigned long long)[stdoutData length] != [[result objectForKey:@"stdout_bytes"] unsignedLongLongValue] ||
             (unsigned long long)[stderrData length] != [[result objectForKey:@"stderr_bytes"] unsignedLongLongValue])
        captureFailureDetail = @"BYTE_COUNT_MISMATCH";
    [result setObject:[NSNumber numberWithBool:(captureFailureDetail == nil)] forKey:@"capture_complete"];
    if (captureFailureDetail != nil) [result setObject:captureFailureDetail forKey:@"capture_failure_detail"];
    [result setObject:(stdoutData != nil ? stdoutData : [NSData data]) forKey:@"stdout_data"];
    [result setObject:(stderrData != nil ? stderrData : [NSData data]) forKey:@"stderr_data"];
    [[NSFileManager defaultManager] removeItemAtPath:stdoutPath error:NULL];
    [[NSFileManager defaultManager] removeItemAtPath:stderrPath error:NULL];
    return result;
}

/* G5C16 R3 (site-class PCProcessLauncher :984/:991; amend-provenance §9): a capture failure is a host fault - the
 * launcher could not hold its own capture contract.  HOST, 2, BINARY_LAB_HOST_OPERATION_FAILED with a named invariant and
 * the capture facts in host_facts; capture_failure / capture_failure_detail stay top-level for the callers that map them
 * (the PPC64 worker maps them through its own table, amend-provenance §9). */
+ (NSDictionary *)captureFailureResultForRun:(NSDictionary *)run subject:(NSString *)subject
{
    NSString *name = ([subject length] > 0U ? subject : @"The helper");
    NSString *detail = [run objectForKey:@"capture_failure_detail"];
    if ([[run objectForKey:@"output_limit_exceeded"] boolValue])
        return PCRefusalWithExtras(
            PCRefusalHost(@"BINARY_LAB", @"BINARY_LAB_HOST_OPERATION_FAILED", @"PROCESS_OUTPUT_WITHIN_CAPTURE_LIMIT",
                [NSDictionary dictionaryWithObjectsAndKeys:@"CAPTURE_OUTPUT_LIMIT", @"capture_failure", name, @"subject", nil],
                [NSString stringWithFormat:@"%@ exceeded its bounded capture/output limit and was terminated; no partial output is admitted.", name]),
            [NSDictionary dictionaryWithObject:@"CAPTURE_OUTPUT_LIMIT" forKey:@"capture_failure"]);
    if (![[run objectForKey:@"capture_complete"] boolValue])
        return PCRefusalWithExtras(
            PCRefusalHost(@"BINARY_LAB", @"BINARY_LAB_HOST_OPERATION_FAILED", @"PROCESS_OUTPUT_CAPTURED",
                [NSDictionary dictionaryWithObjectsAndKeys:@"CAPTURE_INCOMPLETE", @"capture_failure",
                    ([detail length] > 0U ? detail : @"UNREADABLE"), @"capture_failure_detail", name, @"subject", nil],
                [NSString stringWithFormat:@"%@'s output could not be captured completely (%@); no output from this run is admitted.",
                    name, ([detail length] > 0U ? detail : @"UNREADABLE")]),
            [NSDictionary dictionaryWithObjectsAndKeys:@"CAPTURE_INCOMPLETE", @"capture_failure",
                ([detail length] > 0U ? detail : @"UNREADABLE"), @"capture_failure_detail", nil]);
    return nil;
}

/* D18-09: a process that must outlive Pantheon Code (the relaunch helper).
 * Own session, /dev/null stdio, no wait: launchd reaps it after we exit. */
+ (NSDictionary *)launchDetachedExecutable:(NSString *)executable arguments:(NSArray *)arguments
{
    NSMutableArray *argumentStrings = [NSMutableArray arrayWithObject:(executable != nil ? executable : @"")];
    NSUInteger argvCount = 0, envCount = 0;
    char **argv;
    char **envp;
    const char *pathFS = [executable fileSystemRepresentation];
    PCProcessSpawnSpec spec;
    PCProcessSpawnHandle handle;
    int ok = 0;
    if (arguments != nil) [argumentStrings addObjectsFromArray:arguments];
    argv = PCLauncherCStringArray(argumentStrings, &argvCount);
    envp = PCLauncherCStringArray(PCLauncherEnvironmentEntries([[NSProcessInfo processInfo] environment]), &envCount);
    memset(&handle, 0, sizeof(handle));
    handle.statusFD = -1;
    if (argv != NULL && envp != NULL && pathFS != NULL && [executable length] > 0) {
        memset(&spec, 0, sizeof(spec));
        spec.path = pathFS;
        spec.argv = argv;
        spec.envp = envp;
        spec.workingDirectory = "/";
        spec.standardInputFD = -1;
        spec.standardOutputFD = -1;
        spec.standardErrorFD = -1;
        spec.newSession = 1;
        ok = PCProcessSpawn(&spec, &handle);
        if (ok) {
            PCProcessSpawnStatus status; unsigned char record[5]; size_t used=0U;
            BOOL done=NO, invalid=NO; int flags=fcntl(handle.statusFD,F_GETFL,0);
            unsigned long long started=mach_absolute_time(); int childStatus=0; pid_t waited=0;
            memset(&status,0,sizeof(status));
            if (flags<0 || fcntl(handle.statusFD,F_SETFL,flags|O_NONBLOCK)<0) invalid=YES;
            while (!done && !invalid && PCInstrSeconds(mach_absolute_time()-started)<5.0) {
                PCLauncherReadStartup(&handle,&status,record,&used,&done,&invalid);
                if (!done && !invalid) usleep(10000);
            }
            {
                unsigned int retry; BOOL owned; int waitError=0;
                for (retry=0;retry<10U;retry++) {
                    waited=waitpid((pid_t)handle.pid,&childStatus,WNOHANG);
                    waitError=(waited<0 ? errno : 0);
                    if (waited>=0 || waitError!=EINTR) break;
                    usleep(10000);
                }
                if (done && !invalid && !status.execFailed && waited==0) {
                    usleep(100000);
                    for (retry=0;retry<10U;retry++) {
                        waited=waitpid((pid_t)handle.pid,&childStatus,WNOHANG);
                        waitError=(waited<0 ? errno : 0);
                        if (waited>=0 || waitError!=EINTR) break;
                        usleep(10000);
                    }
                }
                owned=(waited==0 || (waited<0 && waitError==EINTR));
                ok=(done && !invalid && !status.execFailed && !(waited==(pid_t)handle.pid && WIFSIGNALED(childStatus)) && waited>=0);
                if (!ok && owned) {
                    if (kill((pid_t)-handle.pid,SIGTERM)<0 && errno==ESRCH) kill((pid_t)handle.pid,SIGTERM);
                    for (retry=0;retry<100U && owned;retry++) {
                        usleep(10000);
                        waited=waitpid((pid_t)handle.pid,&childStatus,WNOHANG);
                        owned=(waited==0 || (waited<0 && errno==EINTR));
                        if (retry==19U && owned) {
                            if (kill((pid_t)-handle.pid,SIGKILL)<0 && errno==ESRCH) kill((pid_t)handle.pid,SIGKILL);
                        }
                    }
                }
            }
            PCProcessSpawnRelease(&handle);
        }
    }
    PCLauncherFreeCStringArray(argv, argvCount);
    PCLauncherFreeCStringArray(envp, envCount);
    if (!ok)
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"launched",
            @"The detached process could not be started.", @"launch_error", nil];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"launched",
        [NSNumber numberWithLong:handle.pid], @"pid", nil];
}

- (void)dealloc
{
    [self cancel];
    [super dealloc];
}

@end
