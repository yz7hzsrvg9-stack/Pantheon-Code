/* D18-09: Binary Lab's bounded-run adapter.  Process creation, launch truth,
 * process-group termination, deadlines and output bounds belong to the
 * canonical PCProcessLauncher; this file keeps only Binary Lab's typed
 * contract (limits and result struct).  RLIMIT_FSIZE is replaced by the
 * launcher's parent-enforced output bound, because output reaches the
 * retained files through the launcher rather than by direct child writes. */
#import <Foundation/Foundation.h>
#import "PCBinaryLabProcessRunner.h"
#import "../Process/PCProcessLauncher.h"
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <pthread.h>

/* Preserve the Binary Lab owner API while the shared launcher owns the registry. */
const void *PCBinaryLabSetProcessOwnerForCurrentThread(const void *owner)
{
    return PCProcessSetOwnerForCurrentThread(owner);
}
static NSArray *PCBLRegisterRun(PCProcessLauncher *launcher)
{
    return PCProcessRegisterOwnedLauncher(launcher);
}
static void PCBLUnregisterRun(NSArray *entry)
{
    PCProcessUnregisterOwnedLauncher(entry);
}
void PCBinaryLabCancelProcessesForOwner(const void *owner)
{
    PCProcessCancelForOwner(owner);
}
void PCBinaryLabClearStoppedOwner(const void *owner)
{
    PCProcessClearStoppedOwner(owner);
}

void PCBinaryLabProcessLimitsDefault(PCBinaryLabProcessLimits *limits)
{
    if (limits == 0) return;
    limits->wallClockSeconds = 30U;
    limits->cpuSeconds = 20U;
    limits->dataBytes = 512UL * 1024UL * 1024UL;
    limits->stackBytes = 8UL * 1024UL * 1024UL;
    limits->outputBytes = 16UL * 1024UL * 1024UL;
    limits->maxOpenFiles = 32U;
    limits->maxProcesses = 8U;
}

const char *PCBinaryLabProcessEffectiveStatusName(const PCBinaryLabProcessResult *pr)
{
    if (pr == 0 || !pr->launched || pr->execFailed) return "NOT_LAUNCHED";
    if (pr->waitFailed || pr->terminationFailed) return "OUTCOME_UNKNOWN";
    if (pr->cancelled) return "CANCELLED";   /* Rev5 BL-004: a stopped run is never read as a completed one */
    if (pr->timedOut || pr->outputLimitExceeded) return "TERMINATED_BY_LIMIT";
    if (pr->signalNumber != 0) return "LEADER_SIGNALLED";
    if (pr->processGroupResidual)
        return (pr->exitStatus == 0 ? "LEADER_EXITED_ZERO_WITH_RESIDUAL_PROCESSES" : "LEADER_FAILED_WITH_RESIDUAL_PROCESSES");
    if (!pr->captureComplete || pr->pipesAbandoned)
        return (pr->exitStatus == 0 ? "LEADER_EXITED_ZERO_CAPTURE_INCOMPLETE" : "LEADER_FAILED_CAPTURE_INCOMPLETE");
    return (pr->exitStatus == 0 ? "COMPLETED_CLEAN" : "COMPLETED_NONZERO");
}

int PCBinaryLabProcessOutputComplete(const PCBinaryLabProcessResult *pr)
{
    const char *status = PCBinaryLabProcessEffectiveStatusName(pr);
    return (strcmp(status, "COMPLETED_CLEAN") == 0 || strcmp(status, "COMPLETED_NONZERO") == 0) ? 1 : 0;
}

static NSArray *PCBLStringArray(char * const strings[])
{
    NSMutableArray *array = [NSMutableArray array];
    unsigned int i;
    for (i = 0U; strings != 0 && strings[i] != 0; i++) {
        NSString *text = [NSString stringWithUTF8String:strings[i]];
        [array addObject:(text != nil ? text : @"")];
    }
    return array;
}

static NSDictionary *PCBLEnvironment(char * const envp[])
{
    NSMutableDictionary *environment = [NSMutableDictionary dictionary];
    unsigned int i;
    for (i = 0U; envp != 0 && envp[i] != 0; i++) {
        NSString *entry = [NSString stringWithUTF8String:envp[i]];
        NSRange equals = [entry rangeOfString:@"="];
        if (entry == nil || equals.location == NSNotFound) continue;
        [environment setObject:[entry substringFromIndex:equals.location + 1U]
                        forKey:[entry substringToIndex:equals.location]];
    }
    return environment;
}

/* G5C16 O-20: create (or bind the existing) published output file before the child exists and record its (dev, ino).
 * The launcher re-opens the same regular file and verifies lstat == fstat identity before writing, so the recorded
 * identity is the identity of the file the runner published. */
static int PCBLBindOutputIdentity(const char *path, unsigned long long *device, unsigned long long *inode)
{
    struct stat st;
    int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor >= 0) {
        int ok = (fstat(descriptor, &st) == 0 && S_ISREG(st.st_mode));
        (void)close(descriptor);
        if (!ok) return 0;
    }
    else {
        if (errno != EEXIST || lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
    }
    *device = (unsigned long long)st.st_dev;
    *inode = (unsigned long long)st.st_ino;
    return 1;
}

static NSArray *PCBLLimit(int resource, unsigned long value)
{
    return [NSArray arrayWithObjects:[NSNumber numberWithInt:resource],
                                     [NSNumber numberWithUnsignedLong:value], nil];
}

int PCBinaryLabProcessOutputReplaced(const PCBinaryLabProcessResult *pr, const char *stdoutPath, const char *stderrPath)
{
    struct stat outStat, errStat;
    if (pr == 0 || !pr->outputIdentityRecorded || stdoutPath == 0 || stderrPath == 0) return 0;
    if (lstat(stdoutPath, &outStat) != 0 || lstat(stderrPath, &errStat) != 0) return 1;
    return ((unsigned long long)outStat.st_dev != pr->stdoutDev || (unsigned long long)outStat.st_ino != pr->stdoutIno ||
            (unsigned long long)errStat.st_dev != pr->stderrDev || (unsigned long long)errStat.st_ino != pr->stderrIno) ? 1 : 0;
}

PCBinaryLabProcessResult PCBinaryLabRunProcess(const char *executable,
                                               char * const argv[],
                                               char * const envp[],
                                               const char *workingDirectory,
                                               const char *stdoutPath,
                                               const char *stderrPath,
                                               const PCBinaryLabProcessLimits *limits)
{
    PCBinaryLabProcessResult result;
    PCBinaryLabProcessLimits effective;
    NSAutoreleasePool *pool;
    NSMutableArray *resourceLimits;
    NSArray *arguments;
    NSDictionary *options;
    NSDictionary *run;

    memset(&result, 0, sizeof(result));
    result.exitStatus = -1;
    result.processIdentifier = -1L;
    PCBinaryLabProcessLimitsDefault(&effective);
    if (limits != 0) effective = *limits;
    if (executable == 0 || argv == 0 || argv[0] == 0 || workingDirectory == 0 || stdoutPath == 0 || stderrPath == 0)
        return result;

    result.outputIdentityRecorded =
        (PCBLBindOutputIdentity(stdoutPath, &result.stdoutDev, &result.stdoutIno) &&
         PCBLBindOutputIdentity(stderrPath, &result.stderrDev, &result.stderrIno)) ? 1 : 0;
    pool = [[NSAutoreleasePool alloc] init];
    resourceLimits = [NSMutableArray arrayWithObjects:
        PCBLLimit(RLIMIT_DATA, effective.dataBytes),
        PCBLLimit(RLIMIT_STACK, effective.stackBytes),
        PCBLLimit(RLIMIT_NOFILE, (unsigned long)effective.maxOpenFiles), nil];
    /* Zero CPU seconds means no CPU ceiling, not a zero-second rlimit. */
    if (effective.cpuSeconds>0U) [resourceLimits addObject:PCBLLimit(RLIMIT_CPU, (unsigned long)effective.cpuSeconds)];
    /* Authority tiers (19 Dec 2026): RLIMIT_NPROC is NOT applied.  On Darwin it counts every process of the real user ID, not the
     * run's own descendants, so a ceiling of 8 (or 2) is already exceeded in any desktop session and the child's first fork() fails
     * (gcc could never start cc1: "fork: Operation timed out").  Containment of a run's process tree is the launcher's
     * process-group termination and terminate_residual_group; maxProcesses is kept in the struct for layout and is unused. */
    arguments = PCBLStringArray(argv);
    if ([arguments count] > 0U) arguments = [arguments subarrayWithRange:NSMakeRange(1U, [arguments count] - 1U)];
    options = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithDouble:(double)effective.wallClockSeconds], @"timeout_seconds",
        [NSNumber numberWithUnsignedLongLong:(unsigned long long)effective.outputBytes], @"output_limit_bytes",
        PCBLEnvironment(envp), @"environment",
        resourceLimits, @"resource_limits",
        [NSNumber numberWithBool:YES], @"terminate_residual_group",   /* F2-006: Binary Lab runs are host-owned helpers */
        nil];
    {
        PCProcessLauncher *launcher = [[[PCProcessLauncher alloc] init] autorelease];
        NSArray *registration = PCBLRegisterRun(launcher);   /* Rev6 CE (A5): reachable by the owner's Stop for the run's length */
        @try {
    run = [launcher
        runExecutable:[NSString stringWithUTF8String:executable]
            arguments:arguments
     currentDirectory:[NSString stringWithUTF8String:workingDirectory]
        stdoutLogPath:[NSString stringWithUTF8String:stdoutPath]
        stderrLogPath:[NSString stringWithUTF8String:stderrPath]
      combinedLogPath:nil
              options:options];
        } @finally {
            PCBLUnregisterRun(registration);
        }
    }
    result.launched = ([[run objectForKey:@"launched"] boolValue] ? 1 : 0);
    result.execFailed = ([[run objectForKey:@"exec_failed"] boolValue] ? 1 : 0);
    result.execErrno = [[run objectForKey:@"exec_errno"] intValue];
    result.exitStatus = ([run objectForKey:@"exit_status"] != nil ? [[run objectForKey:@"exit_status"] intValue] : -1);
    result.signalNumber = [[run objectForKey:@"signal"] intValue];
    result.timedOut = (([[run objectForKey:@"timed_out"] boolValue] ||
                        [[run objectForKey:@"output_limit_exceeded"] boolValue]) ? 1 : 0);
    result.limitSetupFailed = ([[run objectForKey:@"resource_limit_setup_failed"] boolValue] ? 1 : 0);
    result.waitFailed = ([[run objectForKey:@"wait_status_lost"] boolValue] ? 1 : 0);
    if ([run objectForKey:@"pid"] != nil) result.processIdentifier = (long)[[run objectForKey:@"pid"] intValue];
    if (result.waitFailed) result.exitStatus = -1;
    result.processGroupResidual = ([[run objectForKey:@"process_group_residual"] boolValue] ? 1 : 0);
    result.captureComplete = (([[run objectForKey:@"stdout_log_complete"] boolValue] && [[run objectForKey:@"stderr_log_complete"] boolValue]) ? 1 : 0);
    result.pipesAbandoned = ([[run objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue] ? 1 : 0);
    result.terminationFailed = ([[run objectForKey:@"termination_failed"] boolValue] ? 1 : 0);   /* Rev5 BL-004 */
    result.cancelled = ([[run objectForKey:@"cancelled"] boolValue] ? 1 : 0);
    result.outputLimitExceeded = ([[run objectForKey:@"output_limit_exceeded"] boolValue] ? 1 : 0);
    if (result.terminationFailed) { result.waitFailed = 1; result.exitStatus = -1; }   /* never a status for a run that did not end */
    [pool drain];
    return result;
}
