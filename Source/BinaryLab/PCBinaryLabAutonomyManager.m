#import "PCBinaryLabAutonomyManager.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCBinaryLabManager.h"
#import "PCBinaryLabProcessRunner.h"
#include "../Stage16/PCResourceLedgerCore.h"   /* G5C14b R-G1: pc_ra_call_limit */
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#include "PCFaultPoint.h"               /* G5C16 amend-contract §8.2 row 22: G5C16.HOST.RUNNER_OUTPUT_READ */

/* sandbox_init availability is capability evidence,
 * never proof by itself.  The effective no-write/no-network behaviour is
 * sacrificially probed before unattended execution is permitted.
 */

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the AUTONOMY emitter family; the old untyped helper is deleted (G6). */
static NSDictionary *PCAutoModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"AUTONOMY", code, provenance, disposition, message);
}

static NSDictionary *PCAutoEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"AUTONOMY", code, disposition, message, facts);
}

static NSDictionary *PCAutoHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"AUTONOMY", code, invariant, facts, message);
}

/* G5C16 S5/S6: a failed durable write does not prove nothing was written, so the host fault for a failed record write declares mutation UNKNOWN. */
static NSDictionary *PCAutoHostFaultUnknown(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHostWithMutation(@"AUTONOMY", code, invariant, facts, PC_MUT_UNKNOWN, nil, message);
}

static NSDictionary *PCAutoStage(NSString *stage, NSString *path)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:(stage != nil ? stage : @""), @"stage",
        ([path isKindOfClass:[NSString class]] ? path : @""), @"path", nil];
}

static NSDictionary *PCAutoOK(NSString *action, NSDictionary *result)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok", action, @"action",
        (result != nil ? result : [NSDictionary dictionary]), @"result", nil];
}

static NSString *PCAutoSHA256Data(NSData *data)
{
    if (data == nil) return @"";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2U];
    unsigned int i;
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}


static NSData *PCAutoReadBoundRegularFile(NSString *path)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long length;
    NSUInteger readLength, offset;
    NSMutableData *mutableData;
    unsigned char *bytes;

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)~(NSUInteger)0) {
        (void)close(descriptor);
        return nil;
    }
    length = (unsigned long long)opened.st_size;
    readLength = (NSUInteger)length;
    mutableData = [NSMutableData dataWithLength:readLength];
    bytes = (unsigned char *)[mutableData mutableBytes];
    offset = 0U;
    while (offset < readLength) {
        ssize_t count = read(descriptor, bytes + offset, readLength - offset);
        if (count > 0) { offset += (NSUInteger)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }
    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || offset != readLength) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSData dataWithData:mutableData];
}

/* The runner-output read of O-20, with the Debug-only fault point of amend-contract §8.2 row 22 (output identity matches,
 * the bounded read fails). */
static NSData *PCAutoReadRunnerOutput(NSString *path)
{
    if (PC_FAULT_FAILS("G5C16.HOST.RUNNER_OUTPUT_READ")) return nil;
    return PCAutoReadBoundRegularFile(path);
}

static BOOL PCAutoFileExists(NSString *path)
{
    BOOL isDirectory = NO;
    return ([path length] > 0U && [[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDirectory] && !isDirectory);
}

@interface PCBinaryLabAutonomyManager (Private)
- (NSDictionary *)runProcessDirect:(NSString *)executable arguments:(NSArray *)arguments workingDirectory:(NSString *)workingDirectory identityOwnerRoot:(NSString *)identityOwnerRoot;
- (BOOL)probeNoWriteWithSandboxExec:(NSString *)sandboxExec temporaryRoot:(NSString *)temporaryRoot;
- (NSDictionary *)probeNoNetworkWithSandboxExec:(NSString *)sandboxExec temporaryRoot:(NSString *)temporaryRoot;
@end

@implementation PCBinaryLabAutonomyManager

- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes
{
    _callTimeoutSeconds = timeoutSeconds;   /* G5C14b R-G1 */
    _callMaxOutputBytes = maxOutputBytes;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot binaryLabManager:(PCBinaryLabManager *)binaryLabManager
{
    self = [super init];
    if (self) {
        _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
        _binaryLabManager = [binaryLabManager retain];
    }
    return self;
}

- (NSDictionary *)authoringContainmentStatus
{
    NSDictionary *networkProbe;
    NSError *tempError=nil, *cleanupError=nil;
    BOOL tempCreated, cleanupComplete=NO, noWrite;
    struct stat cleanupStat;
    NSString *sandboxExec = @"/usr/bin/sandbox-exec";
    BOOL sandboxExecPresent = PCAutoFileExists(sandboxExec);
    void *sandboxLibrary = dlopen("/usr/lib/libsandbox.dylib", RTLD_LAZY | RTLD_LOCAL);
    BOOL sandboxInitPresent = NO;
    if (sandboxLibrary != NULL) {
        sandboxInitPresent = (dlsym(sandboxLibrary, "sandbox_init") != NULL); /* sandbox_init */
        dlclose(sandboxLibrary);
    }

    NSString *tempRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"PantheonBinaryLabContainment-%@", [[NSProcessInfo processInfo] globallyUniqueString]]];
    tempCreated=[[NSFileManager defaultManager] createDirectoryAtPath:tempRoot withIntermediateDirectories:NO attributes:nil error:&tempError];
    noWrite = (tempCreated && sandboxExecPresent ? [self probeNoWriteWithSandboxExec:sandboxExec temporaryRoot:tempRoot] : NO);
    networkProbe = (tempCreated && sandboxExecPresent ? [self probeNoNetworkWithSandboxExec:sandboxExec temporaryRoot:tempRoot] :
        [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"socket_operation_observed"]);
    if (tempCreated && [[NSFileManager defaultManager] removeItemAtPath:tempRoot error:&cleanupError] &&
        lstat([tempRoot fileSystemRepresentation],&cleanupStat)!=0 && errno==ENOENT) cleanupComplete=YES;

    NSString *classification = @"CONTAINMENT_UNAVAILABLE";
    if (sandboxExecPresent || sandboxInitPresent) classification = @"CONTAINMENT_PARTIAL";

    {
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            classification, @"classification",
            [NSNumber numberWithBool:sandboxInitPresent], @"sandbox_init_present",
            [NSNumber numberWithBool:sandboxExecPresent], @"sandbox_exec_present",
            [NSNumber numberWithBool:noWrite], @"effective_no_write_probe",
            networkProbe, @"network_probe",
            [NSNumber numberWithBool:tempCreated], @"diagnostic_temp_created",
            [NSNumber numberWithBool:cleanupComplete], @"diagnostic_cleanup_complete",
            @"setrlimit CPU/DATA/STACK/FSIZE/NOFILE are attempted by the dedicated runner and reported per execution; NPROC is not applied (per-user on Darwin, it would block every fork)", @"resourceLimitPolicy",
            @"fork/exec; rebuilt environment; intentional file descriptors; processGroup timeout", @"processIsolation",
            @"Authored analysers have no raw network authorisation path; source policy is a filter, not proof.", @"raw network policy",
            @"Leopard containment is residual-risk defence-in-depth and is not equivalent to a modern macOS sandbox.", @"residualRisk",nil];
        if (!tempCreated || !cleanupComplete) {
            NSString *detail=[(tempCreated ? cleanupError : tempError) localizedDescription];
            [facts setObject:(detail ?: (tempCreated ? @"Temporary diagnostic cleanup could not be confirmed." : @"Temporary diagnostic owner could not be created.")) forKey:@"diagnostic_housekeeping_error"];
            if (tempCreated) [facts setObject:tempRoot forKey:@"diagnostic_temp_path"];
        }
        return PCAutoOK(@"binary_lab_authoring_containment_status",facts);
    }
}

- (BOOL)probeNoWriteWithSandboxExec:(NSString *)sandboxExec temporaryRoot:(NSString *)temporaryRoot
{
    struct stat probeStat, parentBefore, parentAfter;
    NSString *probe = [temporaryRoot stringByAppendingPathComponent:@"write-probe"];
    NSString *command = [NSString stringWithFormat:@"echo denied > '%@'", probe];
    /* RC584 WO-04 (FAM-4): positive control.  A refused write is evidence of a no-write profile only if the SAME profile lets a harmless
     * command run: otherwise a profile that kills every command (any non-zero exit, no file) would be credited with denying the write.
     * Inconclusive = not established (NO), never effective. */
    {
        NSArray *noopArgs = [NSArray arrayWithObjects:@"-n", @"no-write", @"/bin/sh", @"-c", @":", nil];
        NSDictionary *noop = [self runProcessDirect:sandboxExec arguments:noopArgs workingDirectory:temporaryRoot identityOwnerRoot:temporaryRoot];
        NSDictionary *noopResult = [noop objectForKey:@"result"];
        if (![[noop objectForKey:@"ok"] boolValue] || ![[noopResult objectForKey:@"executionEffectiveStatus"] isEqual:@"COMPLETED_CLEAN"] ||
            ![[noopResult objectForKey:@"outputComplete"] boolValue] || ![[noopResult objectForKey:@"exitStatus"] isKindOfClass:[NSNumber class]] ||
            [[noopResult objectForKey:@"exitStatus"] intValue] != 0) return NO;
    }
    NSArray *args = [NSArray arrayWithObjects:@"-n", @"no-write", @"/bin/sh", @"-c", command, nil];
    NSDictionary *run = [self runProcessDirect:sandboxExec arguments:args workingDirectory:temporaryRoot identityOwnerRoot:temporaryRoot];
    NSDictionary *result = [run objectForKey:@"result"];
    if (![[run objectForKey:@"ok"] boolValue] || ![[result objectForKey:@"executionEffectiveStatus"] isEqual:@"COMPLETED_NONZERO"] ||
        ![[result objectForKey:@"outputComplete"] boolValue] || ![[result objectForKey:@"exitStatus"] isKindOfClass:[NSNumber class]] ||
        [[result objectForKey:@"exitStatus"] intValue] <= 0) return NO;
    if (stat([temporaryRoot fileSystemRepresentation],&parentBefore)!=0 || !S_ISDIR(parentBefore.st_mode)) return NO;
    if (stat([probe fileSystemRepresentation],&probeStat)==0 || errno!=ENOENT) return NO;
    if (lstat([probe fileSystemRepresentation],&probeStat)==0 || errno!=ENOENT) return NO;
    if (stat([temporaryRoot fileSystemRepresentation],&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) ||
        parentBefore.st_dev!=parentAfter.st_dev || parentBefore.st_ino!=parentAfter.st_ino) return NO;
    return YES;
}

- (NSDictionary *)probeNoNetworkWithSandboxExec:(NSString *)sandboxExec temporaryRoot:(NSString *)temporaryRoot
{
    NSString *python=@"/usr/bin/python";
    NSString *script=@"import socket,sys\ntry:\n socket.socket(socket.AF_INET,socket.SOCK_STREAM); sys.exit(0)\nexcept Exception:\n sys.exit(73)";
    NSArray *args, *keys;
    NSDictionary *run, *result;
    NSMutableDictionary *observation=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO],@"socket_operation_observed",[NSNumber numberWithBool:PCAutoFileExists(python)],@"helper_present",nil];
    NSEnumerator *e; NSString *key;
    if (![[observation objectForKey:@"helper_present"] boolValue]) return observation;
    args=[NSArray arrayWithObjects:@"-n",@"no-network",python,@"-c",script,nil];
    run=[self runProcessDirect:sandboxExec arguments:args workingDirectory:temporaryRoot identityOwnerRoot:temporaryRoot];
    result=([[run objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [run objectForKey:@"result"] : nil);
    keys=[NSArray arrayWithObjects:@"launched",@"execFailed",@"execErrno",@"waitFailed",@"resourceLimitSetupFailed",@"exitStatus",@"signalNumber",@"timedOut",@"cancelled",@"terminationFailed",@"processGroupResidual",@"evidenceCaptureComplete",@"outputLimitExceeded",@"executionEffectiveStatus",@"outputComplete",nil];
    e=[keys objectEnumerator];
    while((key=[e nextObject])!=nil) if([result objectForKey:key]!=nil) [observation setObject:[result objectForKey:key] forKey:key];
    if ([[run objectForKey:@"error"] isKindOfClass:[NSString class]]) [observation setObject:[run objectForKey:@"error"] forKey:@"probe_diagnostic"];
    if ([[run objectForKey:@"ok"] boolValue] && [[result objectForKey:@"outputComplete"] boolValue] &&
        [[result objectForKey:@"exitStatus"] isKindOfClass:[NSNumber class]]) {
        int exitStatus=[[result objectForKey:@"exitStatus"] intValue];
        if ((exitStatus==0 && [[result objectForKey:@"executionEffectiveStatus"] isEqual:@"COMPLETED_CLEAN"]) ||
            (exitStatus==73 && [[result objectForKey:@"executionEffectiveStatus"] isEqual:@"COMPLETED_NONZERO"])) {
            [observation setObject:[NSNumber numberWithBool:YES] forKey:@"socket_operation_observed"];
            [observation setObject:[NSNumber numberWithBool:(exitStatus==0)] forKey:@"socket_operation_succeeded"];
            if (exitStatus==73) [observation setObject:@"UNDETERMINED" forKey:@"failure_cause"];
        }
    }
    return observation;
}

- (NSDictionary *)runProcessDirect:(NSString *)executable arguments:(NSArray *)arguments workingDirectory:(NSString *)workingDirectory identityOwnerRoot:(NSString *)identityOwnerRoot
{
    unsigned int count = (unsigned int)[arguments count];
    char **argv = (char **)calloc((size_t)count + 2U, sizeof(char *));
    if (argv == NULL) return PCAutoHostFault(@"OUT_OF_MEMORY", @"HOST_MEMORY_AVAILABLE", PCAutoStage(@"RUNNER_ARGV", executable), @"Could not allocate process argument vector.");
    argv[0] = strdup([executable fileSystemRepresentation]);
    unsigned int i;
    for (i = 0U; i < count; i++) argv[i + 1U] = strdup([[arguments objectAtIndex:i] UTF8String]);
    argv[count + 1U] = NULL;
    char *envp[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/empty", "LANG=C", "LC_ALL=C", "TMPDIR=/tmp", NULL };
    NSString *runID = PCIdentityMintAtRoot(@"AUTORUN",identityOwnerRoot);
    if (runID == nil) {
        for (i = 0U; i < count + 1U; i++) if (argv[i] != NULL) free(argv[i]);
        free(argv);
        return PCAutoHostFaultUnknown(@"RUN_OUTPUT_IDENTITY_UNAVAILABLE", @"RUN_OUTPUT_IDENTITY_RESERVED",
            PCAutoStage(@"RUNNER_OUTPUT_IDENTITY", workingDirectory),
            @"Could not reserve the diagnostic output identity.");
    }
    NSString *stdoutPath = [workingDirectory stringByAppendingPathComponent:[NSString stringWithFormat:@"run-%@.stdout", runID]];
    NSString *stderrPath = [workingDirectory stringByAppendingPathComponent:[NSString stringWithFormat:@"run-%@.stderr", runID]];
    PCBinaryLabProcessLimits limits; PCBinaryLabProcessLimitsDefault(&limits);
    /* Authored scientific work has no automatic elapsed- or CPU-time budget.
     * User Stop and the independent process-containment controls still apply. */
    limits.wallClockSeconds = 0U;
    limits.cpuSeconds = 0U;
    limits.dataBytes = 256UL * 1024UL * 1024UL;
    limits.stackBytes = 8UL * 1024UL * 1024UL;
    limits.outputBytes = (unsigned long)pc_ra_call_limit(16ULL * 1024ULL * 1024ULL, _callMaxOutputBytes, PC_RA_CALL_OUTPUT_CEILING_FACTOR, NULL);
    limits.maxOpenFiles = 32U; limits.maxProcesses = 8U;
    PCBinaryLabProcessResult pr = PCBinaryLabRunProcess([executable fileSystemRepresentation], argv, envp,
        [workingDirectory fileSystemRepresentation], [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation], &limits);
    for (i = 0U; i < count + 1U; i++) if (argv[i] != NULL) free(argv[i]);
    free(argv);
    NSData *outData = PCAutoReadRunnerOutput(stdoutPath);
    NSData *errData = PCAutoReadRunnerOutput(stderrPath);
    /* Rev5 M-5 / LN-02: the identity is compared before the bytes are returned, not only when a read failed: a replaced file that
     * reads fine is not the launch-time capture. */
    if (pr.launched && outData != nil && errData != nil &&
        PCBinaryLabProcessOutputReplaced(&pr, [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation])) {
        outData = nil; errData = nil;
    }
    if (pr.launched && (outData == nil || errData == nil)) {
        /* G5C16 O-20: the published files' identity (recorded by the runner before the child existed) decides who
         * caused the failure.  A missing file or a different (dev, ino) was replaced by the executed process itself. */
        struct stat outStat, errStat;
        int outPresent = (lstat((const char *)[stdoutPath fileSystemRepresentation], &outStat) == 0);
        int errPresent = (lstat((const char *)[stderrPath fileSystemRepresentation], &errStat) == 0);
        BOOL replaced = (pr.outputIdentityRecorded &&
            (!outPresent || !errPresent ||
             (unsigned long long)outStat.st_dev != pr.stdoutDev || (unsigned long long)outStat.st_ino != pr.stdoutIno ||
             (unsigned long long)errStat.st_dev != pr.stderrDev || (unsigned long long)errStat.st_ino != pr.stderrIno));
        if (replaced)
            return PCAutoModelRefusal(@"AUTHORED_PROCESS_OUTPUT_REPLACED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"The diagnostic process replaced its output files; output was not bound.");
        return PCAutoHostFault(@"PROCESS_OUTPUT_READ_FAILED", @"RUNNER_OUTPUT_READABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:stdoutPath, @"stdout_path", stderrPath, @"stderr_path",
                (pr.outputIdentityRecorded ? @"BOUNDED_READ" : @"IDENTITY_UNRECORDED"), @"stage",
                [NSNumber numberWithBool:(outData != nil)], @"stdout_read", [NSNumber numberWithBool:(errData != nil)], @"stderr_read", nil],
            @"Pantheon Code could not bind the diagnostic output bytes to the regular files published by the bounded process runner.");
    }
    NSDictionary *result = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:pr.launched], @"launched", [NSNumber numberWithInt:pr.exitStatus], @"exitStatus",
        [NSNumber numberWithInt:pr.signalNumber], @"signalNumber", [NSNumber numberWithBool:pr.timedOut], @"timedOut",
        [NSNumber numberWithBool:pr.limitSetupFailed], @"resourceLimitSetupFailed",
        [NSNumber numberWithBool:pr.execFailed], @"execFailed", [NSNumber numberWithInt:pr.execErrno], @"execErrno",
        [NSNumber numberWithBool:pr.waitFailed], @"waitFailed",
        /* W1-08-018: the launcher's remaining facts and the shared reading of them travel with the result. */
        [NSNumber numberWithBool:(pr.processGroupResidual ? YES : NO)], @"processGroupResidual",
        [NSNumber numberWithBool:(pr.captureComplete && !pr.pipesAbandoned ? YES : NO)], @"evidenceCaptureComplete",
        [NSNumber numberWithBool:(pr.terminationFailed ? YES : NO)], @"terminationFailed",
        [NSNumber numberWithBool:(pr.cancelled ? YES : NO)], @"cancelled",
        [NSNumber numberWithBool:(pr.outputLimitExceeded ? YES : NO)], @"outputLimitExceeded",
        [NSString stringWithUTF8String:PCBinaryLabProcessEffectiveStatusName(&pr)], @"executionEffectiveStatus",
        [NSNumber numberWithBool:(PCBinaryLabProcessOutputComplete(&pr) ? YES : NO)], @"outputComplete",
        stdoutPath, @"stdoutPath", stderrPath, @"stderrPath", PCAutoSHA256Data(outData), @"stdoutSHA256", PCAutoSHA256Data(errData), @"stderrSHA256",
        @"processGroup", @"descendantTerminationPolicy", @"rebuilt_scrubbed_environment", @"environmentPolicy", @"setrlimit", @"resourcePolicy", nil];
    if (!pr.launched) return PCAutoEnvironmentRefusal(@"PROCESS_LAUNCH_FAILED", PC_DISP_SCIENTIFIC, @"The bounded child process could not be launched.", nil);
    return PCAutoOK(@"bounded_child_execution", result);
}

- (void)dealloc
{
    [_workspaceRoot release];
    [_binaryLabManager release];
    [super dealloc];
}

@end
