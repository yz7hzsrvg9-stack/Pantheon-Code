#include "../Workspace/PCTextStreamCore.h"
#import "PCRuntimeManager.h"
#import "../BinaryLab/PCBoundedFileRead.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCRuntimeHistoryStore.h"
#import "PCCrashEvidenceStore.h"
#import "../Build/PCBuildHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"
#import "../Tools/PCRefusalDeclaration.h"
#include "../Changes/PCDurableFile.h"   /* W4LOW-01: retained log evidence is written by the one durable writer */
#include "../Stage16/PCFaultPoint.h"   /* Rev6 V1: Debug-only named fault points (0 in Release) */
#include <mach/mach_time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>

NSString *PCRuntimeManagerDidUpdateNotification =
    @"PCRuntimeManagerDidUpdateNotification";

@interface PCProcessLauncher (PCRuntimeCustody)
- (int)ownedProcessGroupState;
@end

static NSDictionary *PCRuntimeQualifiedPresentation(NSDictionary *record);

static const NSUInteger PCRuntimeTailMaximumBytes = (128U * 1024U);
static NSMutableDictionary *PCSharedRuntimeManagers = nil;

static NSData *PCRuntimeReadBoundRegularPrefix(NSString *path, NSUInteger maximumBytes)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long sourceBytes, targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U || maximumBytes == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }

    sourceBytes = (unsigned long long)opened.st_size;
    targetBytes = sourceBytes;
    if (targetBytes > (unsigned long long)maximumBytes) targetBytes = (unsigned long long)maximumBytes;
    if (targetBytes > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        return nil;
    }

    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            [data appendBytes:buffer length:(NSUInteger)count];
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != targetBytes) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSData dataWithData:data];
}

static NSData *PCRuntimeReadBoundTailSnapshot(NSString *path, unsigned long long maximumBytes)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long sourceBytes, startOffset, readStart, targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U || maximumBytes == 0ULL) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }

    sourceBytes = (unsigned long long)opened.st_size;
    startOffset = (sourceBytes > maximumBytes ? sourceBytes - maximumBytes : 0ULL);
    readStart=(startOffset>3ULL ? startOffset-3ULL : 0ULL);
    targetBytes = sourceBytes - readStart;
    if (targetBytes > (unsigned long long)NSUIntegerMax ||
        lseek(descriptor, (off_t)readStart, SEEK_SET) < 0) {
        (void)close(descriptor);
        return nil;
    }

    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            [data appendBytes:buffer length:(NSUInteger)count];
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        totalRead != targetBytes) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    NSUInteger cut=pc_ts_utf8_safe_tail_start([data bytes],[data length],(size_t)(startOffset-readStart));
    return [data subdataWithRange:NSMakeRange(cut,[data length]-cut)];
}

static unsigned long PCRuntimeReadBE32(const unsigned char *bytes)
{
    return (((unsigned long)bytes[0] << 24) |
            ((unsigned long)bytes[1] << 16) |
            ((unsigned long)bytes[2] << 8) |
            (unsigned long)bytes[3]);
}

static unsigned long PCRuntimeReadLE32(const unsigned char *bytes)
{
    return (((unsigned long)bytes[3] << 24) |
            ((unsigned long)bytes[2] << 16) |
            ((unsigned long)bytes[1] << 8) |
            (unsigned long)bytes[0]);
}

static NSString *PCRuntimeArchitectureName(unsigned long cpuType)
{
    if (cpuType == 7UL) return @"i386";
    if (cpuType == 0x01000007UL) return @"x86_64";
    if (cpuType == 18UL) return @"ppc";
    if (cpuType == 0x01000012UL) return @"ppc64";
    return [NSString stringWithFormat:@"cpu-type-%lu", cpuType];
}

@interface PCRuntimeManager (Private)
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts;
- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message;
- (NSDictionary *)hostFaultUnknown:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message;
- (NSDictionary *)declaredRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition records:(NSArray *)records message:(NSString *)message;
- (NSDictionary *)reservedLaunchLatestBuiltProductWithTaskIdentifier:(NSString *)taskIdentifier buildResult:(NSDictionary *)buildResult;
- (void)runLauncherThread:(NSDictionary *)context;
- (NSDictionary *)selectedRuntimeRecordWithHistory:(NSArray *)history;
- (void)monitorRuntimeThread:(NSDictionary *)context;
- (void)refreshCapturedOutputForIdentifier:(NSString *)identifier publish:(BOOL)publish;
- (void)appendData:(NSData *)data streamName:(NSString *)streamName;
- (void)finishRuntimeIdentifier:(NSString *)identifier processResult:(NSDictionary *)processResult;
- (void)publishUpdate;
- (void)publishUpdateOnMainThread;
- (NSString *)crashLogPathForApplicationName:(NSString *)applicationName startedAt:(NSDate *)startedAt processIdentifier:(int)processIdentifier;
- (NSDictionary *)targetCompatibilityForExecutablePath:(NSString *)executablePath;
- (NSData *)tailDataAtPath:(NSString *)path maximumBytes:(unsigned long long)maximumBytes;
- (NSString *)decodedTextForData:(NSData *)data;
- (NSString *)retainSystemLogEvidenceForRecord:(NSDictionary *)record detail:(NSString **)detail;
- (NSString *)retainApplicationLogEvidenceForRecord:(NSDictionary *)record;
- (NSString *)tailStringForData:(NSData *)data maximumCharacters:(NSUInteger)maximumCharacters active:(BOOL)active;
- (BOOL)runtimeRecordHasCurrentOwner:(NSDictionary *)record;
- (NSDictionary *)resolvedRuntimeRecordForCurrentOwner:(NSDictionary *)record;
@end

@implementation PCRuntimeManager

+ (PCRuntimeManager *)sharedManagerForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *canonical = [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonical length] == 0) return nil;

    PCRuntimeManager *manager = nil;
    @synchronized(self) {
        if (PCSharedRuntimeManagers == nil)
            PCSharedRuntimeManagers = [[NSMutableDictionary alloc] init];
        manager = [PCSharedRuntimeManagers objectForKey:canonical];
        if (manager == nil) {
            manager = [[[PCRuntimeManager alloc] initWithWorkspaceRoot:canonical] autorelease];
            if (manager != nil) [PCSharedRuntimeManagers setObject:manager forKey:canonical];
        }
    }
    return manager;
}

+ (void)terminateAllManagedProducts
{
    NSArray *managers = nil;
    @synchronized(self) { managers = [[PCSharedRuntimeManagers allValues] retain]; }
    NSEnumerator *enumerator = [managers objectEnumerator];
    PCRuntimeManager *manager = nil;
    while ((manager = [enumerator nextObject]) != nil) {
        if ([manager isRunning]) [manager terminateProduct];
    }
    [managers release];
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot = [workspaceRoot copy];
        _launcher = nil;
        _stdoutTailData = [[NSMutableData alloc] init];
        _stderrTailData = [[NSMutableData alloc] init];
        _stdoutReadOffset = 0;
        _stderrReadOffset = 0;
        _activeRecord = nil;
        _lastRuntimeRecord = nil;
        _unconfirmedRuntimeRecords = [[NSMutableDictionary alloc] init];
        _userTerminationRequested = NO;
        _timeoutTerminationRequested = NO;
        _watchdogWarningPublished = NO;
        _finishing = NO;
        _lastLivePublishReferenceTime = 0.0;
        _warningInterval = (5.0 * 60.0);
        /* Rev5 closure (owner decision: no arbitrary default command timeout): a launched product is not killed after a fixed time.  The
         * launch is asynchronous; the model (terminate_product) and the user stop it.  The long-running notice above is observation only.  A
         * positive interval is honoured only if a caller sets one explicitly. */
        _hardLimitInterval = 0.0;
    }
    return self;
}

- (NSString *)workspaceRoot { return _workspaceRoot; }

/* G5C16 R3 (provenance A.2 row; amend-provenance §3.2): the runtime's refusal families, thin wrappers over the
 * PCRefusalDeclaration constructors with emitter RUNTIME. */
- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message
{
    return PCRefusalModel(@"RUNTIME", code, provenance, disposition, message);
}

- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts
{
    return PCRefusalEnvironment(@"RUNTIME", code, disposition, message, facts);
}

- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message
{
    return PCRefusalHost(@"RUNTIME", code, invariant, facts, message);
}

/* The build store owns the factual reason. Keep the runtime's existing
 * refusal vocabulary while distinguishing damaged authority from a missing or
 * stale build and from an unclassified I/O failure. */
- (NSDictionary *)buildAuthorityRefusalForError:(NSError *)error defaultMessage:(NSString *)message
{
    NSString *text=(error!=nil ? [error localizedDescription] : message);
    if (![[error domain] isEqual:@"PantheonCode.BuildHistory"])
        return PCRefusalUnknown(@"RUNTIME", @"RUNTIME_BUILD_AUTHORITY_REQUIRED", text);
    NSInteger cause=[error code];
    if (cause==15 || cause==24 || cause==28)
        return [self hostFault:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_BUILD_HISTORY_READABLE"
                         facts:[NSDictionary dictionaryWithObject:[NSNumber numberWithInteger:cause] forKey:@"build_history_error"] message:text];
    if (cause==10 || cause==11 || cause==12 || cause==13 || cause==14 || cause==16 || cause==25 || cause==26 || cause==27)
        return [self modelRefusal:@"RUNTIME_BUILD_AUTHORITY_REQUIRED" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:text];
    return PCRefusalUnknown(@"RUNTIME", @"RUNTIME_BUILD_AUTHORITY_REQUIRED", text);
}

/* G5C16 S5/S6: a failed durable write does not prove nothing was written (the rename may have happened and only the directory sync failed), so
 * the host fault for a failed record write declares mutation UNKNOWN, not NONE. */
- (NSDictionary *)hostFaultUnknown:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message
{
    return PCRefusalHostWithMutation(@"RUNTIME", code, invariant, facts, PC_MUT_UNKNOWN, nil, message);
}

- (NSDictionary *)declaredRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition records:(NSArray *)records message:(NSString *)message
{
    return PCRefusalDeclared(@"RUNTIME", code, provenance, disposition, records, message);
}

- (BOOL)isRunning
{
    BOOL running = NO;
    @synchronized(self) {
        if (_activeRecord != nil && _launcher != nil) {
            NSString *state = [_activeRecord objectForKey:@"state"];
            running = ([state isEqualToString:@"LAUNCHING"] ||
                       [state isEqualToString:@"RUNNING"] ||
                       [state isEqualToString:@"RUNNING — LONG"]);
        }
    }
    return running;
}

- (BOOL)hasUnsettledRuntimeOperation
{
    BOOL unsettled;
    @synchronized(self) {
        NSDictionary *record=_lastRuntimeRecord;
        if (_activeRecord==nil && !_finishing && _launcher!=nil &&
            [[record objectForKey:@"launched"] boolValue] && [[record objectForKey:@"process_group_residual"] boolValue] &&
            [[record objectForKey:@"wait_status_lost"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"wait_status_lost"] boolValue] &&
            [[record objectForKey:@"termination_failed"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"termination_failed"] boolValue] &&
            [[record objectForKey:@"pipes_abandoned_after_leader_exit"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue] &&
            [[record objectForKey:@"stdout_log_complete"] boolValue] && [[record objectForKey:@"stderr_log_complete"] boolValue] &&
            [[record objectForKey:@"combined_log_complete"] boolValue] && [_launcher ownedProcessGroupState]==0) {
            NSMutableDictionary *settled=[NSMutableDictionary dictionaryWithDictionary:record];
            NSString *identifier=[record objectForKey:@"runtime_identifier"];
            [settled setObject:[NSNumber numberWithBool:NO] forKey:@"process_group_residual"];
            [settled setObject:[NSNumber numberWithBool:YES] forKey:@"process_tree_terminated"];
            [_lastRuntimeRecord release]; _lastRuntimeRecord=[settled copy];
            if ([[settled objectForKey:@"runtime_history_persisted"] boolValue]) [_unconfirmedRuntimeRecords removeObjectForKey:identifier];
            else [_unconfirmedRuntimeRecords setObject:settled forKey:identifier];
            [_launcher release]; _launcher=nil;
        }
        unsettled=(_activeRecord!=nil || _finishing || _launchReserved || _launcher!=nil);
    }
    return unsettled;
}

- (BOOL)hasUnsettledRuntimeOperationForTaskIdentifier:(NSString *)taskIdentifier
{
    BOOL owned=NO;
    if (![taskIdentifier isKindOfClass:[NSString class]] || [taskIdentifier length]==0U) return NO;
    @synchronized(self) {
        if ([self hasUnsettledRuntimeOperation]) {
            NSDictionary *record=(_activeRecord!=nil ? _activeRecord : ((_finishing || _launcher!=nil) ? _lastRuntimeRecord : nil));
            owned=(_launchReserved && [_launchReservedTaskIdentifier isEqual:taskIdentifier]) ||
                [[record objectForKey:@"task_identifier"] isEqual:taskIdentifier];
        }
    }
    return owned;
}

- (NSDictionary *)currentRuntimeRecord
{
    NSDictionary *record = nil;
    @synchronized(self) {
        if (_activeRecord != nil && !_finishing)
            record = [NSDictionary dictionaryWithDictionary:_activeRecord];
    }
    return [self resolvedRuntimeRecordForCurrentOwner:record];
}


- (NSArray *)runtimeHistoryWithFailure:(NSString **)failure
{
    NSString *readFailure=nil;
    NSArray *records=[PCRuntimeHistoryStore runtimeHistoryForWorkspaceRoot:_workspaceRoot failure:&readFailure];
    if (failure != NULL) *failure=readFailure;
    return (readFailure!=nil ? nil : records);
}

- (NSDictionary *)launchLatestBuiltProductWithTaskIdentifier:(NSString *)taskIdentifier
                                                  buildResult:(NSDictionary *)buildResult
{
    /* P4-02 (same shape as PCCommandRunner D18-06): admission and reservation are one atomic step.  Checking isRunning and
     * installing _activeRecord/_launcher were separate, so two callers (main window, tool executor) could both pass the check and
     * the first product would run unmanaged.  The reservation is held for the whole launch and released on every return. */
    NSDictionary *outcome = nil;
    BOOL busy=NO;
    @synchronized(self) {
        busy=[self hasUnsettledRuntimeOperation];
        if (!busy) { _launchReservedTaskIdentifier=[taskIdentifier copy]; _launchReserved=YES; }
    }
    if (busy) return [self modelRefusal:@"RUNTIME_ALREADY_RUNNING" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                                 message:@"A product from this workspace is already running."];
    @try {
        outcome = [self reservedLaunchLatestBuiltProductWithTaskIdentifier:taskIdentifier buildResult:buildResult];
    }
    @finally {
        @synchronized(self) { _launchReserved = NO; [_launchReservedTaskIdentifier release]; _launchReservedTaskIdentifier=nil; }
    }
    return outcome;
}

- (NSDictionary *)reservedLaunchLatestBuiltProductWithTaskIdentifier:(NSString *)taskIdentifier
                                                         buildResult:(NSDictionary *)buildResult
{
    BOOL workerLaunch=![NSThread isMainThread];
    mach_timebase_info_data_t waitTimebase;

    PCBuildHistoryStore *buildHistory = [[[PCBuildHistoryStore alloc]
        initWithWorkspaceRoot:_workspaceRoot] autorelease];
    NSError *buildAuthorityError = nil;
    NSDictionary *authoritativeBuild = nil;
    if ([buildResult isKindOfClass:[NSDictionary class]]) {
        id buildIdentifier = [buildResult objectForKey:@"build_identifier"];
        if (![buildIdentifier isKindOfClass:[NSString class]] || [(NSString *)buildIdentifier length] == 0U)
            return [self modelRefusal:@"RUNTIME_BUILD_AUTHORITY_REQUIRED" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"The supplied build result has no durable build identifier. Rebuild before launching it."];
        authoritativeBuild = [buildHistory authoritativeSuccessfulBuildRecordWithIdentifier:
            (NSString *)buildIdentifier error:&buildAuthorityError];
    }
    else if (buildResult == nil) {
        authoritativeBuild = [buildHistory latestAuthoritativeSuccessfulBuildRecordWithError:&buildAuthorityError];
    }
    else {
        return [self modelRefusal:@"RUNTIME_BUILD_AUTHORITY_REQUIRED" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"The supplied build result is not a valid durable build reference. Rebuild before launching it."];
    }
    if (authoritativeBuild == nil)
        return [self buildAuthorityRefusalForError:buildAuthorityError
            defaultMessage:@"Pantheon Code could not revalidate a durable successful build for launch."];

    NSDictionary *launchArtifact = [PCBuildHistoryStore revalidatedLaunchArtifactForBuildRecord:
        authoritativeBuild workspaceRoot:_workspaceRoot error:&buildAuthorityError];
    if (launchArtifact == nil)
        return [self buildAuthorityRefusalForError:buildAuthorityError
            defaultMessage:@"The durable build artifact can no longer be proven unchanged. Rebuild before launching it."];
    NSString *applicationPath = [launchArtifact objectForKey:@"application_path"];
    NSString *executablePath = [launchArtifact objectForKey:@"executable_path"];

    NSDictionary *compatibility =
        [self targetCompatibilityForExecutablePath:executablePath];
    NSString *compatibilityState = [compatibility objectForKey:@"state"];
    if ([compatibilityState isEqualToString:@"FAIL"]) {
        return PCRefusalWithExtras(
            [self environmentRefusal:@"RUNTIME_TARGET_INCOMPATIBLE" disposition:PC_DISP_SCIENTIFIC
                             message:[NSString stringWithFormat:
                @"Pantheon Code refused to launch the built product because target compatibility failed: %@",
                ([compatibility objectForKey:@"reason"] != nil
                    ? [compatibility objectForKey:@"reason"] : @"incompatible executable architecture")]
                               facts:nil],
            [NSDictionary dictionaryWithObject:compatibility forKey:@"target_compatibility"]);
    }

    if (workerLaunch && (mach_timebase_info(&waitTimebase)!=KERN_SUCCESS || waitTimebase.denom==0U || waitTimebase.numer==0U))
        return [self hostFault:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_MONOTONIC_CLOCK_AVAILABLE"
                         facts:[NSDictionary dictionaryWithObject:@"LAUNCH_ACKNOWLEDGEMENT" forKey:@"stage"]
                       message:@"The monotonic launch wait clock is unavailable; the product was not started."];

    NSString *logsRoot = [PCRuntimeHistoryStore runtimeLogsRoot];
    if ([logsRoot length] == 0)
        return [self hostFault:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"PRIVATE_RUNTIME_LOGS_DIRECTORY_WRITABLE"
                         facts:[NSDictionary dictionaryWithObject:@"RUNTIME_LOGS_ROOT" forKey:@"stage"]
                       message:@"Pantheon Code could not prepare its private RuntimeLogs directory."];

    NSString *runtimeIdentifier=PCIdentityMintAtRoot(@"RUNTIMESESSION",[PCRuntimeHistoryStore runtimeHistoryRoot]);
    if (runtimeIdentifier==nil)
        return [self hostFault:@"RUNTIME_IDENTITY_RESERVATION_FAILED" invariant:@"RUNTIME_SESSION_IDENTITY_RESERVED"
                         facts:[NSDictionary dictionaryWithObject:@"RUNTIME_IDENTITY" forKey:@"stage"]
                       message:@"Pantheon Code could not durably reserve a runtime session identifier."];

    NSString *stdoutPath = [logsRoot stringByAppendingPathComponent:[runtimeIdentifier stringByAppendingString:@".stdout.log"]];
    NSString *stderrPath = [logsRoot stringByAppendingPathComponent:[runtimeIdentifier stringByAppendingString:@".stderr.log"]];
    NSString *combinedPath = [logsRoot stringByAppendingPathComponent:[runtimeIdentifier stringByAppendingString:@".combined.log"]];

    NSDate *startedAt = [NSDate date];
    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        runtimeIdentifier, @"runtime_identifier",
        _workspaceRoot, @"workspace_root",
        applicationPath, @"application_path",
        [applicationPath lastPathComponent], @"application",
        executablePath, @"executable_path",
        startedAt, @"started_at",
        @"LAUNCHING", @"state",
        stdoutPath, @"stdout_log_path",
        stderrPath, @"stderr_log_path",
        combinedPath, @"combined_log_path",
        [NSNumber numberWithUnsignedLong:0], @"stdout_bytes",
        [NSNumber numberWithUnsignedLong:0], @"stderr_bytes",
        [NSNumber numberWithBool:NO], @"user_terminated",
        [NSNumber numberWithBool:NO], @"timed_out", nil];
    [record setObject:PCProcessIncarnationToken() forKey:@"owner_process_incarnation"];

    if (compatibility != nil)
        [record setObject:compatibility forKey:@"target_compatibility"];

    if ([taskIdentifier length] > 0) [record setObject:taskIdentifier forKey:@"task_identifier"];
    if ([authoritativeBuild isKindOfClass:[NSDictionary class]]) {
        NSArray *keys = [NSArray arrayWithObjects:@"log_path", @"project", @"configuration", @"target",
            @"resolved_target", @"architectures", @"recorded_at", @"output_artifact_state",
            @"output_artifact_proof", @"output_product_reference_name", @"output_target_identity",
            @"output_application_path", @"output_executable_path", @"output_executable_sha256", @"build_identifier", nil];
        NSEnumerator *e = [keys objectEnumerator]; NSString *key = nil;
        while ((key = [e nextObject]) != nil) {
            id value = [authoritativeBuild objectForKey:key];
            if (value != nil) [record setObject:value forKey:[@"build_" stringByAppendingString:key]];
        }
    }

    PCProcessLauncher *launcher = [[[PCProcessLauncher alloc] init] autorelease];
    @synchronized(self) {
        [_launcher release]; _launcher=[launcher retain];
        [_activeRecord release]; _activeRecord=[[NSMutableDictionary alloc] initWithDictionary:record];
        _userTerminationRequested=NO; _timeoutTerminationRequested=NO;
        _watchdogWarningPublished=NO; _finishing=NO;
        _lastLivePublishReferenceTime=[NSDate timeIntervalSinceReferenceDate];
    }

    NSError *initialHistoryError = nil;
    /* Rev6 V1 (R6-012): REV6.RUNTIME.LAUNCH_INITIAL_RECORD fails this write (Debug only): the launch returns through the production
     * refusal below and the P4-02 reservation must be released (@finally), so the next launch is not refused as already running. */
    if (PC_FAULT_FAILS("REV6.RUNTIME.LAUNCH_INITIAL_RECORD") ||
        ![PCRuntimeHistoryStore persistRuntimeRecord:record error:&initialHistoryError]) {
        @synchronized(self) {
            [_activeRecord release]; _activeRecord=nil;
            [_launcher release]; _launcher=nil;
        }
        NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"INITIAL_RUNTIME_HISTORY_RECORD", @"stage", runtimeIdentifier, @"runtime_identifier", nil];
        NSMutableDictionary *extras = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"launch_product", @"action", [NSNumber numberWithBool:NO], @"runtime_history_persisted", nil];
        if ([initialHistoryError localizedDescription] != nil) {
            [facts setObject:[initialHistoryError localizedDescription] forKey:@"persistence_error"];
            [extras setObject:[initialHistoryError localizedDescription] forKey:@"runtime_history_persistence_error"];
        }
        return PCRefusalWithExtras(
            [self hostFaultUnknown:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_LAUNCH_HISTORY_RECORD_DURABLE" facts:facts
                    message:@"Runtime launch was not started because its initial durable history record could not be committed."],
            extras);
    }

    @synchronized(self) {
        [_stdoutTailData setLength:0]; [_stderrTailData setLength:0];
        _stdoutReadOffset=0; _stderrReadOffset=0;
        if (_activeRecord!=nil) [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"runtime_history_persisted"];
    }

    NSDictionary *context = [NSDictionary dictionaryWithObjectsAndKeys:
        runtimeIdentifier, @"runtime_identifier",
        executablePath, @"executable_path",
        stdoutPath, @"stdout_log_path",
        stderrPath, @"stderr_log_path",
        combinedPath, @"combined_log_path",
        startedAt, @"started_at", nil];

    [NSThread detachNewThreadSelector:@selector(runLauncherThread:) toTarget:self withObject:context];
    [NSThread detachNewThreadSelector:@selector(monitorRuntimeThread:) toTarget:self withObject:context];

    /* Do not return a successful launch acknowledgement until fork/exec startup has begun. */
    unsigned int spin = 0;
    unsigned long long waitStarted=(workerLaunch ? mach_absolute_time() : 0ULL);
    while ((workerLaunch ? ((double)(mach_absolute_time()-waitStarted) * (double)waitTimebase.numer / (double)waitTimebase.denom < 30000000000.0) : spin<100U) && ![launcher isRunning]) {
        BOOL stillActive = NO;
        @synchronized(self) { stillActive = (_activeRecord != nil && _launcher == launcher); }
        if (!stillActive) break;
        [NSThread sleepForTimeInterval:0.01];
        spin++;
    }

    int pid = [launcher processIdentifier];
    /* Keep the decision and running publication ordered with finalization.
     * Once finish owns this identifier, no acknowledgement may replace it. */
    @synchronized(self) {
        if (!_finishing && _activeRecord != nil && _launcher == launcher &&
            [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:runtimeIdentifier]) {
            NSMutableDictionary *persistable;
            NSError *runningHistoryError = nil;
            BOOL runningHistoryPersisted;
            if (pid > 1) {
                [_activeRecord setObject:[NSNumber numberWithInt:pid] forKey:@"pid"];
                [_activeRecord setObject:@"RUNNING" forKey:@"state"];
                [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"launched"];
            }
            persistable = [NSMutableDictionary dictionaryWithDictionary:_activeRecord];
            [persistable removeObjectForKey:@"runtime_history_persisted"];
            [persistable removeObjectForKey:@"runtime_history_persistence_error"];
            runningHistoryPersisted = [PCRuntimeHistoryStore persistRuntimeRecord:persistable error:&runningHistoryError];
            [_activeRecord setObject:[NSNumber numberWithBool:runningHistoryPersisted] forKey:@"runtime_history_persisted"];
            if (!runningHistoryPersisted && [runningHistoryError localizedDescription] != nil)
                [_activeRecord setObject:[runningHistoryError localizedDescription] forKey:@"runtime_history_persistence_error"];
            else
                [_activeRecord removeObjectForKey:@"runtime_history_persistence_error"];
        }
    }
    [self publishUpdate];

    NSDictionary *current = [self currentRuntimeRecord];
    BOOL currentSuperseded=(workerLaunch && current!=nil && ![[current objectForKey:@"runtime_identifier"] isEqualToString:runtimeIdentifier]);
    if (current == nil || currentSuperseded || (workerLaunch && [[current objectForKey:@"state"] isEqualToString:@"LAUNCHING"])) {
        /* The product exited before the launch acknowledgement.  The run happened: finish persists its record (exit status,
         * signal, state), so the launch returns that completed record rather than refusing a run that completed.  finish
         * publishes it as _lastRuntimeRecord after the active record is released, so wait for that commit. */
        NSDictionary *finished = nil;
        BOOL superseded = currentSuperseded;
        unsigned int finalWait=0;
        while (finished == nil && !superseded &&
            (workerLaunch ? ((double)(mach_absolute_time()-waitStarted) * (double)waitTimebase.numer / (double)waitTimebase.denom < 30000000000.0) : finalWait++<100U)) {
            @synchronized(self) {
                if (_lastRuntimeRecord != nil &&
                    [[_lastRuntimeRecord objectForKey:@"runtime_identifier"] isEqualToString:runtimeIdentifier])
                    finished = [[_lastRuntimeRecord copy] autorelease];
                else if (_activeRecord != nil && !_finishing &&
                    (!workerLaunch || ![[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:runtimeIdentifier]))
                    superseded = YES;
            }
            if (finished == nil && !superseded) [NSThread sleepForTimeInterval:0.01];
        }
        if (finished == nil) {
            NSDictionary *historical=[PCRuntimeHistoryStore runtimeRecordWithIdentifier:runtimeIdentifier];
            NSString *state=[historical objectForKey:@"state"];
            if ([historical objectForKey:@"launched"]!=nil && ![state isEqualToString:@"LAUNCHING"] &&
                ![state isEqualToString:@"RUNNING"] && ![state isEqualToString:@"RUNNING — LONG"])
                finished=historical;
        }
        if (finished == nil)
            return [self hostFaultUnknown:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_LAUNCH_HISTORY_RECORD_DURABLE"
                                    facts:[NSDictionary dictionaryWithObject:runtimeIdentifier forKey:@"runtime_identifier"]
                                  message:@"The runtime launch outcome is not yet available."];
        if (![[finished objectForKey:@"launched"] boolValue] &&
            ![[finished objectForKey:@"runtime_history_persisted"] boolValue]) {
            NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:runtimeIdentifier,@"runtime_identifier",
                [NSNumber numberWithBool:NO],@"launched",nil];
            NSString *failure=[finished objectForKey:@"launch_error"];
            if ([failure isKindOfClass:[NSString class]] && [failure length]<=1024U) [facts setObject:failure forKey:@"launch_error"];
            return [self hostFaultUnknown:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_LAUNCH_HISTORY_RECORD_DURABLE"
                                    facts:facts message:@"The product did not launch, and its final runtime audit could not be confirmed."];
        }
        if (![[finished objectForKey:@"launched"] boolValue])
            return [self declaredRefusal:@"RUNTIME_LAUNCH_EXITED" provenance:PC_PROV_ENVIRONMENT disposition:PC_DISP_SCIENTIFIC
                                 records:[NSArray arrayWithObject:runtimeIdentifier]
                                 message:([finished objectForKey:@"launch_error"] ?: @"The built product could not be launched.")];
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok", @"launch_product", @"action", PCRuntimeQualifiedPresentation(finished), @"result", nil];
    }

    if ([[current objectForKey:@"state"] isEqualToString:@"LAUNCHING"])
        return [self hostFaultUnknown:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_LAUNCH_HISTORY_RECORD_DURABLE"
                                facts:[NSDictionary dictionaryWithObject:runtimeIdentifier forKey:@"runtime_identifier"]
                              message:@"The runtime launch is still awaiting confirmation."];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok", @"launch_product", @"action", PCRuntimeQualifiedPresentation(current), @"result", nil];
}

- (void)runLauncherThread:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSString *identifier = [context objectForKey:@"runtime_identifier"];
    PCProcessLauncher *launcher = nil;
    @synchronized(self) { launcher = [_launcher retain]; }

    NSDictionary *result = nil;
    if (launcher != nil) {
        result = [launcher runExecutable:[context objectForKey:@"executable_path"]
                               arguments:[NSArray array]
                        currentDirectory:_workspaceRoot
                           stdoutLogPath:[context objectForKey:@"stdout_log_path"]
                           stderrLogPath:[context objectForKey:@"stderr_log_path"]
                         combinedLogPath:[context objectForKey:@"combined_log_path"]
                                                   options:[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"terminate_residual_group"]];
    }
    if (result == nil)
        result = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"launched", @"Runtime launcher returned no result.", @"launch_error", [NSNumber numberWithInt:-1], @"exit_status", nil];

    [self refreshCapturedOutputForIdentifier:identifier publish:NO];
    [self finishRuntimeIdentifier:identifier processResult:result];
    [launcher release];
    [pool drain];
}

- (void)monitorRuntimeThread:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSString *identifier = [context objectForKey:@"runtime_identifier"];
    NSDate *startedAt = [context objectForKey:@"started_at"];

    while (YES) {
        BOOL active = NO;
        PCProcessLauncher *launcher = nil;
        @synchronized(self) {
            active = (!_finishing && _activeRecord != nil && [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]);
            launcher = [_launcher retain];
        }
        if (!active || launcher == nil) { [launcher release]; break; }

        int pid = [launcher processIdentifier];
        if (pid > 1) {
            @synchronized(self) {
                if (!_finishing && _activeRecord != nil && [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]) {
                    [_activeRecord setObject:[NSNumber numberWithInt:pid] forKey:@"pid"];
                    if ([[_activeRecord objectForKey:@"state"] isEqualToString:@"LAUNCHING"]) {
                        [_activeRecord setObject:@"RUNNING" forKey:@"state"];
                        [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"launched"];
                    }
                }
            }
        }

        [self refreshCapturedOutputForIdentifier:identifier publish:YES];

        BOOL terminateForTimeout = NO;
        BOOL publishWarning = NO;
        @synchronized(self) {
            if (!_finishing && _activeRecord != nil && [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]) {
                NSTimeInterval elapsed = [[NSDate date] timeIntervalSinceDate:startedAt];
                if (!_watchdogWarningPublished && pid > 1 && elapsed >= _warningInterval) {
                    _watchdogWarningPublished = YES;
                    [_activeRecord setObject:@"RUNNING — LONG" forKey:@"state"];
                    publishWarning = YES;
                }
                if (!_timeoutTerminationRequested && _hardLimitInterval > 0.0 && elapsed >= _hardLimitInterval) {
                    _timeoutTerminationRequested = YES;
                    [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"timed_out"];
                    terminateForTimeout = YES;
                }
            }
        }
        if (publishWarning) [self publishUpdate];
        if (terminateForTimeout) [launcher cancel];

        BOOL running = [launcher isRunning];
        [launcher release];
        if (!running) {
            /* Allow launcher thread to perform final residual drain and state commit. */
            [NSThread sleepForTimeInterval:0.10];
            @synchronized(self) {
                active = (!_finishing && _activeRecord != nil && [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]);
            }
            if (!active) break;
        }
        [NSThread sleepForTimeInterval:0.25];
    }
    [pool drain];
}

- (void)refreshCapturedOutputForIdentifier:(NSString *)identifier publish:(BOOL)publish
{
    unsigned int i;
    for (i=0; i<2; i++) {
        NSString *stream=(i==0 ? @"stdout" : @"stderr");
        NSString *pathKey=(i==0 ? @"stdout_log_path" : @"stderr_log_path");
        NSString *errorKey=(i==0 ? @"stdout_presentation_error" : @"stderr_presentation_error");
        NSString *availableKey=(i==0 ? @"stdout_presentation_available" : @"stderr_presentation_available");
        unsigned int chunks=0;
        while (chunks++<8U) {
            NSString *path=nil; unsigned long long offset=0;
            @synchronized(self) {
                if (_finishing || _activeRecord==nil || ![[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]) return;
                path=[[_activeRecord objectForKey:pathKey] copy];
                offset=(i==0 ? _stdoutReadOffset : _stderrReadOffset);
            }
            BOOL truncated=NO;
            unsigned long long size=0ULL;
            NSData *probe=PCBFRReadData(path,0ULL,0ULL,1ULL,YES,&size,NULL,NULL);
            if (probe!=nil && size>offset && size-offset>PCRuntimeTailMaximumBytes) {
                unsigned long long next=size-PCRuntimeTailMaximumBytes;
                unsigned long long readStart=(next>3ULL ? next-3ULL : 0ULL), observed=0ULL;
                unsigned long long boundaryLength=size-readStart;
                if (boundaryLength>7ULL) boundaryLength=7ULL;
                NSData *boundary=PCBFRReadData(path,readStart,boundaryLength,boundaryLength,NO,&observed,NULL,NULL);
                if (boundary==nil || observed!=size) probe=nil;
                else next=readStart+pc_ts_utf8_safe_tail_start([boundary bytes],[boundary length],(size_t)(next-readStart));
                @synchronized(self) {
                    unsigned long long current=(i==0 ? _stdoutReadOffset : _stderrReadOffset);
                    if (probe!=nil && !_finishing && _activeRecord!=nil && [[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier] && current==offset) {
                        NSString *countKey=(i==0 ? @"stdout_bytes" : @"stderr_bytes");
                        unsigned long long prior=[[_activeRecord objectForKey:countKey] unsignedLongLongValue];
                        [_activeRecord setObject:[NSNumber numberWithUnsignedLongLong:prior+(next-offset)] forKey:countKey];
                        [(i==0 ? _stdoutTailData : _stderrTailData) setLength:0U];
                        if (i==0) _stdoutReadOffset=next; else _stderrReadOffset=next;
                        offset=next;
                    }
                }
            }
            NSData *data=(probe!=nil ? PCBFRReadData(path,offset,0ULL,16ULL*1024ULL,YES,NULL,&truncated,NULL) : nil);
            BOOL failed=(data==nil);
            [path release];
            BOOL retry=NO, stale=NO;
            @synchronized(self) {
                if (_finishing || _activeRecord==nil || ![[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]) stale=YES;
                else if ((i==0 ? _stdoutReadOffset : _stderrReadOffset)!=offset) retry=YES;
                else if (failed) {
                    [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:availableKey];
                    [_activeRecord setObject:@"Captured output could not be read for presentation." forKey:errorKey];
                } else {
                    [self appendData:data streamName:stream];
                    if (i==0) _stdoutReadOffset=offset+[data length]; else _stderrReadOffset=offset+[data length];
                    [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:availableKey];
                    [_activeRecord removeObjectForKey:errorKey];
                }
            }
            if (stale) return;
            if (!retry && (!truncated || failed)) break;
        }
    }
    if (publish) [self publishUpdate];
}

- (void)appendData:(NSData *)data streamName:(NSString *)streamName
{
    if ([data length] == 0) return;
    @synchronized(self) {
        BOOL isStderr = [streamName isEqualToString:@"stderr"];
        NSMutableData *tail = (isStderr ? _stderrTailData : _stdoutTailData);
        [tail appendData:data];
        if ([tail length] > PCRuntimeTailMaximumBytes) {
            NSUInteger overflow = [tail length] - PCRuntimeTailMaximumBytes;
            NSUInteger cut=pc_ts_utf8_safe_tail_start([tail bytes],[tail length],overflow);
            [tail replaceBytesInRange:NSMakeRange(0, cut) withBytes:NULL length:0];
        }
        if (_activeRecord != nil) {
            NSString *key = (isStderr ? @"stderr_bytes" : @"stdout_bytes");
            unsigned long long prior = [[_activeRecord objectForKey:key] unsignedLongLongValue];
            [_activeRecord setObject:[NSNumber numberWithUnsignedLongLong:(prior + [data length])] forKey:key];
        }
    }
}

- (void)finishRuntimeIdentifier:(NSString *)identifier processResult:(NSDictionary *)processResult
{
    NSMutableDictionary *finalRecord = nil;
    @synchronized(self) {
        if (_finishing || _activeRecord == nil || ![[_activeRecord objectForKey:@"runtime_identifier"] isEqualToString:identifier]) return;
        _finishing = YES;
        NSDate *endedAt = [NSDate date];
        [_activeRecord setObject:endedAt forKey:@"ended_at"];
        NSDate *startedAt = [_activeRecord objectForKey:@"started_at"];
        if (startedAt != nil)
            [_activeRecord setObject:[NSNumber numberWithDouble:[endedAt timeIntervalSinceDate:startedAt]] forKey:@"duration_seconds"];

        id pidValue=[processResult objectForKey:@"pid"], launchedValue=[processResult objectForKey:@"launched"];
        BOOL launched = ([launchedValue isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)launchedValue)==CFBooleanGetTypeID() && [launchedValue boolValue]);
        BOOL processMaterial=(launched || ([pidValue isKindOfClass:[NSNumber class]] && [pidValue intValue]>1 &&
            ![[processResult objectForKey:@"exec_failed"] boolValue]));
        [_activeRecord setObject:[NSNumber numberWithBool:launched] forKey:@"launched"];
        id exitValue=[processResult objectForKey:@"exit_status"], signalValue=[processResult objectForKey:@"signal"], lostValue=[processResult objectForKey:@"wait_status_lost"];
        BOOL waitKnown=([lostValue isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)lostValue)==CFBooleanGetTypeID() && ![lostValue boolValue]);
        BOOL statusKnown=([exitValue isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)exitValue)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)exitValue) && [exitValue longLongValue]>=0 && [exitValue longLongValue]<=INT_MAX);
        int status=(statusKnown ? [exitValue intValue] : -1);
        int signalNumber=([signalValue isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signalValue)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)signalValue) && [signalValue longLongValue]>0 && [signalValue longLongValue]<=127 ? [signalValue intValue] : 0);
        if ([pidValue isKindOfClass:[NSNumber class]]) [_activeRecord setObject:pidValue forKey:@"pid"];
        if (launched && waitKnown && statusKnown) [_activeRecord setObject:[NSNumber numberWithInt:status] forKey:@"termination_status"];
        if (launched && waitKnown && signalNumber > 0) [_activeRecord setObject:[NSNumber numberWithInt:signalNumber] forKey:@"termination_signal"];
        id launchError = [processResult objectForKey:@"launch_error"];
        if ([launchError isKindOfClass:[NSString class]] && [launchError length] > 0) [_activeRecord setObject:launchError forKey:@"launch_error"];

        /* carry the launcher's launch / termination / process-tree
         * truth into the runtime record rather than discarding it. */
        BOOL waitStatusLost = !waitKnown;
        if ([lostValue isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)lostValue)==CFBooleanGetTypeID())
            [_activeRecord setObject:lostValue forKey:@"wait_status_lost"];
        NSArray *captureKeys = [NSArray arrayWithObjects:
            @"stdout_log_complete", @"stderr_log_complete", @"combined_log_complete",
            @"diagnostic_capture_complete", @"exec_failed", @"exec_errno",
            @"process_group_residual", @"process_tree_terminated", @"termination_failed", nil];
        NSEnumerator *captureEnumerator = [captureKeys objectEnumerator];
        NSString *captureKey = nil;
        while ((captureKey = [captureEnumerator nextObject]) != nil) {
            id value = [processResult objectForKey:captureKey];
            if ([value isKindOfClass:[NSNumber class]]) [_activeRecord setObject:value forKey:captureKey];
        }
        for (NSString *key in [NSArray arrayWithObjects:@"exec_failure_stage",@"wait_status_error",nil]) {
            id value=[processResult objectForKey:key];
            if ([value isKindOfClass:[NSString class]]) [_activeRecord setObject:value forKey:key];
        }

        NSString *crashPath = nil;
        if (launched && waitKnown && (signalNumber > 0 || (statusKnown && status != 0)) && !_userTerminationRequested && !_timeoutTerminationRequested) {
            crashPath = [self crashLogPathForApplicationName:[[_activeRecord objectForKey:@"application"] stringByDeletingPathExtension]
                                                   startedAt:startedAt
                                           processIdentifier:[[_activeRecord objectForKey:@"pid"] intValue]];
            if ([crashPath length] > 0) [_activeRecord setObject:crashPath forKey:@"crash_log_path"];
        }

        NSString *state = nil;
        /* P4-06: a stop the process survived is not TIMED_OUT/TERMINATED (the product may still be alive): the launcher's
         * termination_failed fact outranks the requested-stop states, as in PCCommandRunner. */
        if ([[processResult objectForKey:@"termination_failed"] boolValue] || (processMaterial && (!waitKnown || (!statusKnown && signalNumber == 0))) ||
            (processMaterial && ![[processResult objectForKey:@"process_tree_terminated"] boolValue])) state = @"TERMINATION_UNKNOWN";
        else if (_timeoutTerminationRequested) state = @"TIMED_OUT";
        else if (_userTerminationRequested) state = @"TERMINATED";
        else if (!launched) state = @"FAILED";
        else if (waitStatusLost) state = @"TERMINATION_UNKNOWN";
        else if (signalNumber > 0) state = @"CRASHED";
        else if (status == 0) state = @"EXITED";
        else state = @"FAILED";
        [_activeRecord setObject:state forKey:@"state"];

        finalRecord = [[NSMutableDictionary alloc] initWithDictionary:_activeRecord];
        if (!processMaterial || [[processResult objectForKey:@"process_tree_terminated"] boolValue]) {
            [_launcher release]; _launcher = nil;
        }
    }
    if (finalRecord != nil) {
        NSString *systemDetail = nil;
        NSString *systemEvidence = ([[finalRecord objectForKey:@"launched"] boolValue] ?
            [self retainSystemLogEvidenceForRecord:finalRecord detail:&systemDetail] : nil);
        if (systemDetail != nil) [finalRecord setObject:systemDetail forKey:@"message"];
        if ([systemEvidence length] > 0)
            [finalRecord setObject:systemEvidence forKey:@"system_log_evidence_path"];

        NSString *applicationEvidence = [self retainApplicationLogEvidenceForRecord:finalRecord];
        if ([applicationEvidence length] > 0)
            [finalRecord setObject:applicationEvidence forKey:@"application_log_evidence_path"];

        /* TERMINATION_TRUTH: a crash envelope asserts an observed
         * termination of an image that executed; never for a lost status. */
        BOOL abnormalTermination = ([[finalRecord objectForKey:@"launched"] boolValue] &&
            ![[finalRecord objectForKey:@"wait_status_lost"] boolValue] &&
            ![[finalRecord objectForKey:@"termination_failed"] boolValue] &&
            ![[finalRecord objectForKey:@"user_terminated"] boolValue] &&
            ![[finalRecord objectForKey:@"timed_out"] boolValue] &&
            ([[finalRecord objectForKey:@"termination_signal"] intValue] > 0 ||
             ([finalRecord objectForKey:@"termination_status"] != nil && [[finalRecord objectForKey:@"termination_status"] intValue] != 0)));
        NSError *finalHistoryError = nil;
        BOOL finalHistoryPersisted = NO;
        @synchronized([PCCrashEvidenceStore class]) {
        if (abnormalTermination) {
            NSString *crashIdentifier=PCIdentityMintAtRoot(@"CRASH",[PCCrashEvidenceStore crashEvidenceRoot]);
            NSMutableDictionary *crashEvidence = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                (crashIdentifier!=nil ? crashIdentifier : @""), @"crash_evidence_identifier",
                [NSDate date], @"created_at",
                @"RUNTIME_TERMINATION", @"source_kind",
                _workspaceRoot, @"workspace_root",
                @"PARTIAL", @"completeness",
                [NSNumber numberWithBool:YES], @"termination_observed",
                [NSArray arrayWithObjects:@"debugger_machine_state", @"faulting_instruction",
                    @"effective_address", @"loader_state", nil], @"missing_evidence", nil];
            NSArray *copyKeys = [NSArray arrayWithObjects:
                @"task_identifier", @"runtime_identifier", @"executable_path",
                @"termination_status", @"termination_signal", @"crash_log_path",
                @"system_log_evidence_path", @"application_log_evidence_path",
                @"target_compatibility", nil];
            NSEnumerator *copyEnumerator = [copyKeys objectEnumerator];
            NSString *copyKey = nil;
            while ((copyKey = [copyEnumerator nextObject]) != nil) {
                id value = [finalRecord objectForKey:copyKey];
                if (value != nil) [crashEvidence setObject:value forKey:copyKey];
            }
            id buildIdentifier = [finalRecord objectForKey:@"build_build_identifier"];
            if (buildIdentifier != nil) [crashEvidence setObject:buildIdentifier forKey:@"build_identifier"];
            id executableHash = [finalRecord objectForKey:@"build_output_executable_sha256"];
            if (executableHash != nil) [crashEvidence setObject:executableHash forKey:@"executable_sha256"];
            NSError *crashPersistenceError = nil;
            BOOL crashPersisted = (crashIdentifier!=nil &&
                [PCCrashEvidenceStore persistCrashEvidence:crashEvidence error:&crashPersistenceError]);
            [finalRecord setObject:[NSNumber numberWithBool:crashPersisted] forKey:@"crash_evidence_persisted"];
            if (crashPersisted)
                [finalRecord setObject:crashIdentifier forKey:@"crash_evidence_identifier"];
            else if (crashIdentifier==nil)
                [finalRecord setObject:@"RUNTIME_CRASH_IDENTITY_RESERVATION_FAILED" forKey:@"crash_evidence_persistence_error"];
            else if ([crashPersistenceError localizedDescription] != nil)
                [finalRecord setObject:[crashPersistenceError localizedDescription] forKey:@"crash_evidence_persistence_error"];
        }

        [finalRecord removeObjectForKey:@"runtime_history_persisted"];
        [finalRecord removeObjectForKey:@"runtime_history_persistence_error"];
        finalHistoryPersisted = [PCRuntimeHistoryStore persistRuntimeRecord:finalRecord error:&finalHistoryError];
        }
        [finalRecord setObject:[NSNumber numberWithBool:finalHistoryPersisted] forKey:@"runtime_history_persisted"];
        if (!finalHistoryPersisted && [finalHistoryError localizedDescription] != nil)
            [finalRecord setObject:[finalHistoryError localizedDescription] forKey:@"runtime_history_persistence_error"];
        else
            [finalRecord removeObjectForKey:@"runtime_history_persistence_error"];
        /* This is an in-memory custody fact, not a new history field. */
        if ([[processResult objectForKey:@"pipes_abandoned_after_leader_exit"] isKindOfClass:[NSNumber class]])
            [finalRecord setObject:[processResult objectForKey:@"pipes_abandoned_after_leader_exit"] forKey:@"pipes_abandoned_after_leader_exit"];
        @synchronized(self) {
            [_lastRuntimeRecord release];
            _lastRuntimeRecord = [finalRecord copy];
            [_activeRecord release]; _activeRecord = nil;
            if (finalHistoryPersisted && _launcher==nil) [_unconfirmedRuntimeRecords removeObjectForKey:identifier];
            else [_unconfirmedRuntimeRecords setObject:[NSDictionary dictionaryWithDictionary:finalRecord] forKey:identifier];
        }
        [self publishUpdate];
        [finalRecord release];
    }
    @synchronized(self) { _finishing = NO; }
}

/* Task Stop may only select the Runtime still owned by that exact task. */
- (NSDictionary *)terminateProductForTaskIdentifier:(NSString *)taskIdentifier
{
    PCProcessLauncher *launcher=nil;
    @synchronized(self) {
        NSDictionary *owned=(_activeRecord!=nil ? _activeRecord : _lastRuntimeRecord);
        if ([taskIdentifier isKindOfClass:[NSString class]] && [taskIdentifier length]>0U &&
            [[owned objectForKey:@"task_identifier"] isEqual:taskIdentifier] && _launcher!=nil) {
            if (_activeRecord!=nil && !_finishing) {
                _userTerminationRequested=YES;
                [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"user_terminated"];
            }
            launcher=[_launcher retain];
        }
    }
    if (launcher==nil) return nil;
    [launcher cancel]; [launcher release];
    [self publishUpdate];
    return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"ok"];
}

- (NSDictionary *)terminateProduct
{
    PCProcessLauncher *launcher = nil;
    @synchronized(self) {
        if (_launcher != nil) {
            if (_activeRecord!=nil && !_finishing) {
                _userTerminationRequested=YES;
                [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"user_terminated"];
            }
            launcher=[_launcher retain];
        }
    }
    if (launcher==nil) return [self modelRefusal:@"RUNTIME_NOT_RUNNING" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_SCIENTIFIC
                                         message:@"No Pantheon Code-managed product is currently running for this workspace."];
    [launcher cancel];
    [launcher release];
    [self publishUpdate];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok", @"terminate_product", @"action",
        [NSDictionary dictionaryWithObject:@"Process-group termination requested." forKey:@"message"], @"result", nil];
}

/* The filename, time and PID header select a candidate; PID reuse means
 * they do not prove the exact process incarnation. */
static BOOL PCRuntimeCrashLogNamesProcess(NSString *path, int processIdentifier)
{
    if (processIdentifier <= 0) return NO;
    NSData *head = PCRuntimeReadBoundRegularPrefix(path, 8192U);
    if ([head length] == 0U) return NO;
    NSString *text = [[[NSString alloc] initWithData:head encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:head encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text == nil) return NO;
    NSString *wanted = [NSString stringWithFormat:@"[%d]", processIdentifier];
    NSArray *lines = [text componentsSeparatedByString:@"\n"];
    NSEnumerator *e = [lines objectEnumerator]; NSString *line = nil;
    while ((line = [e nextObject]) != nil) {
        if (![line hasPrefix:@"Process:"]) continue;
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        return [trimmed hasSuffix:wanted];
    }
    return NO;
}

- (NSString *)crashLogPathForApplicationName:(NSString *)applicationName startedAt:(NSDate *)startedAt processIdentifier:(int)processIdentifier
{
    if ([applicationName length] == 0) return nil;
    NSString *crashRoot = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Logs/CrashReporter"];
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:crashRoot error:NULL];
    NSString *bestPath = nil; NSDate *bestDate = nil;
    NSEnumerator *e = [names objectEnumerator]; NSString *name = nil;
    while ((name = [e nextObject]) != nil) {
        if (![[name pathExtension] isEqualToString:@"crash"]) continue;
        if ([name rangeOfString:applicationName options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        NSString *path = [crashRoot stringByAppendingPathComponent:name];
        NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:NULL];
        NSDate *modified = [attributes objectForKey:NSFileModificationDate];
        if (modified == nil) continue;
        if (startedAt != nil && [modified compare:[[[NSDate alloc] initWithTimeInterval:-2.0 sinceDate:startedAt] autorelease]] == NSOrderedAscending) continue;
        if (!PCRuntimeCrashLogNamesProcess(path, processIdentifier)) continue;
        if (bestDate == nil || [modified compare:bestDate] == NSOrderedDescending) { bestDate = modified; bestPath = path; }
    }
    return bestPath;
}

- (NSDictionary *)targetCompatibilityForExecutablePath:(NSString *)executablePath
{
    NSData *data = PCRuntimeReadBoundRegularPrefix(executablePath, 8192U);
    if ([data length] < 8) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state",
            @"Executable header was too short to identify a Mach-O architecture.", @"reason",
            [NSArray array], @"architectures", nil];
    }

    const unsigned char *bytes = (const unsigned char *)[data bytes];
    NSUInteger length = [data length];
    unsigned long magic = PCRuntimeReadBE32(bytes);
    NSMutableArray *architectures = [NSMutableArray array];
    NSMutableArray *cpuTypes = [NSMutableArray array];

    if (magic == 0xcafebabeUL || magic == 0xcafebabfUL) {
        unsigned long count = PCRuntimeReadBE32(bytes + 4);
        NSUInteger archSize = (magic == 0xcafebabfUL ? 32U : 20U);
        NSUInteger offset = 8U;
        unsigned long i;
        if (count > 64UL) count = 64UL;
        for (i = 0; i < count; i++) {
            if (offset + 4U > length) break;
            unsigned long cpu = PCRuntimeReadBE32(bytes + offset);
            NSString *name = PCRuntimeArchitectureName(cpu);
            if (![architectures containsObject:name]) [architectures addObject:name];
            [cpuTypes addObject:[NSNumber numberWithUnsignedLong:cpu]];
            offset += archSize;
        }
    }
    else if (magic == 0xbebafecaUL || magic == 0xbfbafecaUL) {
        unsigned long count = PCRuntimeReadLE32(bytes + 4);
        NSUInteger archSize = (magic == 0xbfbafecaUL ? 32U : 20U);
        NSUInteger offset = 8U;
        unsigned long i;
        if (count > 64UL) count = 64UL;
        for (i = 0; i < count; i++) {
            if (offset + 4U > length) break;
            unsigned long cpu = PCRuntimeReadLE32(bytes + offset);
            NSString *name = PCRuntimeArchitectureName(cpu);
            if (![architectures containsObject:name]) [architectures addObject:name];
            [cpuTypes addObject:[NSNumber numberWithUnsignedLong:cpu]];
            offset += archSize;
        }
    }
    else if (magic == 0xfeedfaceUL || magic == 0xfeedfacfUL) {
        unsigned long cpu = PCRuntimeReadBE32(bytes + 4);
        [architectures addObject:PCRuntimeArchitectureName(cpu)];
        [cpuTypes addObject:[NSNumber numberWithUnsignedLong:cpu]];
    }
    else if (magic == 0xcefaedfeUL || magic == 0xcffaedfeUL) {
        unsigned long cpu = PCRuntimeReadLE32(bytes + 4);
        [architectures addObject:PCRuntimeArchitectureName(cpu)];
        [cpuTypes addObject:[NSNumber numberWithUnsignedLong:cpu]];
    }
    else {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state",
            @"Executable header was not a recognised Mach-O or universal-binary header.", @"reason",
            [NSArray array], @"architectures", nil];
    }

    if ([cpuTypes count] == 0) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state",
            @"No architecture slices could be read from the executable header.", @"reason",
            architectures, @"architectures", nil];
    }

#if defined(__ppc__) || defined(__POWERPC__)
    if ([cpuTypes containsObject:[NSNumber numberWithUnsignedLong:18UL]]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"PASS", @"state", @"ppc", @"required_architecture",
            @"The executable contains a 32-bit PowerPC slice for this Pantheon Code host.", @"reason",
            architectures, @"architectures", nil];
    }
    if ([cpuTypes containsObject:[NSNumber numberWithUnsignedLong:0x01000012UL]]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state", @"ppc", @"required_architecture",
            @"The executable is PowerPC-family but lacks a 32-bit ppc slice; Pantheon Code will allow launch but will not claim compatibility.", @"reason",
            architectures, @"architectures", nil];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"FAIL", @"state", @"ppc", @"required_architecture",
        @"The executable contains no PowerPC slice usable by this PowerPC Pantheon Code host.", @"reason",
        architectures, @"architectures", nil];
#elif defined(__i386__)
    if ([cpuTypes containsObject:[NSNumber numberWithUnsignedLong:7UL]]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"PASS", @"state", @"i386", @"required_architecture",
            @"The executable contains a 32-bit Intel slice for this Pantheon Code host.", @"reason",
            architectures, @"architectures", nil];
    }
    if ([cpuTypes containsObject:[NSNumber numberWithUnsignedLong:0x01000007UL]]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state", @"i386", @"required_architecture",
            @"The executable is Intel-family but lacks an i386 slice; host 64-bit execution capability has not been proven here.", @"reason",
            architectures, @"architectures", nil];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"FAIL", @"state", @"i386", @"required_architecture",
        @"The executable contains no Intel slice usable by this Intel Pantheon Code host.", @"reason",
        architectures, @"architectures", nil];
#else
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"INCONCLUSIVE", @"state",
        @"Pantheon Code could not identify its compile-time host architecture for a definitive compatibility decision.", @"reason",
        architectures, @"architectures", nil];
#endif
}

- (NSData *)tailDataAtPath:(NSString *)path maximumBytes:(unsigned long long)maximumBytes
{
    return PCRuntimeReadBoundTailSnapshot(path, maximumBytes);
}

- (NSString *)decodedTextForData:(NSData *)data
{
    if ([data length] == 0) return nil;
    NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil)
        text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return text;
}

- (NSString *)retainSystemLogEvidenceForRecord:(NSDictionary *)record detail:(NSString **)detail
{
    NSString *systemLog = @"/var/log/system.log";
    NSData *data = [self tailDataAtPath:systemLog maximumBytes:(512ULL * 1024ULL)];
    NSString *text;
    if (data == nil) { if (detail != NULL) *detail=@"System log source was unavailable or unreadable."; return nil; }
    if ([data length] == 0U) { if (detail != NULL) *detail=@"No matching lines in the bounded system log search."; return nil; }
    text = [self decodedTextForData:data];
    if (text == nil) { if (detail != NULL) *detail=@"System log source could not be decoded."; return nil; }

    NSString *application = [[record objectForKey:@"application"] stringByDeletingPathExtension];
    NSString *pidText = ([[record objectForKey:@"pid"] intValue] > 1
        ? [[record objectForKey:@"pid"] stringValue] : nil);
    NSMutableString *matches = [NSMutableString string];
    NSArray *lines = [text componentsSeparatedByString:@"\n"];
    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;
    while ((line = [enumerator nextObject]) != nil) {
        BOOL appMatch = ([application length] > 0 &&
            [line rangeOfString:application options:NSCaseInsensitiveSearch].location != NSNotFound);
        BOOL pidMatch = ([pidText length] > 0 &&
            [line rangeOfString:pidText].location != NSNotFound);
        if (appMatch || pidMatch) {
            [matches appendString:line];
            [matches appendString:@"\n"];
            if ([matches length] >= (128U * 1024U)) break;
        }
    }
    if ([matches length] == 0) { if (detail != NULL) *detail=@"No matching lines in the bounded system log search."; return nil; }

    NSString *identifier = [record objectForKey:@"runtime_identifier"];
    NSString *path = [[PCRuntimeHistoryStore runtimeLogsRoot]
        stringByAppendingPathComponent:[identifier stringByAppendingString:@".system-log-evidence.txt"]];
    NSString *header = [NSString stringWithFormat:
        @"Pantheon Code retained best-effort evidence from %@.\nQualification on real Leopard determines availability and usefulness.\n\n%@",
        systemLog, matches];
    {
        int writeStatus=PCDurableWriteObjectStatus(header,path);
        if (writeStatus == -1) { if (detail != NULL) *detail=@"System log candidate could not be retained."; return nil; }
        if (writeStatus == -2) { if (detail != NULL) *detail=@"System log candidate is visible but its retention is unconfirmed."; return path; }
    }
    if (detail != NULL) *detail=@"System log candidate retained; association is best effort.";
    return path;
}

- (NSString *)retainApplicationLogEvidenceForRecord:(NSDictionary *)record
{
    NSString *logsRoot = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Logs"];
    BOOL isDirectory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:logsRoot isDirectory:&isDirectory] || !isDirectory) return nil;

    NSString *application = [[record objectForKey:@"application"] stringByDeletingPathExtension];
    if ([application length] == 0) return nil;
    NSDate *startedAt = [record objectForKey:@"started_at"];
    NSDate *earliest = (startedAt != nil ? [[[NSDate alloc] initWithTimeInterval:-2.0 sinceDate:startedAt] autorelease] : nil);
    NSDirectoryEnumerator *enumerator = [[NSFileManager defaultManager] enumeratorAtPath:logsRoot];
    NSString *relative = nil;
    NSMutableString *evidence = [NSMutableString string];
    unsigned int inspected = 0;

    while ((relative = [enumerator nextObject]) != nil && inspected < 512U) {
        NSArray *components = [relative pathComponents];
        NSString *path = [logsRoot stringByAppendingPathComponent:relative];
        NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:NULL];
        NSString *type = [attributes objectForKey:NSFileType];
        if ([type isEqualToString:NSFileTypeDirectory]) {
            if ([components count] >= 3U) [enumerator skipDescendents];
            continue;
        }
        inspected++;
        if ([components count] > 3U) continue;
        if ([[relative lastPathComponent] rangeOfString:application options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        NSDate *modified = [attributes objectForKey:NSFileModificationDate];
        if (earliest != nil && modified != nil && [modified compare:earliest] == NSOrderedAscending) continue;
        NSString *text = [self decodedTextForData:[self tailDataAtPath:path maximumBytes:(64ULL * 1024ULL)]];
        if ([text length] == 0) continue;
        [evidence appendFormat:@"\n--- source: %@ ---\n%@\n", path, text];
        if ([evidence length] >= (256U * 1024U)) break;
    }
    if ([evidence length] == 0) return nil;

    NSString *identifier = [record objectForKey:@"runtime_identifier"];
    NSString *path = [[PCRuntimeHistoryStore runtimeLogsRoot]
        stringByAppendingPathComponent:[identifier stringByAppendingString:@".application-log-evidence.txt"]];
    NSString *header = [NSString stringWithFormat:
        @"Pantheon Code retained best-effort application-log evidence found beneath %@.\nPaths and log behaviour must be qualified on real Leopard.\n%@",
        logsRoot, evidence];
    if (!PCDurableWriteString(header, path, NSUTF8StringEncoding, NULL)) return nil;   /* W4LOW-01: temp + F_FULLFSYNC + rename + directory sync */
    return path;
}

- (NSString *)tailStringForData:(NSData *)data maximumCharacters:(NSUInteger)maximumCharacters active:(BOOL)active
{
    if (active) {
        NSUInteger complete=pc_ts_utf8_safe_prefix_length([data bytes],[data length]);
        if (complete<[data length]) data=[data subdataWithRange:NSMakeRange(0,complete)];
    }
    if ([data length] == 0) return @"";
    NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text == nil) return @"<runtime output is not valid UTF-8 or MacRoman text>";
    if (maximumCharacters > 0 && [text length] > maximumCharacters) {
        /* G5C16 O7: start the tail on a composed-character boundary (never inside a surrogate pair), keeping at most
         * maximumCharacters units. */
        NSUInteger cut = [text length] - maximumCharacters;
        NSRange composed = [text rangeOfComposedCharacterSequenceAtIndex:cut];
        if (composed.location != cut) cut = NSMaxRange(composed);
        return [text substringFromIndex:cut];
    }
    return text;
}

- (NSDictionary *)runtimeOutputWithMaximumCharacters:(NSUInteger)maximumCharacters
{
    NSString *historyFailure=nil;
    NSArray *history=[self runtimeHistoryWithFailure:&historyFailure];
    NSDictionary *record=[self selectedRuntimeRecordWithHistory:(historyFailure==nil ? history : nil)];
    NSString *identifier=[record objectForKey:@"runtime_identifier"];
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    BOOL running=NO;
    NSUInteger i;
    @synchronized(self) { running=([identifier isKindOfClass:[NSString class]] && [[_activeRecord objectForKey:@"runtime_identifier"] isEqual:identifier] && [self isRunning]); }
    [result setObject:[NSNumber numberWithBool:running] forKey:@"running"];
    if (![[record objectForKey:@"state"] isKindOfClass:[NSString class]]) [result setObject:@"UNKNOWN" forKey:@"state"];
    for (NSString *key in [NSArray arrayWithObjects:@"runtime_identifier",@"state",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",@"diagnostic_capture_complete",@"stdout_presentation_error",@"stderr_presentation_error",@"stdout_bytes",@"stderr_bytes",@"wait_status_lost",@"wait_status_error",@"exec_failure_stage",@"launch_error",@"termination_status",@"termination_signal",nil]) {
        id value=[record objectForKey:key]; if (value!=nil) [result setObject:value forKey:key];
    }
    for (i=0U;i<2U;i++) {
        NSString *stream=(i==0U ? @"stdout" : @"stderr");
        NSString *pathKey=(i==0U ? @"stdout_log_path" : @"stderr_log_path");
        NSString *availableKey=(i==0U ? @"stdout_presentation_available" : @"stderr_presentation_available");
        NSString *completeKey=(i==0U ? @"stdout_log_complete" : @"stderr_log_complete");
        NSString *countKey=(i==0U ? @"stdout_bytes" : @"stderr_bytes");
        NSData *buffer=nil;
        NSString *text=nil, *notice;
        id count=[record objectForKey:countKey], complete=[record objectForKey:completeKey];
        BOOL knownCount=([count isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)count)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)count) && [count longLongValue]>=0);
        BOOL completeCapture=([complete isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)complete)==CFBooleanGetTypeID() && [complete boolValue]);
        BOOL cut=NO, knownCut=NO;
        @synchronized(self) {
            NSDictionary *owner=(_activeRecord!=nil && [_activeRecord objectForKey:@"runtime_history_persisted"]!=nil ? _activeRecord : _lastRuntimeRecord);
            id available=[owner objectForKey:availableKey];
            if ([identifier isKindOfClass:[NSString class]] && [[owner objectForKey:@"runtime_identifier"] isEqual:identifier] &&
                [available isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)available)==CFBooleanGetTypeID() && [available boolValue])
                buffer=[[NSData alloc] initWithData:(i==0U ? _stdoutTailData : _stderrTailData)];
        }
        if (buffer!=nil) {
            NSString *full=[self tailStringForData:buffer maximumCharacters:0U active:running];
            text=[self tailStringForData:buffer maximumCharacters:maximumCharacters active:running];
            if (knownCount && completeCapture) { knownCut=YES; cut=([count unsignedLongLongValue]>[buffer length]); }
            if (maximumCharacters>0U && [full length]>maximumCharacters && completeCapture && knownCount) { knownCut=YES; cut=YES; }
            [buffer release];
        } else if ([identifier isKindOfClass:[NSString class]]) {
            NSString *full=[PCRuntimeHistoryStore logTextForRuntimeRecord:record key:pathKey maxBytes:(unsigned long long)PCRuntimeTailMaximumBytes];
            if (full!=nil) {
                NSData *data=[full dataUsingEncoding:NSUTF8StringEncoding];
                text=[self tailStringForData:data maximumCharacters:maximumCharacters active:NO];
                if (knownCount && completeCapture) { knownCut=YES; cut=([count unsignedLongLongValue]>(unsigned long long)PCRuntimeTailMaximumBytes); }
                if (maximumCharacters>0U && [full length]>maximumCharacters && completeCapture && knownCount) { knownCut=YES; cut=YES; }
            }
        }
        if (text==nil) {
            [result setObject:[NSString stringWithFormat:@"<%@ output unavailable>",stream] forKey:stream];
            [result setObject:[NSNumber numberWithBool:NO] forKey:availableKey];
            if ([result objectForKey:[stream stringByAppendingString:@"_presentation_error"]]==nil)
                [result setObject:@"Captured output is unavailable." forKey:[stream stringByAppendingString:@"_presentation_error"]];
            continue;
        }
        notice=(!completeCapture ? @"Retained capture is incomplete or unconfirmed; bounded preview and exact truncation unavailable." :
            (!knownCut ? @"Bounded preview; exact truncation is unavailable." : (cut ? @"Earlier output omitted from this bounded preview." : @"")));
        [result setObject:([notice length]>0U ? [NSString stringWithFormat:@"[%@]\n%@",notice,text] : text) forKey:stream];
        [result setObject:[NSNumber numberWithBool:YES] forKey:availableKey];
        if (knownCut) [result setObject:[NSNumber numberWithBool:cut] forKey:[stream stringByAppendingString:@"_presentation_truncated"]];
        else [result setObject:notice forKey:[stream stringByAppendingString:@"_presentation_error"]];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"get_runtime_output",@"action",result,@"result",nil];
}

/* A same-path retained Runtime row alone does not identify the current
 * history after Start Fresh. Join the producer's exact captured Build facts
 * to the existing owner-bound Build receipt in the current history. */
- (BOOL)runtimeRecordHasCurrentOwner:(NSDictionary *)record
{
    return ([self resolvedRuntimeRecordForCurrentOwner:record]!=nil);
}

- (NSDictionary *)resolvedRuntimeRecordForCurrentOwner:(NSDictionary *)record
{
    id identifier=[record objectForKey:@"build_build_identifier"];
    id recorded=[record objectForKey:@"build_recorded_at"];
    id digest=[record objectForKey:@"build_output_executable_sha256"];
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U ||
        ![recorded isKindOfClass:[NSDate class]] || ![digest isKindOfClass:[NSString class]] || [digest length]!=64U) return nil;
    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:_workspaceRoot] autorelease];
    NSDictionary *build=[store authoritativeSuccessfulBuildRecordWithIdentifier:identifier error:NULL];
    if (![[build objectForKey:@"workspace_root"] isEqual:_workspaceRoot] ||
        ![[build objectForKey:@"build_identifier"] isEqual:identifier] ||
        ![[build objectForKey:@"recorded_at"] isEqual:recorded] ||
        ![[build objectForKey:@"output_executable_sha256"] isEqual:digest]) return nil;
    NSString *oldRoot=[record objectForKey:@"workspace_root"];
    if ([oldRoot isEqual:_workspaceRoot]) return record;
    if (![oldRoot isKindOfClass:[NSString class]] || ![oldRoot isAbsolutePath] || ![oldRoot isEqual:[oldRoot stringByStandardizingPath]]) return nil;
    NSString *failure=nil; NSArray *previous=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:_workspaceRoot failure:&failure]; BOOL matched=NO;
    for (NSDictionary *entry in previous) if ([[entry objectForKey:@"canonicalWorkspaceRoot"] isEqual:oldRoot]) matched=YES;
    if (previous==nil || failure!=nil || !matched) return nil;
    NSString *prefix=([oldRoot isEqual:@"/"] ? oldRoot : [oldRoot stringByAppendingString:@"/"]);
    NSArray *keys=[NSArray arrayWithObjects:@"application_path",@"executable_path",nil];
    NSArray *buildKeys=[NSArray arrayWithObjects:@"output_application_path",@"output_executable_path",nil];
    NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:record];
    for (NSUInteger i=0U;i<[keys count];i++) {
        id path=[record objectForKey:[keys objectAtIndex:i]], key=[buildKeys objectAtIndex:i];
        if (![path isKindOfClass:[NSString class]] || ![path isEqual:[path stringByStandardizingPath]] || ![path hasPrefix:prefix] ||
            ![path isEqual:[record objectForKey:[@"build_" stringByAppendingString:key]]]) return nil;
        NSString *resolved=[_workspaceRoot stringByAppendingPathComponent:[path substringFromIndex:[prefix length]]];
        if (![resolved isEqual:[build objectForKey:key]]) return nil;
        [view setObject:resolved forKey:[keys objectAtIndex:i]];
        [view setObject:resolved forKey:[@"build_" stringByAppendingString:key]];
    }
    [view setObject:_workspaceRoot forKey:@"workspace_root"];
    [view removeObjectForKey:@"build_log_path"];
    return view;
}

/* Runtime history may predate typed wait evidence. Never present a sentinel
 * or an unobserved wait as a measured exit. */
static NSDictionary *PCRuntimeQualifiedPresentation(NSDictionary *record)
{
    NSMutableDictionary *view;
    id launched, lost, status, signal;
    BOOL observed;
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    view=[NSMutableDictionary dictionaryWithDictionary:record];
    {
        NSMutableString *detail=[NSMutableString string];
        id existing=[record objectForKey:@"message"];
        if ([existing isKindOfClass:[NSString class]]) [detail appendString:existing];
        if ([[record objectForKey:@"crash_log_path"] isKindOfClass:[NSString class]])
            [detail appendFormat:@" Crash log for Runtime %@ is a filename/PID/time candidate; exact process incarnation is not established.",[record objectForKey:@"runtime_identifier"]];
        if ([[record objectForKey:@"build_output_executable_sha256"] isKindOfClass:[NSString class]])
            [detail appendString:@" Executable path and hash were checked before launch; executed-image identity is not established."];
        if ([detail length]>0U) [view setObject:detail forKey:@"message"];
    }
    launched=[record objectForKey:@"launched"]; lost=[record objectForKey:@"wait_status_lost"];
    status=[record objectForKey:@"termination_status"]; signal=[record objectForKey:@"termination_signal"];
    observed=([launched isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)launched)==CFBooleanGetTypeID() && [launched boolValue] &&
        [lost isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)lost)==CFBooleanGetTypeID() && ![lost boolValue]);
    if (!observed || ![status isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)status)==CFBooleanGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)status) || [status longLongValue]<0 || [status longLongValue]>INT_MAX) [view removeObjectForKey:@"termination_status"];
    if (!observed || ![signal isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)signal)==CFBooleanGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)signal) || [signal longLongValue]<=0 || [signal longLongValue]>127) [view removeObjectForKey:@"termination_signal"];
    else [view removeObjectForKey:@"termination_status"];
    for (NSString *key in [NSArray arrayWithObjects:@"exec_failure_stage",@"wait_status_error",@"launch_error",@"stdout_presentation_error",@"stderr_presentation_error",nil]) {
        id value=[view objectForKey:key];
        if (value!=nil && ![value isKindOfClass:[NSString class]]) [view removeObjectForKey:key];
    }
    for (NSString *key in [NSArray arrayWithObjects:@"launched",@"wait_status_lost",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",@"diagnostic_capture_complete",@"stdout_presentation_available",@"stderr_presentation_available",nil]) {
        id value=[view objectForKey:key];
        if (value!=nil && (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFBooleanGetTypeID())) [view removeObjectForKey:key];
    }
    for (NSString *key in [NSArray arrayWithObjects:@"stdout_bytes",@"stderr_bytes",nil]) {
        id value=[view objectForKey:key];
        if (value!=nil && (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)value) || [value longLongValue]<0)) [view removeObjectForKey:key];
    }
    return view;
}

- (NSDictionary *)liveRuntimeRecord
{
    NSDictionary *record=nil;
    @synchronized(self) {
        NSDictionary *source=(_activeRecord!=nil && [_activeRecord objectForKey:@"runtime_history_persisted"]!=nil ? _activeRecord : _lastRuntimeRecord);
        if (source!=nil) {
            NSMutableDictionary *snapshot=[NSMutableDictionary dictionaryWithDictionary:source];
            if (_finishing) [snapshot setObject:[NSNumber numberWithBool:NO] forKey:@"runtime_history_persisted"];
            record=snapshot;
        }
    }
    return PCRuntimeQualifiedPresentation([self resolvedRuntimeRecordForCurrentOwner:record]);
}

- (NSArray *)unconfirmedRuntimeRecords
{
    NSArray *records; NSMutableArray *current=[NSMutableArray array];
    @synchronized(self) { records=[[_unconfirmedRuntimeRecords allValues] copy]; }
    for (NSDictionary *record in records) if ([self runtimeRecordHasCurrentOwner:record]) [current addObject:record];
    [records release];
    return current;
}

/* Select one exact owner for status and output. Unbound or ambiguous
 * retained history stays unavailable and is never promoted by date. */
- (NSDictionary *)selectedRuntimeRecordWithHistory:(NSArray *)history
{
    NSDictionary *record=[self liveRuntimeRecord];
    BOOL observed=NO;
    if (record!=nil) return record;
    @synchronized(self) { observed=(_activeRecord!=nil || _lastRuntimeRecord!=nil); }
    if (history==nil) return nil;
    if (!observed && [history count]==1U && [self runtimeRecordHasCurrentOwner:[history objectAtIndex:0]]) {
        NSMutableDictionary *historical=[NSMutableDictionary dictionaryWithDictionary:[history objectAtIndex:0]];
        NSString *state=[historical objectForKey:@"state"];
        if ([state isKindOfClass:[NSString class]] && ([state hasPrefix:@"RUNNING"] || [state isEqual:@"LAUNCHING"] || [state isEqual:@"STOPPING"])) {
            [historical setObject:@"UNKNOWN" forKey:@"state"]; [historical setObject:[NSNumber numberWithBool:NO] forKey:@"running"];
        }
        return PCRuntimeQualifiedPresentation([self resolvedRuntimeRecordForCurrentOwner:historical]);
    }
    if ([history count]>0U || observed) return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:[self isRunning]],@"running",@"UNKNOWN",@"state",@"Current runtime identity is unavailable; retained history remains available.",@"message",nil];
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"running",@"NO_RUNTIME",@"state",nil];
}

/* Coding presentation reads only the candidate selected by this runtime owner. */
- (NSDictionary *)codingPresentationForRuntimeEnvelope:(NSDictionary *)envelope
{
    NSDictionary *record=[envelope objectForKey:@"result"];
    NSString *path=[record objectForKey:@"crash_log_path"];
    if (![record isKindOfClass:[NSDictionary class]] || ![path isKindOfClass:[NSString class]]) return envelope;
    NSString *application=[record objectForKey:@"application"];
    NSDate *started=[record objectForKey:@"started_at"];
    id pid=[record objectForKey:@"pid"];
    NSString *selected=([application isKindOfClass:[NSString class]] && [started isKindOfClass:[NSDate class]] && [pid isKindOfClass:[NSNumber class]] ?
        [self crashLogPathForApplicationName:[application stringByDeletingPathExtension] startedAt:started processIdentifier:[pid intValue]] : nil);
    NSData *prefix=([selected isEqual:path] ? PCRuntimeReadBoundRegularPrefix(path,8192U) : nil);
    NSString *text=(prefix!=nil ? [[[NSString alloc] initWithData:prefix encoding:NSUTF8StringEncoding] autorelease] : nil);
    if (text==nil && prefix!=nil) text=[[[NSString alloc] initWithData:prefix encoding:NSMacOSRomanStringEncoding] autorelease];
    NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:record];
    if (text!=nil) [view setObject:text forKey:@"crash_log_candidate_text"];
    [view setObject:(text!=nil ? @"Bounded prefix of the selected filename/PID/time candidate; it may be incomplete." : @"Selected crash-log candidate is unavailable or unreadable.") forKey:@"crash_log_candidate_text_scope"];
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:envelope];
    [result setObject:view forKey:@"result"];
    return result;
}

- (NSDictionary *)runtimeStatus
{
    NSString *historyFailure=nil;
    NSArray *history=[self runtimeHistoryWithFailure:&historyFailure];
    NSDictionary *record=[self selectedRuntimeRecordWithHistory:(historyFailure==nil ? history : nil)];
    NSMutableDictionary *result;
    if (record==nil)
        return [self hostFault:@"RUNTIME_HOST_OPERATION_FAILED" invariant:@"RUNTIME_HISTORY_READABLE" facts:[NSDictionary dictionaryWithObject:(historyFailure ?: @"unknown") forKey:@"history_failure"] message:@"Retained runtime history could not be read."];
    result=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"get_runtime_status",@"action",record,@"result",nil];
    if (history==nil) [result setObject:(historyFailure ?: @"Retained runtime history is unavailable.") forKey:@"history_warning"];
    return result;
}

- (void)publishUpdate
{
    [self performSelectorOnMainThread:@selector(publishUpdateOnMainThread) withObject:nil waitUntilDone:NO];
}

- (void)publishUpdateOnMainThread
{
    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        _workspaceRoot, @"workspace_root", [NSNumber numberWithBool:[self isRunning]], @"running", nil];
    NSDictionary *record = [self liveRuntimeRecord];
    if (record != nil) [payload setObject:record forKey:@"record"];
    [[NSNotificationCenter defaultCenter] postNotificationName:PCRuntimeManagerDidUpdateNotification object:self userInfo:payload];
}

- (void)dealloc
{
    [_launcher cancel];
    [_workspaceRoot release];
    [_launcher release];
    [_stdoutTailData release];
    [_stderrTailData release];
    [_activeRecord release];
    [_lastRuntimeRecord release];
    [_unconfirmedRuntimeRecords release];
    [_launchReservedTaskIdentifier release];
    [super dealloc];
}

@end
