#import "PCEnvironmentInspector.h"
#import "../Process/PCProcessLauncher.h"
#include <sys/stat.h>
#include <errno.h>
#include <string.h>
#include <limits.h>
#import <CoreFoundation/CoreFoundation.h>

@implementation PCEnvironmentInspector

/* D18-17: a typed probe.  state is DETECTED, NOT_INSTALLED or PROBE_FAILED;
 * a probe failure is never reported as an absent tool.  D18-09: the probe
 * runs through the canonical process launcher (bounded, output drained). */
+ (NSDictionary *)probeTool:(NSString *)path arguments:(NSArray *)arguments
{
    struct stat st;
    int inquiryError;
    id exitStatus;
    BOOL exitObserved;
    int exitValue;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U || [path fileSystemRepresentation]==NULL)
        return [NSDictionary dictionaryWithObjectsAndKeys:@"PROBE_FAILED", @"state", @"", @"text", @"tool path is unavailable", @"reason", nil];
    if (lstat([path fileSystemRepresentation], &st)!=0) {
        inquiryError=errno;
        if (inquiryError==ENOENT || inquiryError==ENOTDIR)
            return [NSDictionary dictionaryWithObjectsAndKeys:@"NOT_INSTALLED", @"state", @"", @"text", nil];
        return [NSDictionary dictionaryWithObjectsAndKeys:@"PROBE_FAILED", @"state", @"", @"text",
            [NSString stringWithFormat:@"tool path could not be inspected (%s)",strerror(inquiryError)], @"reason", nil];
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:path])
        return [NSDictionary dictionaryWithObjectsAndKeys:@"PROBE_FAILED", @"state", @"", @"text", @"tool path is present but is not executable", @"reason", nil];

    NSDictionary *run = [PCProcessLauncher runCapturedExecutable:path
                                                       arguments:(arguments != nil ? arguments : [NSArray array])
                                                currentDirectory:@"/"
                                                         options:[NSDictionary dictionaryWithObjectsAndKeys:
                                                             [NSNumber numberWithDouble:30.0], @"timeout_seconds",
                                                             [NSNumber numberWithUnsignedLongLong:(1024ULL * 1024ULL)], @"output_limit_bytes",
                                                             [NSNumber numberWithBool:YES], @"owner_cancellation",
                                                             nil]];
    /* G5C10 F-3: an over-long or incompletely captured probe is PROBE_FAILED, never DETECTED with partial or empty text. */
    exitStatus=[run objectForKey:@"exit_status"];
    exitObserved=([exitStatus isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)exitStatus)==CFNumberGetTypeID() &&
        !CFNumberIsFloatType((CFNumberRef)exitStatus) && [exitStatus longLongValue]>=0 && [exitStatus longLongValue]<=INT_MAX);
    exitValue=(exitObserved ? [exitStatus intValue] : -1);
    if (![[run objectForKey:@"launched"] boolValue] || [[run objectForKey:@"cancelled"] boolValue] || [[run objectForKey:@"timed_out"] boolValue] ||
        [[run objectForKey:@"wait_status_lost"] boolValue] || !exitObserved || exitValue != 0 ||
        [[run objectForKey:@"output_limit_exceeded"] boolValue] || ![[run objectForKey:@"capture_complete"] boolValue]) {
        NSString *reason = [run objectForKey:@"launch_error"];
        if (reason == nil && [[run objectForKey:@"cancelled"] boolValue]) reason = @"probe cancelled";
        if (reason == nil && [[run objectForKey:@"timed_out"] boolValue]) reason = @"probe timed out";
        if (reason == nil && [[run objectForKey:@"wait_status_lost"] boolValue])
            reason = ([run objectForKey:@"wait_status_error"] ?: @"The probe wait status is unavailable; its outcome is unknown.");
        if (reason == nil && [[run objectForKey:@"output_limit_exceeded"] boolValue]) reason = @"CAPTURE_OUTPUT_LIMIT: probe output exceeded 1 MiB";
        if (reason == nil && ![[run objectForKey:@"capture_complete"] boolValue] && exitObserved && exitValue == 0)
            reason = [NSString stringWithFormat:@"CAPTURE_INCOMPLETE: probe output could not be captured completely (%@)",
                ([[run objectForKey:@"capture_failure_detail"] length] > 0U ? [run objectForKey:@"capture_failure_detail"] : @"UNREADABLE")];
        if (reason == nil && exitObserved)
            reason = [NSString stringWithFormat:@"probe exited with status %d", exitValue];
        if (reason == nil) reason = @"The probe outcome is unavailable.";
        return [NSDictionary dictionaryWithObjectsAndKeys:@"PROBE_FAILED", @"state", @"", @"text", reason, @"reason", nil];
    }

    NSMutableData *data = [NSMutableData dataWithData:[run objectForKey:@"stdout_data"]];
    [data appendData:[run objectForKey:@"stderr_data"]];
    NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil)
        text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    text = [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return [NSDictionary dictionaryWithObjectsAndKeys:@"DETECTED", @"state", (text != nil ? text : @""), @"text", nil];
}

static NSString *PCEnvironmentProbeText(NSDictionary *probe)
{
    NSString *state = [probe objectForKey:@"state"];
    if ([state isEqualToString:@"DETECTED"])
        return ([[probe objectForKey:@"text"] length] > 0 ? [probe objectForKey:@"text"] : @"Detected; version unavailable.");
    if ([state isEqualToString:@"PROBE_FAILED"])
        return [NSString stringWithFormat:@"Probe failed (%@)", [probe objectForKey:@"reason"]];
    return @"Not detected";
}

/* The architecture this binary was COMPILED for (a compile-time slice); on a universal build run under Rosetta or a different
 * slice it need not equal the host machine's CPU, so it is reported as "built_architecture", never as a detected host fact. */
+ (NSString *)hostArchitecture
{
#if defined(__ppc__)
    return @"PowerPC";
#elif defined(__i386__)
    return @"Intel i386";
#elif defined(__ppc64__)
    return @"PowerPC 64-bit";
#elif defined(__x86_64__)
    return @"Intel x86_64";
#elif defined(__arm64__) || defined(__aarch64__)
    return @"ARM 64-bit";
#else
    return @"Unknown architecture";   /* RC584 WO-09 (I-9.1): never asserts a width that is not established */
#endif
}

+ (void)invalidateEnvironmentInfo
{
    /* Class convenience calls have no retained snapshot. */
}

- (void)invalidateEnvironmentInfo
{
    @synchronized(self) {
        [_cachedInfo release];
        _cachedInfo = nil;
    }
}

+ (NSDictionary *)environmentInfo
{
    PCEnvironmentInspector *inspector = [[[self alloc] init] autorelease];
    return [inspector environmentInfo];
}

- (NSDictionary *)environmentInfo
{
    NSDictionary *answer = nil;

    @synchronized(self) {
        if (_cachedInfo == nil) {

        NSString *os =
            [[NSProcessInfo processInfo] operatingSystemVersionString];

        NSDictionary *xcodeProbe =
            [[self class] probeTool:@"/usr/bin/xcodebuild"
                  arguments:[NSArray arrayWithObject:@"-version"]];
        NSDictionary *gccProbe =
            [[self class] probeTool:@"/usr/bin/gcc"
                  arguments:[NSArray arrayWithObject:@"--version"]];
        NSString *xcode = PCEnvironmentProbeText(xcodeProbe);
        NSString *gcc = PCEnvironmentProbeText(gccProbe);
        /* A failed probe is not cached as the environment's truth. */
        BOOL cacheable = (![[xcodeProbe objectForKey:@"state"] isEqualToString:@"PROBE_FAILED"] &&
                          ![[gccProbe objectForKey:@"state"] isEqualToString:@"PROBE_FAILED"]);

        NSMutableArray *sdks = [NSMutableArray array];
        NSError *sdkError = nil;
        NSArray *sdkNames =
            [[NSFileManager defaultManager]
                contentsOfDirectoryAtPath:@"/Developer/SDKs"
                                    error:&sdkError];
        BOOL sdkMissing = (sdkNames == nil &&
            [[sdkError domain] isEqualToString:NSCocoaErrorDomain] &&
            [sdkError code] == NSFileReadNoSuchFileError);
        BOOL sdkFailed = (sdkNames == nil && !sdkMissing);
        if (sdkFailed) cacheable = NO;

        NSEnumerator *sdkEnumerator = [sdkNames objectEnumerator];
        NSString *sdkName = nil;

        while ((sdkName = [sdkEnumerator nextObject]) != nil) {
            if ([[sdkName pathExtension] isEqualToString:@"sdk"])
                [sdks addObject:sdkName];
        }

        [sdks sortUsingSelector:@selector(compare:)];

        NSMutableDictionary *info = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"Mac OS X 10.5.8 Leopard", @"default_host_assumption",
            @"Xcode 3.1.4", @"default_xcode_assumption",
            @"GCC-era Objective-C / C / C++; manual reference counting; ppc + i386 where project permits",
                @"default_toolchain_assumption",
            (os != nil ? os : @"Unknown"), @"detected_host_os",
            [NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]], @"snapshot_observed_at_unix",
            [[self class] hostArchitecture], @"built_architecture",   /* W2P1-07: the slice Pantheon was compiled for (compile-time), not a probe of the host */
            xcode, @"detected_xcode",
            gcc, @"detected_gcc",
            (sdkFailed ? @"PROBE_FAILED" : (sdkMissing ? @"NOT_INSTALLED" : @"DETECTED")), @"available_sdks_probe_state",
            [xcodeProbe objectForKey:@"state"], @"detected_xcode_probe_state",
            [gccProbe objectForKey:@"state"], @"detected_gcc_probe_state",
            nil];
        if (!sdkFailed) [info setObject:sdks forKey:@"available_sdks"];
        if (sdkFailed) [info setObject:(sdkError != nil ? [sdkError localizedDescription] : @"SDK directory read failed") forKey:@"available_sdks_probe_error"];
        NSDictionary *snapshot = [NSDictionary dictionaryWithDictionary:info];
        if (cacheable)
            _cachedInfo = [snapshot retain];
        answer = snapshot;
        }
        if (answer == nil)
            answer = [[_cachedInfo retain] autorelease];
    }
    return answer;
}

- (void)dealloc
{
    [_cachedInfo release];
    [super dealloc];
}

@end
