#import "PCBinaryLabObservationManager.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCRuntimeTraceAnalyzer.h"
#import "PCBinaryLabProcessRunner.h"
#import "PCPPCFailureClassifier.h"
#include "../Stage16/PCResourceLedgerCore.h"   /* G5C14b R-G1: pc_ra_call_limit */
#import "../Networking/PCWebResearchManager.h"
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#import "../Runtime/PCCrashEvidenceStore.h"
#import "../Tools/PCCommandPolicy.h"   /* Rev6 V1 (EX-01): the run_command argument path rule */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#import "PCBoundedFileRead.h"           /* R2 F-READ: the one failure-classifying bounded reader */
#include "../Epistemic/PCEvidenceIntegrityCore.h"   /* Rev6 V2: PCEHostArchitectureName (runtime host architecture, Rosetta-aware); moved from the retired discipline core */

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the OBSERVATION emitter family; the old untyped helper is deleted (G6). */
static NSDictionary *PCObsModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"OBSERVATION", code, provenance, disposition, message);
}

static NSDictionary *PCObsEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"OBSERVATION", code, disposition, message, facts);
}

static NSDictionary *PCObsHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"OBSERVATION", code, invariant, facts, message);
}

/* A failed owner claim may already have created a durable reservation. */
static NSDictionary *PCObsIdentityClaimFault(NSString *stage, NSString *message)
{
    return PCRefusalHostWithMutation(@"OBSERVATION", @"OBSERVATION_IDENTITY_UNAVAILABLE",
        @"OBSERVATION_OUTPUT_IDENTITY_RESERVED",
        [NSDictionary dictionaryWithObject:stage forKey:@"stage"],
        PC_MUT_UNKNOWN, nil, message);
}

static NSDictionary *PCObsStage(NSString *stage)
{
    return [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
}

#ifndef EBADARCH
#define EBADARCH 86   /* Darwin: bad CPU type in executable */
#endif

/* G5C16 B-7 (provenance B.1): the explicit errno table for an execve that never ran the target.  YES: the model chose a
 * non-executable, wrong-architecture or missing target (RUNTIME_OBSERVATION_TARGET_NOT_EXECUTED, MODEL_CHOICE, 3).
 * NO (ENOMEM, EAGAIN, EFAULT, EIO, EMFILE, ENFILE, ETXTBSY and every other value): process resources failed
 * (RUNTIME_OBSERVATION_HOST_LAUNCH_FAILED, HOST).
 * RC584 WO-14d (I-14.1): E2BIG is NOT in either group here.  On this path the argv is the model's `arguments` and the environment
 * is the small host-built DYLD set, so an E2BIG is the model's argument size and is refused as OBSERVATION_ARGUMENT_INVALID
 * naming `arguments` at the call site below (the other exec sites build argv entirely on the host and are unchanged). */
static BOOL PCObsExecErrnoIsTargetChoice(int execErrno)
{
    switch (execErrno) {
    case ENOEXEC: case EBADARCH: case EACCES: case ENOENT: case ENOTDIR: case ELOOP: case ENAMETOOLONG: case EPERM:
        return YES;
    default:
        return NO;
    }
}

static NSDictionary *PCObsOK(NSString *action, NSDictionary *result)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        action, @"action",
        (result != nil ? result : [NSDictionary dictionary]), @"result", nil];
}

static void PCAppendCanonicalBytes(NSMutableData *data, const char *prefix, NSData *payload)
{
    NSString *header = [NSString stringWithFormat:@"%s%lu:", prefix, (unsigned long)[payload length]];
    NSData *headerData = [header dataUsingEncoding:NSUTF8StringEncoding];
    [data appendData:headerData];
    [data appendData:payload];
    [data appendBytes:";" length:1U];
}

static void PCAppendCanonicalPlistObject(NSMutableData *data, id object)
{
    if (object == nil || object == [NSNull null]) {
        [data appendBytes:"Z;" length:2U];
        return;
    }
    if ([object isKindOfClass:[NSString class]]) {
        NSData *payload = [(NSString *)object dataUsingEncoding:NSUTF8StringEncoding];
        PCAppendCanonicalBytes(data, "S", (payload != nil ? payload : [NSData data]));
        return;
    }
    if ([object isKindOfClass:[NSNumber class]]) {
        NSString *typed = [NSString stringWithFormat:@"%s:%@", [(NSNumber *)object objCType], [(NSNumber *)object stringValue]];
        NSData *payload = [typed dataUsingEncoding:NSUTF8StringEncoding];
        PCAppendCanonicalBytes(data, "N", (payload != nil ? payload : [NSData data]));
        return;
    }
    if ([object isKindOfClass:[NSData class]]) {
        PCAppendCanonicalBytes(data, "B", (NSData *)object);
        return;
    }
    if ([object isKindOfClass:[NSArray class]]) {
        NSArray *array = (NSArray *)object;
        NSString *header = [NSString stringWithFormat:@"A%lu[", (unsigned long)[array count]];
        [data appendData:[header dataUsingEncoding:NSUTF8StringEncoding]];
        NSEnumerator *enumerator = [array objectEnumerator];
        id value = nil;
        while ((value = [enumerator nextObject]) != nil) PCAppendCanonicalPlistObject(data, value);
        [data appendBytes:"]" length:1U];
        return;
    }
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dictionary = (NSDictionary *)object;
        NSArray *keys = [[dictionary allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSString *header = [NSString stringWithFormat:@"D%lu{", (unsigned long)[keys count]];
        [data appendData:[header dataUsingEncoding:NSUTF8StringEncoding]];
        NSEnumerator *enumerator = [keys objectEnumerator];
        NSString *key = nil;
        while ((key = [enumerator nextObject]) != nil) {
            PCAppendCanonicalPlistObject(data, key);
            PCAppendCanonicalPlistObject(data, [dictionary objectForKey:key]);
        }
        [data appendBytes:"}" length:1U];
        return;
    }
    PCAppendCanonicalPlistObject(data, [object description]);
}

static NSString *PCSHA256Data(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    unsigned int i;
    if (data == nil) return @"";
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) sprintf(hex + i * 2U, "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static unsigned long PCObsRead32(const unsigned char *p, BOOL little)
{
    if (little) return ((unsigned long)p[0]) | ((unsigned long)p[1] << 8) | ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

static unsigned int PCObsRead16BE(const unsigned char *p)
{
    return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static NSString *PCSysctlString(const char *name)
{
    size_t size=0U, capacity;
    char *buffer; NSString *value;
    if (sysctlbyname(name,NULL,&size,NULL,0)!=0 || size==0U || size>65536U) return nil;
    capacity=size; buffer=(char *)calloc(capacity+1U,1U);
    if (buffer==NULL) return nil;
    if (sysctlbyname(name,buffer,&size,NULL,0)!=0 || size==0U || size>capacity || buffer[size-1U]!='\0' ||
        memchr(buffer,'\0',size-1U)!=NULL) { free(buffer); return nil; }
    value=[NSString stringWithUTF8String:buffer];
    free(buffer);
    return value;
}


static BOOL PCObsParseTargetWord(NSString *text, PCTargetUInt32 *outValue)
{
    const char *raw;
    char *end = NULL;
    unsigned long long parsed;
    if (outValue == NULL || ![text isKindOfClass:[NSString class]] || [text length] == 0U) return NO;
    raw = [text UTF8String];
    if (raw == NULL || *raw == '\0') return NO;
    parsed = strtoull(raw, &end, 0);
    if (end == raw || end == NULL || *end != '\0' || parsed > 0xffffffffULL) return NO;
    *outValue = (PCTargetUInt32)parsed;
    return YES;
}

static NSString *PCEnvironmentKindForModel(NSString *model)
{
    NSString *lower = ([model isKindOfClass:[NSString class]] ? [model lowercaseString] : @"");
    if ([lower rangeOfString:@"qemu"].location != NSNotFound ||
        [lower rangeOfString:@"vmware"].location != NSNotFound ||
        [lower rangeOfString:@"virtualbox"].location != NSNotFound ||
        [lower rangeOfString:@"parallels"].location != NSNotFound) return @"EMULATED";
    return @"UNRESOLVED_NATIVE_ENVIRONMENT";
}

static NSNumber *PCSysctlUnsignedLongLong(const char *name)
{
    unsigned long long value=0ULL;
    size_t size=sizeof(value);
    if (sysctlbyname(name,&value,&size,NULL,0)!=0) return nil;
    if (size==sizeof(unsigned int)) {
        unsigned int small=0U; memcpy(&small,&value,sizeof(small));
        return [NSNumber numberWithUnsignedInt:small];
    }
    if (size!=sizeof(value)) return nil;
    return [NSNumber numberWithUnsignedLongLong:value];
}

static BOOL PCDataContainsASCIIString(NSData *data, NSString *string)
{
    NSData *needle = [string dataUsingEncoding:NSASCIIStringEncoding];
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    const unsigned char *nbytes = (const unsigned char *)[needle bytes];
    NSUInteger length = [data length], nlen = [needle length], i;
    if (nlen == 0U || length < nlen) return NO;
    for (i = 0U; i + nlen <= length; i++) if (memcmp(bytes + i, nbytes, nlen) == 0) return YES;
    return NO;
}

static NSArray *PCObservedDyldVariables(void)
{
    return [NSArray arrayWithObjects:
        @"DYLD_PRINT_LIBRARIES", @"DYLD_PRINT_BINDINGS", @"DYLD_PRINT_APIS",
        @"DYLD_PRINT_ENV", @"DYLD_PRINT_SEGMENTS", @"DYLD_PRINT_INITIALIZERS",
        @"DYLD_PRINT_OPTS", @"DYLD_PRINT_OPTIONS", @"DYLD_PRINT_WARNINGS",
        @"DYLD_PRINT_STATISTICS", @"DYLD_PRINT_REBASINGS", nil];
}

/* Rev6 V6 (B-08): the observed target gets the allowlist only.  Every DYLD_* variable inherited from Pantheon's own environment
 * (DYLD_INSERT_LIBRARIES, DYLD_LIBRARY_PATH, DYLD_FRAMEWORK_PATH, DYLD_IMAGE_SUFFIX set by an Xcode debug launch, ...) is removed:
 * it would change what the loader does for the target, so the observation would not be of the target's own load (A2), and a
 * library path or insertion inherited from the host is code the model never chose (A3).  The diagnostic variables the call asks
 * for are added afterwards by the caller.  The removed names are reported (*removedNames). */
static NSMutableDictionary *PCSafeRuntimeEnvironment(BOOL *removedInsertLibraries, NSMutableArray *removedNames)
{
    NSDictionary *source = [[NSProcessInfo processInfo] environment];
    NSMutableDictionary *safe = [NSMutableDictionary dictionary];
    NSArray *safeKeys = [NSArray arrayWithObjects:@"PATH",@"HOME",@"TMPDIR",@"USER",@"LOGNAME",@"SHELL",@"LANG",@"LC_ALL",@"LC_CTYPE",@"__CF_USER_TEXT_ENCODING",nil];
    NSEnumerator *enumerator = [safeKeys objectEnumerator];
    NSString *key;
    if (removedInsertLibraries != NULL) *removedInsertLibraries = NO;
    while ((key = [enumerator nextObject]) != nil) {
        id value = [source objectForKey:key];
        if ([value isKindOfClass:[NSString class]]) [safe setObject:value forKey:key];
    }
    enumerator = [[source allKeys] objectEnumerator];
    while ((key = [enumerator nextObject]) != nil) {
        id value;
        if (![key hasPrefix:@"DYLD_"]) continue;
        if ([key isEqualToString:@"DYLD_INSERT_LIBRARIES"] && removedInsertLibraries != NULL) *removedInsertLibraries = YES;
        value = [source objectForKey:key];
        if ([value isKindOfClass:[NSString class]] && removedNames != nil) [removedNames addObject:key];
    }
    [removedNames sortUsingSelector:@selector(compare:)];
    if ([safe objectForKey:@"PATH"] == nil) [safe setObject:@"/usr/bin:/bin:/usr/sbin:/sbin" forKey:@"PATH"];
    if ([safe objectForKey:@"LANG"] == nil) [safe setObject:@"C" forKey:@"LANG"];
    return safe; /* SAFE_RUNTIME_ENV_ALLOWLIST; INHERITED_DYLD_ENV_REMOVED */
}

static char **PCStringArrayCreate(NSArray *values)
{
    NSUInteger count = [values count];
    char **result = (char **)calloc(count + 1U, sizeof(char *));
    NSUInteger i;
    if (result == NULL) return NULL;
    for (i = 0U; i < count; i++) {
        NSString *s = [values objectAtIndex:i];
        const char *utf8;
        if (![s isKindOfClass:[NSString class]]) {   /* G5C16 R6 (mechanisms §2.4): never send -UTF8String to a non-string */
            NSUInteger j;
            for (j = 0U; j < i; j++) free(result[j]);
            free(result);
            return NULL;
        }
        utf8 = [s UTF8String];
        if (utf8 == NULL) utf8 = "";
        result[i] = strdup(utf8);
        if (result[i] == NULL) {
            NSUInteger j;
            for (j = 0U; j < i; j++) free(result[j]);
            free(result);
            return NULL;
        }
    }
    result[count] = NULL;
    return result;
}

static void PCStringArrayFree(char **values)
{
    unsigned int i = 0U;
    if (values == NULL) return;
    while (values[i] != NULL) { free(values[i]); i++; }
    free(values);
}

/* R2 F-READ: the shared reader (truncating at maxBytes).  failure (may be NULL) says why a read failed, for PCBFRFailureRefusal. */
static NSData *PCReadBoundedFileFailure(NSString *path, unsigned long maxBytes, BOOL *truncated, NSString **sourceHash, pc_bfr_failure *failure)
{
    NSData *data;
    if (sourceHash != NULL) *sourceHash = nil;
    data = PCBFRReadData(path, 0ULL, 0ULL, (unsigned long long)maxBytes, YES, NULL, truncated, failure);
    if (data != nil && sourceHash != NULL) *sourceHash = PCSHA256Data(data);
    return data;
}

static NSData *PCReadBoundedFile(NSString *path, unsigned long maxBytes, BOOL *truncated, NSString **sourceHash)
{
    return PCReadBoundedFileFailure(path, maxBytes, truncated, sourceHash, NULL);
}


/* Hardware output must be the same object the runner opened, not merely the current name. */
static NSData *PCObsReadBoundRunnerOutput(NSString *path, unsigned long long expectedDev, unsigned long long expectedIno, size_t maximum, BOOL *truncated, pc_bfr_failure *failure)
{
    struct stat before, opened, after, named; int fd=-1; unsigned char *bytes=NULL;
    size_t wanted, done=0U;
    if (truncated!=NULL) *truncated=NO;
    if (failure!=NULL) *failure=PC_BFR_IO;
    if (lstat([path fileSystemRepresentation],&before)!=0) {
        if (failure!=NULL) *failure=pc_bfr_failure_for_lstat_errno(errno); return nil;
    }
    if (!S_ISREG(before.st_mode) || (unsigned long long)before.st_dev!=expectedDev || (unsigned long long)before.st_ino!=expectedIno) {
        if (failure!=NULL) *failure=PC_BFR_UNSTABLE; return nil;
    }
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) { if (failure!=NULL) *failure=pc_bfr_failure_for_open_errno(errno); return nil; }
    if (fstat(fd,&opened)!=0) goto done;
    if (!S_ISREG(opened.st_mode) || opened.st_size<0 || (unsigned long long)opened.st_dev!=expectedDev ||
        (unsigned long long)opened.st_ino!=expectedIno || opened.st_dev!=before.st_dev || opened.st_ino!=before.st_ino ||
        opened.st_size!=before.st_size || opened.st_mtimespec.tv_sec!=before.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=before.st_mtimespec.tv_nsec ||
        opened.st_ctimespec.tv_sec!=before.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=before.st_ctimespec.tv_nsec) {
        if (failure!=NULL) *failure=PC_BFR_UNSTABLE; goto done;
    }
    wanted=((unsigned long long)opened.st_size>maximum ? maximum : (size_t)opened.st_size);
    if (truncated!=NULL) *truncated=((unsigned long long)opened.st_size>maximum);
    bytes=(unsigned char *)malloc(wanted>0U?wanted:1U);
    if (bytes==NULL) { if (failure!=NULL) *failure=PC_BFR_HOST_RESOURCE; goto done; }
    while (done<wanted) {
        ssize_t count=read(fd,bytes+done,wanted-done);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) { if (failure!=NULL) *failure=(count==0?PC_BFR_UNSTABLE:PC_BFR_IO); goto done; }
        done+=(size_t)count;
    }
    if (fstat(fd,&after)!=0) goto done;
    if (lstat([path fileSystemRepresentation],&named)!=0) {
        if (failure!=NULL) *failure=(errno==ENOENT || errno==ENOTDIR ? PC_BFR_UNSTABLE : pc_bfr_failure_for_lstat_errno(errno));
        goto done;
    }
    if (!S_ISREG(after.st_mode) || !S_ISREG(named.st_mode) || after.st_dev!=opened.st_dev || after.st_ino!=opened.st_ino ||
        named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino || after.st_size!=opened.st_size || named.st_size!=opened.st_size ||
        after.st_mtimespec.tv_sec!=opened.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec!=opened.st_mtimespec.tv_nsec ||
        after.st_ctimespec.tv_sec!=opened.st_ctimespec.tv_sec || after.st_ctimespec.tv_nsec!=opened.st_ctimespec.tv_nsec ||
        named.st_mtimespec.tv_sec!=opened.st_mtimespec.tv_sec || named.st_mtimespec.tv_nsec!=opened.st_mtimespec.tv_nsec ||
        named.st_ctimespec.tv_sec!=opened.st_ctimespec.tv_sec || named.st_ctimespec.tv_nsec!=opened.st_ctimespec.tv_nsec) {
        if (failure!=NULL) *failure=PC_BFR_UNSTABLE; goto done;
    }
    if (close(fd)!=0) { fd=-1; goto done; } fd=-1;
    if (failure!=NULL) *failure=PC_BFR_OK;
    NSData *data=[NSData dataWithBytesNoCopy:bytes length:done freeWhenDone:YES];
    if (data!=nil) return data;
    if (failure!=NULL) *failure=PC_BFR_HOST_RESOURCE;
done:
    if (fd>=0) close(fd);
    if (bytes!=NULL) free(bytes);
    return nil;
}

static NSData *PCObsReadRunnerOutput(NSString *path, const PCBinaryLabProcessResult *run, BOOL *truncated, pc_bfr_failure *failure)
{
    return PCObsReadBoundRunnerOutput(path,run->stdoutDev,run->stdoutIno,1024U*1024U,truncated,failure);
}

/* F3b-007: a model-reachable property list (bundle Info.plist, SystemVersion.plist under a chosen root) is parsed
 * under the same 2 MiB input bound the reconstruction manager applies to its plists (A1 size limit), not the ~0UL
 * sentinel, which allocated and parsed a file of any size.  An oversize plist reads as absent (nil), as before. */
#ifndef PC_BOUND_PROPERTY_LIST_BYTES
#define PC_BOUND_PROPERTY_LIST_BYTES (2UL * 1024UL * 1024UL)
#endif
static NSDictionary *PCReadBoundDictionaryPropertyList(NSString *path)
{
    BOOL truncated = NO;
    NSData *data = PCReadBoundedFile(path, PC_BOUND_PROPERTY_LIST_BYTES, &truncated, NULL);
    if (data == nil || truncated) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

/* Rev5 PV-01 (family): every observation this host runs on itself is host-run evidence, whatever the tool.  One constructor
 * of the provenance keys (observationEnvironmentClass, observationEnvironment, observationHostProductVersion,
 * observationHostArchitecture, targetNativeRuntimeEvidence); recordAgentToolEvidence copies the class into the evidence
 * details and the one gate (PCEHostObservationAdmissible, PCEHostObservationArchitectureAdmissible) applies to it.  Used by the DYLD run,
 * the DTrace capability probe and the hardware profile (sysctl, ioreg, kextstat on this host). */
static NSDictionary *PCObsHostProvenance(void)
{
    NSDictionary *hostVersion = PCReadBoundDictionaryPropertyList(@"/System/Library/CoreServices/SystemVersion.plist");
    NSString *hostProduct = ([[hostVersion objectForKey:@"ProductVersion"] isKindOfClass:[NSString class]] ? [hostVersion objectForKey:@"ProductVersion"] : @"unknown");
    NSString *hostBuild = ([[hostVersion objectForKey:@"ProductBuildVersion"] isKindOfClass:[NSString class]] ? [hostVersion objectForKey:@"ProductBuildVersion"] : @"unknown");
    NSString *hostArchitecture = [NSString stringWithUTF8String:PCEHostArchitectureName()];   /* Rev6 V2: not the compile-time slice */
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"PANTHEON_HOST", @"observationEnvironmentClass",
        [NSString stringWithFormat:@"PANTHEON_HOST Mac OS X %@ (%@) %@", hostProduct, hostBuild, hostArchitecture], @"observationEnvironment",
        hostProduct, @"observationHostProductVersion",
        hostBuild, @"observationHostBuildVersion",
        hostArchitecture, @"observationHostArchitecture",
        [NSNumber numberWithBool:NO], @"targetNativeRuntimeEvidence",
        [NSString stringWithFormat:@"This observation was made on the Pantheon host (Mac OS X %@ %@, %@), not on the target system. It shows host behaviour only and does not establish target-native behaviour. For target-native evidence use binary_lab_request_external_evidence.", hostProduct, hostBuild, hostArchitecture], @"observationEnvironmentLimitation",
        nil];
}

static NSDictionary *PCObsWithHostProvenance(NSDictionary *payload)
{
    NSMutableDictionary *tagged = [NSMutableDictionary dictionaryWithDictionary:PCObsHostProvenance()];
    [tagged addEntriesFromDictionary:payload];   /* a tool's own more specific limitation text wins */
    return tagged;
}

static NSString *PCDecodeText(NSData *data)
{
    NSString *text;
    if (data == nil || [data length] == 0U) return @"";
    text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return (text != nil ? text : @"<non-text observation>");
}

/* RC585 Rev5 R3 (REV5-PROC-03): one vocabulary for what a PCBinaryLabRunProcess run established.  The leader's exit status
 * alone never means the whole process tree finished or that the evidence streams are whole. */
static NSString *PCObsExecutionEffectiveStatus(PCBinaryLabProcessResult pr)
{
    return [NSString stringWithUTF8String:PCBinaryLabProcessEffectiveStatusName(&pr)];   /* one reading, shared (PCBinaryLabProcessRunner) */
}
static void PCObsAddExecutionFacts(NSMutableDictionary *d, PCBinaryLabProcessResult pr)
{
    [d setObject:PCObsExecutionEffectiveStatus(pr) forKey:@"executionEffectiveStatus"];
    [d setObject:[NSNumber numberWithBool:(pr.processGroupResidual ? YES : NO)] forKey:@"processGroupResidual"];
    [d setObject:[NSNumber numberWithBool:(pr.captureComplete && !pr.pipesAbandoned ? YES : NO)] forKey:@"evidenceCaptureComplete"];
    [d setObject:[NSNumber numberWithBool:(!pr.processGroupResidual && pr.captureComplete && !pr.pipesAbandoned && pr.launched && !pr.waitFailed && !pr.timedOut && !pr.cancelled && !pr.terminationFailed && pr.signalNumber == 0 && pr.exitStatus == 0 ? YES : NO)] forKey:@"executionClean"];
}

@implementation PCBinaryLabObservationManager

- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes
{
    _callTimeoutSeconds = timeoutSeconds;   /* G5C14b R-G1 */
    _callMaxOutputBytes = maxOutputBytes;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
    return self;
}

- (void)dealloc
{
    [_workspaceRoot release];
    [super dealloc];
}

- (NSString *)observationDirectory:(NSString *)kind
{
    NSString *root = [_workspaceRoot stringByAppendingPathComponent:@"BinaryLabEvidence"];
    NSString *dir = [root stringByAppendingPathComponent:kind];
    [[NSFileManager defaultManager] createDirectoryAtPath:root attributes:nil];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir attributes:nil];
    return dir;
}

- (NSDictionary *)analyzeExecutionScopeWithTraces:(NSArray *)traces
{
    NSMutableArray *alignments = [NSMutableArray array];
    NSDictionary *base;
    NSArray *baseEvents;
    unsigned int i;
    BOOL aggregateComplete = YES;
    if (![traces isKindOfClass:[NSArray class]] || [traces count] == 0U) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"At least one labelled trace is required.");
    /* Vocabulary fail-closed: every trace is a dictionary whose events are
       strings; anything else is a structured error, never an exception. */
    for (i = 0U; i < [traces count]; i++) {
        NSDictionary *trace = [traces objectAtIndex:i];
        NSArray *events = ([trace isKindOfClass:[NSDictionary class]] ? [trace objectForKey:@"events"] : nil);
        NSEnumerator *ee; id ev;
        ee = [events objectEnumerator];
        while ((ev = [ee nextObject]) != nil)
            if (![ev isKindOfClass:[NSString class]])
                return PCObsModelRefusal(@"EXECUTION_SCOPE_EVENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"traces[%u] contains a non-string event identity.", i]);
    }
    base = [traces objectAtIndex:0U];
    baseEvents = [base objectForKey:@"events"];
    for (i = 1U; i < [traces count]; i++) {
        NSDictionary *other = [traces objectAtIndex:i];
        NSArray *otherEvents = [other objectForKey:@"events"];
        const char **left;
        const char **right;
        unsigned int j;
        PCRuntimeTraceAlignment a;
        left = (const char **)calloc([baseEvents count] + 1U, sizeof(char *));
        right = (const char **)calloc([otherEvents count] + 1U, sizeof(char *));
        if (left == NULL || right == NULL) { free(left); free(right); return PCObsHostFault(@"OBSERVATION_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCObsStage(@"analyzeExecutionScopeWithTraces"), @"Could not allocate trace alignment buffers."); }
        for (j = 0U; j < [baseEvents count]; j++) left[j] = [[baseEvents objectAtIndex:j] UTF8String];
        for (j = 0U; j < [otherEvents count]; j++) right[j] = [[otherEvents objectAtIndex:j] UTF8String];
        a = PCRuntimeTraceAlign(left, (unsigned int)[baseEvents count], right, (unsigned int)[otherEvents count], [[base objectForKey:@"truncated"] boolValue], [[other objectForKey:@"truncated"] boolValue]);
        [alignments addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            (i < [traces count] ? ([other objectForKey:@"label"] != nil ? [other objectForKey:@"label"] : [NSString stringWithFormat:@"trace-%u",i]) : @""), @"againstLabel",
            [NSString stringWithUTF8String:PCRuntimeTraceClassificationName(a.classification)], @"classification",
            [NSNumber numberWithUnsignedInt:a.commonPrefixLength], @"commonPrefixLength",
            [NSNumber numberWithUnsignedInt:a.firstLeftDivergence], @"firstBaseDivergence",
            [NSNumber numberWithUnsignedInt:a.firstRightDivergence], @"firstOtherDivergence",
            [NSNumber numberWithUnsignedInt:a.commonEventCount], @"commonEventCount",
            [NSNumber numberWithBool:a.complete], @"complete", nil]];
        if (!a.complete) aggregateComplete = NO;
        free(left); free(right);
    }
    return PCObsOK(@"binary_lab_analyze_execution_scope",
        [NSDictionary dictionaryWithObjectsAndKeys:
            ([traces count] == 1U ? @"PROVISIONAL_OBSERVED_SCOPE" : @"OBSERVED_REQUIRED_SCOPE"), @"scopeClassification",
            ([base objectForKey:@"label"] != nil ? [base objectForKey:@"label"] : @"base"), @"baseLabel",
            alignments, @"pairwiseAlignments",
            [NSNumber numberWithUnsignedInt:[traces count]], @"traceCount",
            @"NON_OBSERVATION_NEVER_EXCLUSION", @"absenceRule",
            [NSNumber numberWithBool:(aggregateComplete && ![[base objectForKey:@"truncated"] boolValue])], @"complete", nil]);
}

static NSString *PCObsResolvedPath(NSString *path)
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    return [[[path stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
}

/* Rev6 V1 (EX-01, A1/A3): DYLD_DIAGNOSTIC launched any executable on the host with model-chosen arguments -- /bin/sh -c ..., /bin/rm
 * -- outside every other launch confinement in the tree: run_command runs only allowlisted system tools whose path arguments stay
 * in the workspace (PCCommandPolicy), launch_product/debug_launch only the revalidated built product, run_tests only owned,
 * inventoried harnesses.  The observed target is investigation material, so it is held to where that material lives: the
 * executable must resolve (through symbolic links) inside the opened workspace or a read-only image mounted by
 * binary_lab_mount_image, and every argument passes the run_command path rule against those same places.  No new gate: the
 * A1 rule "path outside the workspace" and the existing OBSERVATION_ARGUMENT_INVALID refusal.  nil = admitted. */
static NSDictionary *PCObsExecutionConfinementRefusal(NSString *workspaceRoot, NSArray *admittedRoots, NSString *executablePath, NSArray *arguments)
{
    NSMutableArray *roots = [NSMutableArray array];
    NSString *root = PCObsResolvedPath(workspaceRoot);
    NSString *executable = PCObsResolvedPath(executablePath);
    NSString *runDirectory = nil;
    NSEnumerator *e = nil;
    id candidate = nil;
    BOOL contained = NO;
    if (root != nil) [roots addObject:root];
    e = [admittedRoots objectEnumerator];
    while ((candidate = [e nextObject]) != nil) {
        NSString *resolved = PCObsResolvedPath(candidate);
        if (resolved != nil && ![resolved isEqualToString:@"/"] && ![roots containsObject:resolved]) [roots addObject:resolved];
    }
    e = [roots objectEnumerator];
    while (executable != nil && (candidate = [e nextObject]) != nil)
        if ([executable hasPrefix:[(NSString *)candidate stringByAppendingString:@"/"]]) contained = YES;
    if (!contained)
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"DYLD_DIAGNOSTIC runs investigation material only: executable_path must resolve inside the opened workspace or inside a read-only image mounted with binary_lab_mount_image. Import or mount the target first.");
    runDirectory = [executable stringByDeletingLastPathComponent];   /* the directory the target runs in (see the launch below) */
    if ([arguments isKindOfClass:[NSArray class]]) {
        NSEnumerator *ae = [arguments objectEnumerator];
        id argument = nil;
        while ((argument = [ae nextObject]) != nil) {
            NSDictionary *firstDenial = nil;
            BOOL admitted = NO;
            if (![argument isKindOfClass:[NSString class]]) continue;   /* admitted arguments are strings */
            e = [roots objectEnumerator];
            while (!admitted && (candidate = [e nextObject]) != nil) {
                PCCommandPolicy *policy = [[[PCCommandPolicy alloc] initWithWorkspaceRoot:candidate] autorelease];
                NSDictionary *denial = [policy pathDenialForArgument:argument currentDirectory:runDirectory];
                if (denial == nil) admitted = YES;
                else if (firstDenial == nil) firstDenial = denial;
            }
            if (!admitted)
                return PCRefusalWithExtras(PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    [NSString stringWithFormat:@"A DYLD_DIAGNOSTIC argument could not be admitted under the workspace and mounted target image path rules (%@). Use an argument that satisfies those rules. %@",
                        argument, ([firstDenial objectForKey:@"message"] != nil ? [firstDenial objectForKey:@"message"] : @"")]),
                    [NSDictionary dictionaryWithObjectsAndKeys:@"arguments", @"field",
                        ([firstDenial objectForKey:@"code"] != nil ? [firstDenial objectForKey:@"code"] : @""), @"path_rule", nil]);
        }
    }
    return nil;
}

- (NSDictionary *)captureRuntimeObservationWithBackend:(NSString *)backend
                                         executablePath:(NSString *)executablePath
                                             sourcePath:(NSString *)sourcePath
                                              arguments:(NSArray *)arguments
                                    diagnosticVariables:(NSArray *)diagnosticVariables
                                             maxSeconds:(unsigned int)maxSeconds
                                          admittedRoots:(NSArray *)admittedRoots
{
    NSString *upper = ([backend isKindOfClass:[NSString class]] ? [backend uppercaseString] : @"DYLD_DIAGNOSTIC");
    NSString *dyldPath = @"/usr/lib/dyld";
    NSData *dyldData = PCReadBoundedFile(dyldPath, ~0UL, NULL, NULL);
    NSMutableArray *supported = [NSMutableArray array];
    NSEnumerator *ve = [PCObservedDyldVariables() objectEnumerator];
    NSString *v;
    while ((v = [ve nextObject]) != nil) if (dyldData != nil && PCDataContainsASCIIString(dyldData, v)) [supported addObject:v];
    if ([upper isEqualToString:@"DTRACE_CAPABILITY"]) {
        BOOL exists = [[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/sbin/dtrace"];
        if (!exists) {
            return PCObsOK(@"binary_lab_capture_runtime_observation",
                PCObsWithHostProvenance([NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"dtraceExecutablePresent",@"DTRACE_TOOL_ABSENT",@"capabilityClassification",@"DTRACE_LIST_CAPABILITY_PROBE",@"dtracePolicy",@"LEAST_INTRUSIVE_OBSERVATION",@"observationPolicy",supported,@"dyldDiagnosticVariablesObservedInHostDyld",[NSNumber numberWithBool:YES],@"complete",nil]));
        }
        {
            NSString *dir = [self observationDirectory:@"Runtime"];
            NSString *ident = PCIdentityMintAtRoot(@"OBSRUN",dir);
            if (ident == nil) return PCObsIdentityClaimFault(@"DTRACE_CAPABILITY", @"Could not durably reserve the DTrace observation output identity.");
            NSString *stdoutPath = [dir stringByAppendingPathComponent:[ident stringByAppendingString:@".dtrace-list.out"]];
            NSString *stderrPath = [dir stringByAppendingPathComponent:[ident stringByAppendingString:@".dtrace-list.err"]];
            char *argv[] = {"/usr/sbin/dtrace", "-l", NULL};
            char *envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
            PCBinaryLabProcessLimits limits;
            PCBinaryLabProcessResult pr;
            BOOL outTruncated = NO, errTruncated = NO;
            NSData *outData;
            NSData *errData;
            NSString *classification;
            PCBinaryLabProcessLimitsDefault(&limits);
            limits.wallClockSeconds = 5U;
            limits.cpuSeconds = 4U;
            limits.dataBytes = 128UL * 1024UL * 1024UL;
            limits.stackBytes = 8UL * 1024UL * 1024UL;
            limits.outputBytes = 1024UL * 1024UL;
            limits.maxOpenFiles = 16U;
            limits.maxProcesses = 2U;
            pr = PCBinaryLabRunProcess("/usr/sbin/dtrace", argv, envp, [dir fileSystemRepresentation], [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation], &limits);
            {
                pc_bfr_failure outFailure=PC_BFR_OK, errFailure=PC_BFR_OK;
                NSString *outStatus=@"OUTPUT_IDENTITY_UNAVAILABLE", *errStatus=@"OUTPUT_IDENTITY_UNAVAILABLE";
                BOOL runnerComplete=PCBinaryLabProcessOutputComplete(&pr);
                BOOL outputComplete;
                NSMutableDictionary *facts;
                outData=nil; errData=nil;
                if(pr.outputIdentityRecorded) {
                    outData=PCObsReadBoundRunnerOutput(stdoutPath,pr.stdoutDev,pr.stdoutIno,1024U*1024U,&outTruncated,&outFailure);
                    errData=PCObsReadBoundRunnerOutput(stderrPath,pr.stderrDev,pr.stderrIno,256U*1024U,&errTruncated,&errFailure);
                    outStatus=(outData==nil ? [NSString stringWithUTF8String:pc_bfr_failure_name(outFailure)] : (outTruncated ? @"TRUNCATED" : @"NONE"));
                    errStatus=(errData==nil ? [NSString stringWithUTF8String:pc_bfr_failure_name(errFailure)] : (errTruncated ? @"TRUNCATED" : @"NONE"));
                }
                outputComplete=(runnerComplete && outData!=nil && errData!=nil && !outTruncated && !errTruncated);
                if (!pr.launched || pr.execFailed || pr.waitFailed) classification = @"DTRACE_LAUNCH_FAILED";
                else if (pr.exitStatus == 0 && runnerComplete && outData!=nil && !outTruncated) classification = @"DTRACE_PROBE_LIST_AVAILABLE";
                else classification = @"DTRACE_PRESENT_PROBE_LIST_UNAVAILABLE_OR_PERMISSION_DENIED";
                facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"dtraceExecutablePresent",classification,@"capabilityClassification",
                    @"DTRACE_LIST_CAPABILITY_PROBE",@"dtracePolicy",[NSNumber numberWithBool:pr.launched],@"launched",[NSNumber numberWithBool:pr.execFailed],@"execFailed",
                    [NSNumber numberWithBool:pr.waitFailed],@"waitFailed",[NSNumber numberWithBool:pr.timedOut],@"timedOut",
                    outStatus,@"probeListReadStatus",errStatus,@"probeErrorReadStatus",
                    (outTruncated||errTruncated ? @"CAPABILITY_OUTPUT_TRUNCATED" : (outputComplete ? @"NO_OBSERVED_TRACE_LOSS" : @"TRACE_LOSS_PREVENTS_ABSENCE_CLAIM")),@"lossRule",
                    @"LEAST_INTRUSIVE_OBSERVATION",@"observationPolicy",supported,@"dyldDiagnosticVariablesObservedInHostDyld",
                    [NSNumber numberWithBool:outputComplete],@"complete",[NSNumber numberWithBool:(outTruncated||errTruncated)],@"truncated",nil];
                PCObsAddExecutionFacts(facts,pr);
                if(pr.launched && !pr.execFailed && !pr.waitFailed && !pr.terminationFailed) {
                    [facts setObject:[NSNumber numberWithInt:pr.exitStatus] forKey:@"exitStatus"];
                    [facts setObject:[NSNumber numberWithInt:pr.signalNumber] forKey:@"signalNumber"];
                    [facts setObject:[NSNumber numberWithBool:(pr.signalNumber!=0)] forKey:@"terminatedBySignal"];
                }
                if(outData!=nil) { [facts setObject:stdoutPath forKey:@"probeListRetainedPath"]; [facts setObject:PCSHA256Data(outData) forKey:@"probeListSHA256"]; }
                if(errData!=nil) { [facts setObject:stderrPath forKey:@"probeErrorRetainedPath"]; [facts setObject:PCDecodeText(errData) forKey:@"boundedErrorText"]; }
                return PCObsOK(@"binary_lab_capture_runtime_observation",PCObsWithHostProvenance(facts));
            }
        }
    }
    if ([upper isEqualToString:@"IMPORT_TRACE"] || [upper isEqualToString:@"ASL_IMPORT"]) {
        BOOL truncated = NO;
        NSData *data;
        /* IR1 T-11: the imported file is named by source_path only; executable_path must be empty here, so the former
         * overloaded read route no longer exists (the read itself is unchanged: one bounded file, 8 MB). */
        if ([executablePath isKindOfClass:[NSString class]] && [executablePath length] > 0U)
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"IMPORT_TRACE and ASL_IMPORT read source_path; executable_path must be empty.");
        if (![sourcePath isKindOfClass:[NSString class]] || [sourcePath length] == 0U)
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"IMPORT_TRACE and ASL_IMPORT require source_path (the trace or log file to import).");
        pc_bfr_failure readFailure = PC_BFR_OK;
        data = PCReadBoundedFileFailure(sourcePath, 8UL * 1024UL * 1024UL, &truncated, NULL, &readFailure);
        if (data == nil)   /* R2 F-READ: missing/not regular/unreadable is the model's; changed or failed I/O is ENVIRONMENT; exhaustion is HOST */
            return PCBFRFailureRefusal(@"OBSERVATION", @"OBSERVATION_ARGUMENT_INVALID", PC_DISP_MODEL_OBLIGATION, @"OBSERVATION_HOST_OPERATION_FAILED",
                readFailure, sourcePath, @"Could not read the supplied runtime trace/log evidence.");
        return PCObsOK(@"binary_lab_capture_runtime_observation",
            [NSDictionary dictionaryWithObjectsAndKeys:upper,@"backend",PCDecodeText(data),@"capturedText",PCSHA256Data(data),@"sha256",[NSNumber numberWithBool:!truncated],@"complete",[NSNumber numberWithBool:truncated],@"truncated",(truncated?@"TRACE_LOSS_PREVENTS_ABSENCE_CLAIM":@"NO_OBSERVED_TRACE_LOSS"),@"lossRule",@"LOW_IMPORT_PERTURBATION",@"observationPerturbationClass",nil]);
    }
    if ([sourcePath isKindOfClass:[NSString class]] && [sourcePath length] > 0U)   /* IR1 T-11 */
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"DYLD_DIAGNOSTIC launches executable_path; source_path must be empty.");
    if (![executablePath isKindOfClass:[NSString class]] || ![[NSFileManager defaultManager] isExecutableFileAtPath:executablePath]) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"DYLD diagnostic observation requires an executable path.");
    {   /* Rev6 V1 (EX-01) */
        NSDictionary *confinement = PCObsExecutionConfinementRefusal(_workspaceRoot, admittedRoots, executablePath, arguments);
        if (confinement != nil) return confinement;
    }
    {
        BOOL removedInheritedInsertLibraries = NO;
        NSMutableArray *removedInheritedDyld = [NSMutableArray array];
        NSMutableDictionary *env = PCSafeRuntimeEnvironment(&removedInheritedInsertLibraries, removedInheritedDyld);
        NSString *key;
        NSMutableArray *retainedDiag = [NSMutableArray array];
        if ([diagnosticVariables containsObject:@"DYLD_INSERT_LIBRARIES"]) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"DYLD_INSERT_LIBRARIES is prohibited as an observation mechanism.");
        ve = [diagnosticVariables objectEnumerator];
        while ((v = [ve nextObject]) != nil) {
            if ([supported containsObject:v]) { [env setObject:@"1" forKey:v]; [retainedDiag addObject:v]; }
        }
        [env setObject:@"C" forKey:@"LANG"];
        {
            NSMutableArray *envStrings = [NSMutableArray array];
            NSArray *sortedKeys = [[env allKeys] sortedArrayUsingSelector:@selector(compare:)];
            NSEnumerator *se = [sortedKeys objectEnumerator];
            while ((key = [se nextObject]) != nil) [envStrings addObject:[NSString stringWithFormat:@"%@=%@",key,[env objectForKey:key]]];
            NSMutableArray *argvStrings = [NSMutableArray arrayWithObject:executablePath];
            if ([arguments isKindOfClass:[NSArray class]]) {
                [argvStrings addObjectsFromArray:arguments];
            }
            char **argv = PCStringArrayCreate(argvStrings);
            char **envp = PCStringArrayCreate(envStrings);
            PCBinaryLabProcessLimits limits;
            PCBinaryLabProcessResult pr;
            NSString *dir = [self observationDirectory:@"Runtime"];
            NSString *ident = PCIdentityMintAtRoot(@"OBSRUN",dir);
            if (ident == nil) {
                PCStringArrayFree(argv); PCStringArrayFree(envp);
                return PCObsIdentityClaimFault(@"DYLD_DIAGNOSTIC", @"Could not durably reserve the process observation output identity.");
            }
            NSString *stdoutPath = [dir stringByAppendingPathComponent:[ident stringByAppendingString:@".stdout.log"]];
            NSString *stderrPath = [dir stringByAppendingPathComponent:[ident stringByAppendingString:@".stderr.log"]];
            BOOL outTruncated = NO, errTruncated = NO;
            NSData *outData; NSData *errData;
            PCBinaryLabProcessLimitsDefault(&limits);
            {   /* G5C14b R-G1: timeout_s raises the 300 s cap up to its ceiling (and is the floor of max_seconds) */
                unsigned int captureCap = (unsigned int)pc_ra_call_limit(300ULL, _callTimeoutSeconds, PC_RA_CALL_TIMEOUT_CEILING_FACTOR, NULL);
                unsigned int wanted = (maxSeconds == 0U ? 30U : maxSeconds);
                if (_callTimeoutSeconds > (unsigned long long)wanted) wanted = (unsigned int)(_callTimeoutSeconds > 0xFFFFFFFFULL ? 0xFFFFFFFFU : _callTimeoutSeconds);
                limits.wallClockSeconds = (wanted > captureCap ? captureCap : wanted);
            }
            limits.cpuSeconds = limits.wallClockSeconds + 5U;
            /* RC584 WO-05 (FAM-5): data, stack, open-file and process limits stay at the runner's bounded defaults (PCBinaryLabProcessLimitsDefault
             * above).  They were 0, which PCProcessLauncher applies literally (rlim_cur = rlim_max = 0): a trusted /bin/true died on SIGSEGV
             * (Linux) / SIGABRT (macOS) and the zero stack also made execve fail with E2BIG.  Nothing on this path means "0 = unlimited". */
            limits.outputBytes = (unsigned long)pc_ra_call_limit(16ULL * 1024ULL * 1024ULL, _callMaxOutputBytes, PC_RA_CALL_OUTPUT_CEILING_FACTOR, NULL);   /* G5C14b R-G1 */
            pr = PCBinaryLabRunProcess([executablePath fileSystemRepresentation], argv, envp, [[executablePath stringByDeletingLastPathComponent] fileSystemRepresentation], [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation], &limits);
            PCStringArrayFree(argv); PCStringArrayFree(envp);
            /* Rev5 M-5: the streams are re-read by name; they are the launch-time files only if the executed target did not replace them */
            if (pr.launched && PCBinaryLabProcessOutputReplaced(&pr, [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation]))
                return PCObsHostFault(@"RUNTIME_OBSERVATION_OUTPUT_UNREADABLE", @"RUNNER_OUTPUT_IDENTITY_HELD",
                    [NSDictionary dictionaryWithObjectsAndKeys:stdoutPath,@"stdoutRetainedPath",stderrPath,@"stderrRetainedPath",@"OUTPUT_IDENTITY_CHANGED",@"stage",nil],
                    @"The observed target replaced its retained output files; their bytes were not bound to the launch-time capture and no runtime observation was minted.");
            outData = PCReadBoundedFile(stdoutPath, (unsigned long)pc_ra_call_limit(8ULL * 1024ULL * 1024ULL, _callMaxOutputBytes, PC_RA_CALL_OUTPUT_CEILING_FACTOR, NULL), &outTruncated, NULL);
            errData = PCReadBoundedFile(stderrPath, (unsigned long)pc_ra_call_limit(8ULL * 1024ULL * 1024ULL, _callMaxOutputBytes, PC_RA_CALL_OUTPUT_CEILING_FACTOR, NULL), &errTruncated, NULL);
            /* MEASUREMENT_HAPPENED: if the target image never ran
               (execve/setup failure, e.g. wrong architecture), or its status or
               output streams were lost, there is no runtime observation to
               retain - an empty trace here is not evidence of absence. */
            if (!pr.launched || pr.execFailed || pr.waitFailed || outData == nil || errData == nil) {
                /* G5C16 B-7 (provenance B.1): the literal dictionary is replaced by the family helpers, split by the
                 * runner's flags and the explicit execErrno table. */
                NSDictionary *runFacts = [NSDictionary dictionaryWithObjectsAndKeys:
                    [NSNumber numberWithInt:pr.execErrno],@"execErrno",executablePath,@"executable_path",[NSNumber numberWithBool:pr.launched],@"launched",
                    stdoutPath,@"stdoutRetainedPath",stderrPath,@"stderrRetainedPath",nil];
                if (pr.execFailed && pr.execErrno == E2BIG)
                    return PCRefusalWithExtras(PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                        @"The `arguments` are too large for the host to start the target (execve E2BIG: the argument and environment strings together exceed the system limit). Supply fewer or shorter `arguments`."),
                        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:pr.execErrno],@"execErrno",@"arguments",@"field",nil]);
                if (pr.execFailed && PCObsExecErrnoIsTargetChoice(pr.execErrno))
                    return PCRefusalWithExtras(PCObsModelRefusal(@"RUNTIME_OBSERVATION_TARGET_NOT_EXECUTED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC,
                        [NSString stringWithFormat:@"The target was not executed: execve errno %d (%s). Choose an executable target built for this host's architecture.", pr.execErrno, strerror(pr.execErrno)]),
                        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:pr.execErrno],@"execErrno",executablePath,@"executable_path",nil]);
                if (pr.execFailed)
                    return PCObsHostFault(@"RUNTIME_OBSERVATION_HOST_LAUNCH_FAILED", @"RUNTIME_OBSERVATION_HOST_LAUNCH_FAILED", runFacts,
                        [NSString stringWithFormat:@"The host could not start the observed target (execErrno=%d); no runtime observation was minted.", pr.execErrno]);
                if (!pr.launched)
                    return PCObsHostFault(@"RUNTIME_OBSERVATION_LAUNCH_FAILED", @"RUNTIME_OBSERVATION_LAUNCHED", runFacts, @"The bounded runner did not launch the observed target; no runtime observation was minted.");
                if (pr.waitFailed)
                    return PCObsHostFault(@"RUNTIME_OBSERVATION_EXIT_STATUS_LOST", @"PROCESS_WAIT_STATUS_RETAINED", runFacts, @"The host lost the observed target's exit status; no runtime observation was minted.");
                return PCObsHostFault(@"RUNTIME_OBSERVATION_OUTPUT_UNREADABLE", @"RUNNER_OUTPUT_READABLE", runFacts, @"The observed target's retained output streams could not be read; no runtime observation was minted.");
            }
            {   /* RC583 P1: durable host-environment provenance.  This backend runs the executable on the Pantheon host under the
                 * host's own dyld and frameworks; it is never target-native loader evidence.  recordAgentToolEvidence keeps
                 * the class and host identity in the evidence details, and Verification Basis qualification refuses it for a
                 * basis explicitly about another environment (PCEHostObservationAdmissible). */
                NSDictionary *hostProvenance = PCObsHostProvenance();
                NSString *hostProduct = [hostProvenance objectForKey:@"observationHostProductVersion"];
                NSString *hostBuild = [hostProvenance objectForKey:@"observationHostBuildVersion"];
                NSString *hostArchitecture = [hostProvenance objectForKey:@"observationHostArchitecture"];
                NSString *hostLimitation = [NSString stringWithFormat:@"This trace ran on the Pantheon host under the host's own dyld and frameworks (Mac OS X %@ %@, %@), not on the target system. It shows how this executable loads on the host; it does not establish target-native loader, dependency-closure or runtime behaviour. For target-native evidence use binary_lab_request_external_evidence: Pantheon compiles a DYLD direct-launch trace that runs on the target itself.", hostProduct, hostBuild, hostArchitecture];
                NSDictionary *payload = [NSDictionary dictionaryWithObjectsAndKeys:@"DYLD_DIAGNOSTIC",@"backend",supported,@"dyldDiagnosticVariablesObservedInHostDyld",retainedDiag,@"diagnosticEnvironment",env,@"retainedObservationEnvironment",[NSNumber numberWithBool:removedInheritedInsertLibraries],@"inheritedDYLDInsertLibrariesRemoved",@"SAFE_RUNTIME_ENV_ALLOWLIST",@"environmentPolicy",@"INHERITED_DYLD_ENV_REMOVED",@"loaderEnvironmentPolicy",removedInheritedDyld,@"inheritedDYLDVariablesRemoved",[NSNumber numberWithBool:pr.launched],@"launched",[NSNumber numberWithInt:pr.exitStatus],@"exitStatus",[NSNumber numberWithBool:pr.timedOut],@"timedOut",stdoutPath,@"stdoutRetainedPath",stderrPath,@"stderrRetainedPath",PCDecodeText(outData),@"stdout",PCDecodeText(errData),@"stderr",(outTruncated||errTruncated||!PCBinaryLabProcessOutputComplete(&pr)?@"TRACE_LOSS_PREVENTS_ABSENCE_CLAIM":@"NO_OBSERVED_TRACE_LOSS"),@"lossRule",[NSNumber numberWithInt:pr.signalNumber],@"signalNumber",[NSNumber numberWithBool:(pr.signalNumber != 0)],@"terminatedBySignal",@"LEAST_INTRUSIVE_OBSERVATION",@"observationPolicy",@"LOW_TO_MODERATE_PROCESS_DIAGNOSTIC",@"observationPerturbationClass",[NSNumber numberWithBool:(!outTruncated && !errTruncated && PCBinaryLabProcessOutputComplete(&pr))],@"complete",[NSNumber numberWithBool:(outTruncated||errTruncated)],@"truncated",nil];
                /* RC585 Rev5 (Haiku B6-008): `complete` and `lossRule` include the launcher's capture and process-tree facts, so output
                 * that never reached the retained file can neither read complete nor support an absence claim.
                 * Rev6 V1 (B-05): `complete` (here, for DTRACE above and for the fixed inventory) is the runner's one reading,
                 * PCBinaryLabProcessOutputComplete: it also excludes a cancelled run and a termination the process survived. */
                NSMutableDictionary *provenanced = [NSMutableDictionary dictionaryWithDictionary:payload];
                [provenanced addEntriesFromDictionary:hostProvenance];
                PCObsAddExecutionFacts(provenanced, pr);
                [provenanced setObject:hostLimitation forKey:@"observationEnvironmentLimitation"];
                /* A completed launch is a separate exposure even when its
                 * measured output equals an earlier launch. Imported traces
                 * and capability probes do not make this claim. */
                if (!outTruncated && !errTruncated && PCBinaryLabProcessOutputComplete(&pr))
                    [provenanced setObject:[NSNumber numberWithBool:YES] forKey:@"ownerIndependentMeasurement"];
                return PCObsOK(@"binary_lab_capture_runtime_observation", provenanced);
            }
        }
    }
}

/* Enumerate the selected names directly, retaining an explicit incomplete fact on errors. */
- (NSArray *)inventoryRelativeTree:(NSString *)relative root:(NSString *)root maxEntries:(unsigned int)maxEntries truncated:(BOOL *)truncatedOut unreadable:(NSMutableArray *)unreadableOut
{
    NSFileManager *fm=[NSFileManager defaultManager];
    NSMutableArray *items=[NSMutableArray array], *pending=[NSMutableArray array];
    NSArray *components=[relative pathComponents];
    NSString *start=root, *component, *dirRel;
    NSEnumerator *parts=[components objectEnumerator];
    struct stat st;
    unsigned int count=0U;
    BOOL truncated=NO;
    if (truncatedOut != NULL) *truncatedOut=NO;
    if (lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) {
        if (unreadableOut!=nil) [unreadableOut addObject:relative];
        return items;
    }
    while ((component=[parts nextObject])!=nil) {
        start=[start stringByAppendingPathComponent:component];
        if (lstat([start fileSystemRepresentation],&st)!=0) {
            if (errno!=ENOENT && unreadableOut!=nil) [unreadableOut addObject:relative];
            return items;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (unreadableOut!=nil) [unreadableOut addObject:relative];
            return items;
        }
    }
    [pending addObject:@""];
    while ([pending count]>0U) {
        DIR *directory; struct dirent *entry; BOOL failed=NO;
        dirRel=[[[pending lastObject] retain] autorelease];
        [pending removeLastObject];
        NSString *directoryPath=([dirRel length]>0 ? [start stringByAppendingPathComponent:dirRel] : start);
        if (lstat([directoryPath fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) directory=NULL;
        else directory=opendir([directoryPath fileSystemRepresentation]);
        if (directory==NULL) {
            if (unreadableOut!=nil) [unreadableOut addObject:([dirRel length]>0 ? [relative stringByAppendingPathComponent:dirRel] : relative)];
            continue;
        }
        for (;;) {
            NSString *name, *rel, *full, *type;
            NSDictionary *attrs;
            NSMutableDictionary *item;
            errno=0; entry=readdir(directory);
            if (entry==NULL) { if (errno!=0) failed=YES; break; }
            if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
            if (count>=maxEntries) { truncated=YES; break; }
            count++;
            name=[fm stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
            if (name==nil) { failed=YES; continue; }
            rel=([dirRel length]>0 ? [dirRel stringByAppendingPathComponent:name] : name);
            full=[start stringByAppendingPathComponent:rel];
            attrs=[fm fileAttributesAtPath:full traverseLink:NO]; type=[attrs objectForKey:NSFileType];
            item=[NSMutableDictionary dictionaryWithObjectsAndKeys:rel,@"path",(type!=nil?type:@""),@"type",nil];
            if (attrs==nil || type==nil || ([type isEqualToString:NSFileTypeRegular] && [attrs objectForKey:NSFileSize]==nil)) {
                [item setObject:[NSNumber numberWithBool:YES] forKey:@"unreadable"];
                if (unreadableOut!=nil) [unreadableOut addObject:[relative stringByAppendingPathComponent:rel]];
            }
            if ([type isEqualToString:NSFileTypeRegular] && [attrs objectForKey:NSFileSize]!=nil)
                [item setObject:[attrs objectForKey:NSFileSize] forKey:@"size"];
            if ([type isEqualToString:NSFileTypeSymbolicLink]) {
                NSString *dest=[fm pathContentOfSymbolicLinkAtPath:full];
                if (dest!=nil) [item setObject:dest forKey:@"symlinkTarget"];
                else { [item setObject:[NSNumber numberWithBool:YES] forKey:@"unreadable"]; if(unreadableOut!=nil) [unreadableOut addObject:[relative stringByAppendingPathComponent:rel]]; }
            } else if ([type isEqualToString:NSFileTypeDirectory]) [pending addObject:rel];
            [items addObject:item];
        }
        if (closedir(directory)!=0) failed=YES;
        if (failed && unreadableOut!=nil) [unreadableOut addObject:([dirRel length]>0 ? [relative stringByAppendingPathComponent:dirRel] : relative)];
        if (truncated) break;
    }
    if (truncatedOut!=NULL) *truncatedOut=truncated;
    [items sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"path" ascending:YES] autorelease]]];
    return items;
}



- (NSDictionary *)environmentDescriptorForRoot:(NSString *)root maxEntries:(unsigned int)maxEntries
{
    NSString *r = [root stringByStandardizingPath];
    NSString *versionRelative = @"System/Library/CoreServices/SystemVersion.plist";
    NSString *versionPath = [r stringByAppendingPathComponent:versionRelative];
    NSDictionary *systemVersion = nil;
    NSString *versionState = @"UNAVAILABLE", *versionCause = nil;
    struct stat versionStat;
    if (lstat([versionPath fileSystemRepresentation], &versionStat) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) versionState = @"ABSENT_PROVEN";
        else versionCause = [NSString stringWithFormat:@"lstat errno %d", errno];
    } else {
        BOOL cut = NO; pc_bfr_failure failure = PC_BFR_OK;
        NSData *data = PCReadBoundedFileFailure(versionPath, PC_BOUND_PROPERTY_LIST_BYTES, &cut, NULL, &failure);
        if (data == nil) versionCause = [NSString stringWithUTF8String:pc_bfr_failure_name(failure)];
        else if (cut) versionCause = @"OVER_LIMIT";
        else {
            id value = [NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
            if ([value isKindOfClass:[NSDictionary class]]) { systemVersion = value; versionState = @"OBSERVED"; }
            else versionCause = @"PARSE_OR_TYPE_INVALID";
        }
    }
    BOOL t1 = NO, t2 = NO, t3 = NO, t4 = NO, t5 = NO;
    NSMutableArray *unreadable = [NSMutableArray array];
    if ([versionState isEqualToString:@"UNAVAILABLE"])
        [unreadable addObject:[NSString stringWithFormat:@"%@: %@", versionRelative, (versionCause!=nil?versionCause:@"UNKNOWN")]];
    NSArray *caches = [self inventoryRelativeTree:@"System/Library/Caches/com.apple.dyld" root:r maxEntries:64U truncated:&t1 unreadable:unreadable];
    NSArray *frameworks = [self inventoryRelativeTree:@"System/Library/Frameworks" root:r maxEntries:maxEntries truncated:&t2 unreadable:unreadable];
    NSArray *privateFrameworks = [self inventoryRelativeTree:@"System/Library/PrivateFrameworks" root:r maxEntries:maxEntries truncated:&t3 unreadable:unreadable];
    NSArray *filesystems = [self inventoryRelativeTree:@"System/Library/Filesystems" root:r maxEntries:maxEntries truncated:&t4 unreadable:unreadable];
    NSArray *receipts = [self inventoryRelativeTree:@"Library/Receipts" root:r maxEntries:(maxEntries < 1000U ? maxEntries : 1000U) truncated:&t5 unreadable:unreadable];
    BOOL treeTruncated = (t1 || t2 || t3 || t4 || t5);
    NSMutableDictionary *descriptor = [NSMutableDictionary dictionaryWithObjectsAndKeys:r,@"root",versionState,@"systemVersionState",(versionCause!=nil?versionCause:@""),@"systemVersionCause",caches,@"dyldCacheTree",frameworks,@"frameworkTree",privateFrameworks,@"privateFrameworkTree",filesystems,@"filesystemPluginTree",receipts,@"packageReceiptTree",@"REFERENCE_OBSERVED_WORKING is a behavioural reference, not a claim of total correctness",@"referenceSemantics",@"NOT_INSPECTED",@"extendedAttributePolicy",
        [NSNumber numberWithBool:treeTruncated],@"inventoryTruncated",@"NAMES_TYPES_SIZES_ONLY_NOT_CONTENT",@"contentComparisonScope",
        /* IR1 TD-1: the result states its own scope, matching the corrected tool description. */
        [NSArray arrayWithObjects:@"System/Library/Frameworks",@"System/Library/PrivateFrameworks",@"System/Library/Filesystems",@"System/Library/Caches/com.apple.dyld",@"Library/Receipts",nil],@"comparedSubtrees",
        @"CONTENT_XATTRS_RESOURCE_FORKS_EXTENSIONS_LAUNCHD_STARTUPITEMS_PREFERENCES_NOT_COMPARED",@"notCompared",
        unreadable,@"unreadablePaths",[NSNumber numberWithUnsignedInteger:[unreadable count]],@"unreadablePathCount",
        [NSNumber numberWithBool:(!treeTruncated && [unreadable count] == 0U)],@"complete",nil];
    if (systemVersion != nil) [descriptor setObject:systemVersion forKey:@"systemVersion"];
    return descriptor;
}

- (NSDictionary *)compareEnvironmentStateRoots:(NSArray *)roots referenceIndex:(unsigned int)referenceIndex maxEntries:(unsigned int)maxEntries
{
    NSMutableArray *descriptors = [NSMutableArray array];
    NSMutableArray *differences = [NSMutableArray array];
    unsigned int i;
    if (![roots isKindOfClass:[NSArray class]] || [roots count] == 0U || [roots count] > 3U) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Environment comparison requires one to three roots.");
    if (referenceIndex >= [roots count])
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            [NSString stringWithFormat:@"reference_index must be between 0 and %lu for the supplied roots.",(unsigned long)[roots count]-1UL]);
    if (maxEntries == 0U || maxEntries > 5000U) maxEntries = 5000U;
    for (i = 0U; i < [roots count]; i++) {
        id root = [roots objectAtIndex:i];
        BOOL isDirectory = NO;
        /* A root that cannot be read is a failed measurement: two unreadable
           roots would otherwise compare as identical empty environments. */
        if (![root isKindOfClass:[NSString class]] || ![(NSString *)root isAbsolutePath] ||
            ![[NSFileManager defaultManager] fileExistsAtPath:[(NSString *)root stringByStandardizingPath] isDirectory:&isDirectory] || !isDirectory ||
            ![[NSFileManager defaultManager] isReadableFileAtPath:[(NSString *)root stringByStandardizingPath]])
            return PCObsModelRefusal(@"ENVIRONMENT_ROOT_UNREADABLE", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, [NSString stringWithFormat:@"roots[%u] is not a readable absolute directory; no comparison was minted.", i]);
        [descriptors addObject:[self environmentDescriptorForRoot:root maxEntries:maxEntries]];
    }
    BOOL envComplete = YES, treeComparisonSkipped=NO;
    for (i = 0U; i < [descriptors count]; i++)
        if (![[(NSDictionary *)[descriptors objectAtIndex:i] objectForKey:@"complete"] boolValue]) envComplete = NO;
    {
        NSDictionary *ref = [descriptors objectAtIndex:referenceIndex];
        NSArray *keys = [NSArray arrayWithObjects:@"systemVersion",@"dyldCacheTree",@"frameworkTree",@"privateFrameworkTree",@"filesystemPluginTree",@"packageReceiptTree",nil];
        for (i = 0U; i < [descriptors count]; i++) {
            NSEnumerator *ke;
            NSString *k;
            if (i == referenceIndex) continue;
            ke = [keys objectEnumerator];
            while ((k = [ke nextObject]) != nil) {
                NSDictionary *other = [descriptors objectAtIndex:i];
                if ([k isEqualToString:@"systemVersion"]) {
                    NSString *left = [ref objectForKey:@"systemVersionState"], *right = [other objectForKey:@"systemVersionState"];
                    if ([left isEqualToString:@"UNAVAILABLE"] || [right isEqualToString:@"UNAVAILABLE"]) continue;
                    if ([left isEqualToString:right] && (![left isEqualToString:@"OBSERVED"] || [[ref objectForKey:k] isEqual:[other objectForKey:k]])) continue;
                } else {
                    if (![[ref objectForKey:@"complete"] boolValue] || ![[other objectForKey:@"complete"] boolValue]) { treeComparisonSkipped=YES; continue; }
                    if ([[ref objectForKey:k] isEqual:[other objectForKey:k]]) continue;
                }
                [differences addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:i],@"environmentIndex",k,@"component",@"DIFFERS_FROM_REFERENCE_OBSERVED_WORKING",@"classification",nil]];
            }
        }
    }
    return PCObsOK(@"binary_lab_compare_environment_state",
        [NSDictionary dictionaryWithObjectsAndKeys:descriptors,@"environments",[NSNumber numberWithUnsignedInt:referenceIndex],@"REFERENCE_OBSERVED_WORKING_index",differences,@"differences",(treeComparisonSkipped ? @"DIFFERENCE_IS_NOT_CAUSALITY; TREE_COMPARISON_UNAVAILABLE_WHEN_EITHER_INVENTORY_INCOMPLETE" : @"DIFFERENCE_IS_NOT_CAUSALITY"),@"causalityRule",[NSNumber numberWithBool:envComplete],@"complete",nil]);
}

- (NSDictionary *)captureWebEvidenceURL:(NSString *)urlString
                                  maxBytes:(unsigned int)maxBytes
                               sourceClass:(NSString *)sourceClass
                    relevantClaimOrExtract:(NSString *)relevantClaimOrExtract
                       scientificRelevance:(NSString *)scientificRelevance
                       corroborationState:(NSString *)corroborationState
{
    PCWebResearchManager *web = [[[PCWebResearchManager alloc] init] autorelease];
    NSDictionary *fetched;
    NSString *normalSourceClass = ([sourceClass isKindOfClass:[NSString class]] ? [sourceClass uppercaseString] : @"");
    NSString *normalCorroboration = ([corroborationState isKindOfClass:[NSString class]] ? [corroborationState uppercaseString] : @"");
    NSSet *sourceClasses = [NSSet setWithObjects:
        @"APPLE_DARWIN_SOURCE", @"APPLE_TECHNICAL_DOCUMENTATION", @"ORIGINAL_RELEASE_MATERIAL",
        @"CONTEMPORARY_DEVELOPER_REPORT", @"COMMUNITY_REPORT", @"UNKNOWN_PUBLIC_WEB", nil];
    NSSet *corroborationStates = [NSSet setWithObjects:
        @"UNCORROBORATED", @"PRIMARY_SOURCE", @"SINGLE_SOURCE", @"CORROBORATED_INDEPENDENTLY", nil];
    if (![sourceClasses containsObject:normalSourceClass])
        return PCObsModelRefusal(@"PUBLIC_WEB_SOURCE_CLASS_UNSUPPORTED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"source_class must use Pantheon Code's typed public-evidence vocabulary.");
    if (![corroborationStates containsObject:normalCorroboration])
        return PCObsModelRefusal(@"PUBLIC_WEB_CORROBORATION_STATE_UNSUPPORTED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"corroboration_state must be UNCORROBORATED, PRIMARY_SOURCE, SINGLE_SOURCE, or CORROBORATED_INDEPENDENTLY.");
    /* R2: the extract is what the retained page is evidence of (A1); why the source might discriminate the question is the model's
     * judgement, recorded when given and never required. */
    if (![relevantClaimOrExtract isKindOfClass:[NSString class]] ||
        [[relevantClaimOrExtract stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] == 0U)
        return PCObsModelRefusal(@"PUBLIC_WEB_CONTEXT_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"relevant_claim_or_extract is required: the claim or extract this page is retained for.");
    if (![scientificRelevance isKindOfClass:[NSString class]]) scientificRelevance = @"";
    fetched = [web fetchURLString:urlString maxBytes:maxBytes];
    if (![[fetched objectForKey:@"ok"] boolValue]) return fetched;
    {
    NSMutableDictionary *observation=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"PUBLIC_WEB_EVIDENCE_V1", @"evidenceSchema",
        @"PUBLIC_WEB_UNVERIFIED", @"evidenceClass",
        normalSourceClass, @"declaredSourceClass",
        relevantClaimOrExtract, @"relevantClaimOrExtract",
        scientificRelevance, @"scientificRelevance",
        normalCorroboration, @"corroborationState",
        @"EXTERNAL_SUPPORT_NOT_VERIFICATION", @"sourceAuthority",
        @"PROMPT_INJECTION_INERT", @"promptInjectionPolicy",
        @"CAPTURED_EXTERNAL_TEXT_HAS_NO_TOOL_OR_ROLE_AUTHORITY", @"authorityBoundary",
        fetched, @"capturedFetch", nil];
    id truncated=[fetched objectForKey:@"truncated"];
    if ([truncated isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)truncated)==CFBooleanGetTypeID())
        [observation setObject:[NSNumber numberWithBool:![truncated boolValue]] forKey:@"complete"];
    return PCObsOK(@"binary_lab_capture_web_evidence",observation);
    }
}

- (NSDictionary *)runFixedInventoryExecutable:(NSString *)executable arguments:(NSArray *)arguments tag:(NSString *)tag
{
    NSString *dir = [self observationDirectory:@"Hardware"];
    /* W2-P5-4: every capture owns a minted identity, so a repeat capture never truncates (the launcher ftruncates its
     * output files) earlier retained hardware evidence at a fixed name; the same rule the other observation runs use. */
    NSString *ident = PCIdentityMintAtRoot(@"OBSRUN",dir);
    if (ident == nil)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"launched",[NSNumber numberWithBool:NO],@"complete",@"HARDWARE_OUTPUT_IDENTITY_NOT_RESERVED",@"incompleteReason",nil];
    NSString *stdoutPath = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.%@.out",ident,tag]];
    NSString *stderrPath = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.%@.err",ident,tag]];
    NSMutableArray *argvStrings = [NSMutableArray arrayWithObject:executable];
    char *envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
    char **argv;
    PCBinaryLabProcessLimits limits;
    PCBinaryLabProcessResult pr;
    BOOL truncated = NO;
    NSData *data;
    if (arguments != nil) [argvStrings addObjectsFromArray:arguments];
    argv = PCStringArrayCreate(argvStrings);
    PCBinaryLabProcessLimitsDefault(&limits);
    /* A hardware inventory is an observation, not a time-budgeted task. */
    limits.wallClockSeconds = 0U;
    limits.cpuSeconds = 0U;
    limits.dataBytes = 256UL * 1024UL * 1024UL;   /* RC584 WO-05: was 0, applied literally as a zero RLIMIT_DATA / RLIMIT_STACK; bounded as the peers are */
    limits.stackBytes = 8UL * 1024UL * 1024UL;
    limits.maxOpenFiles = 16U;
    limits.maxProcesses = 2U;
    limits.outputBytes = 1024UL * 1024UL;
    pr = PCBinaryLabRunProcess([executable fileSystemRepresentation], argv, envp, [dir fileSystemRepresentation], [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation], &limits);
    PCStringArrayFree(argv);
    pc_bfr_failure readFailure=PC_BFR_OK;
    NSString *readStatus=@"NONE";
    data=nil;
    if (!pr.outputIdentityRecorded) readStatus=@"OUTPUT_IDENTITY_UNAVAILABLE";
    else if (PCBinaryLabProcessOutputReplaced(&pr,[stdoutPath fileSystemRepresentation],[stderrPath fileSystemRepresentation])) readStatus=@"OUTPUT_IDENTITY_CHANGED";
    else {
        data=PCObsReadRunnerOutput(stdoutPath,&pr,&truncated,&readFailure);
        if (PCBinaryLabProcessOutputReplaced(&pr,[stdoutPath fileSystemRepresentation],[stderrPath fileSystemRepresentation])) { data=nil; readStatus=@"OUTPUT_IDENTITY_CHANGED"; }
        else if (data==nil) readStatus=[NSString stringWithUTF8String:pc_bfr_failure_name(readFailure)];
        else if (truncated) readStatus=@"TRUNCATED";
    }
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:pr.launched],@"launched",[NSNumber numberWithInt:pr.exitStatus],@"exitStatus",[NSNumber numberWithInt:pr.signalNumber],@"signalNumber",[NSNumber numberWithBool:pr.timedOut],@"timedOut",
        [NSNumber numberWithBool:pr.execFailed],@"execFailed",[NSNumber numberWithBool:pr.waitFailed],@"waitFailed",readStatus,@"outputReadStatus",
        [NSNumber numberWithBool:(PCBinaryLabProcessOutputComplete(&pr) && pr.exitStatus==0 && data!=nil && !truncated)],@"complete",[NSNumber numberWithBool:(pr.processGroupResidual ? YES : NO)],@"processGroupResidual",PCObsExecutionEffectiveStatus(pr),@"executionEffectiveStatus",nil];
    if (data!=nil) { [result setObject:PCSHA256Data(data) forKey:@"sha256"]; [result setObject:[NSNumber numberWithUnsignedInteger:[data length]] forKey:@"bytes"]; [result setObject:stdoutPath forKey:@"retainedPath"]; }
    return result;
}

- (NSDictionary *)captureHardwareProfile
{
    NSMutableDictionary *profile=[NSMutableDictionary dictionary], *projection=[NSMutableDictionary dictionary];
    NSDictionary *ioreg=nil, *kextstat=nil;
    NSString *model=PCSysctlString("hw.model");
    NSNumber *cpuType=PCSysctlUnsignedLongLong("hw.cputype"), *cpuSubtype=PCSysctlUnsignedLongLong("hw.cpusubtype");
    NSNumber *cpuCount=PCSysctlUnsignedLongLong("hw.ncpu"), *memory=PCSysctlUnsignedLongLong("hw.memsize");
    if (model!=nil) [profile setObject:model forKey:@"machineModel"];
    if (cpuType!=nil) [profile setObject:cpuType forKey:@"cpuType"];
    if (cpuSubtype!=nil) [profile setObject:cpuSubtype forKey:@"cpuSubtype"];
    if (cpuCount!=nil) [profile setObject:cpuCount forKey:@"cpuCount"];
    if (memory!=nil) [profile setObject:memory forKey:@"physicalMemoryBytes"];
    [profile setObject:PCEnvironmentKindForModel(model) forKey:@"environmentKind"];
    [profile setObject:@"Environment kind is never promoted to PHYSICAL solely from a model string; retain explicit hardware/user evidence for that scope." forKey:@"environmentKindRule"];
    if ([[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/sbin/ioreg"])
        ioreg=[self runFixedInventoryExecutable:@"/usr/sbin/ioreg" arguments:[NSArray arrayWithObjects:@"-p",@"IODeviceTree",@"-r",@"-l",@"-w",@"0",nil] tag:@"ioreg-device-tree"];
    if ([[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/sbin/kextstat"])
        kextstat=[self runFixedInventoryExecutable:@"/usr/sbin/kextstat" arguments:[NSArray array] tag:@"kextstat"];
    if (ioreg!=nil) [profile setObject:ioreg forKey:@"ioDeviceTreeEvidence"];
    if (kextstat!=nil) [profile setObject:kextstat forKey:@"loadedKextEvidence"];
    BOOL complete=(model!=nil && cpuType!=nil && cpuSubtype!=nil && cpuCount!=nil && memory!=nil);
    NSString *version=@"R854-HARDWARE-PROFILE-V2";
    [profile setObject:version forKey:@"profileHashInputVersion"];
    [projection setObject:version forKey:@"profileHashInputVersion"];
    for (NSString *key in [NSArray arrayWithObjects:@"machineModel",@"cpuType",@"cpuSubtype",@"cpuCount",@"physicalMemoryBytes",nil]) {
        id value=[profile objectForKey:key]; if (value!=nil) [projection setObject:value forKey:key];
    }
    for (NSString *key in [NSArray arrayWithObjects:@"ioDeviceTreeEvidence",@"loadedKextEvidence",nil]) {
        id rawEvidence=[profile objectForKey:key];
        NSDictionary *evidence=([rawEvidence isKindOfClass:[NSDictionary class]] ? rawEvidence : nil);
        id digest=[evidence objectForKey:@"sha256"], reportedComplete=[evidence objectForKey:@"complete"];
        BOOL validDigest=([digest isKindOfClass:[NSString class]] && [digest length]==64U &&
            [digest rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location==NSNotFound);
        BOOL helperComplete=([reportedComplete isKindOfClass:[NSNumber class]] && [reportedComplete boolValue] && validDigest);
        NSMutableDictionary *measured=[NSMutableDictionary dictionaryWithObject:[NSNumber numberWithBool:helperComplete] forKey:@"complete"];
        if (validDigest) [measured setObject:digest forKey:@"sha256"];
        if (!helperComplete) complete=NO;
        [projection setObject:measured forKey:key];
    }
    [profile setObject:[NSNumber numberWithBool:complete] forKey:@"complete"];
    if (!complete) [profile setObject:@"SYSCTL_OR_INVENTORY_UNAVAILABLE" forKey:@"incompleteReason"];
    NSMutableData *canonical=[NSMutableData data];
    PCAppendCanonicalPlistObject(canonical,projection);
    [profile setObject:PCSHA256Data(canonical) forKey:@"profileHash"];
    /* Host provenance is separate from the measured content hash. */
    [profile addEntriesFromDictionary:PCObsHostProvenance()];
    [profile setObject:[NSArray arrayWithObjects:@"EXACT_MACHINE",@"HARDWARE_PROFILE",@"DEVICE_VARIANT",@"MODEL_IDENTIFIER",@"ARCHITECTURE",@"GENERAL",nil] forKey:@"claimScopeVocabulary"];
    [profile setObject:@"EXACT_MACHINE cannot broaden without independent retained hardware evidence" forKey:@"scopeExpansionRule"];
    return PCObsOK(@"binary_lab_capture_hardware_profile",profile);
}

- (NSDictionary *)analyzePCAPAtPath:(NSString *)path maxPackets:(unsigned int)maxPackets
{
    BOOL truncatedFile = NO;
    NSString *sourceHash = nil;
    pc_bfr_failure readFailure = PC_BFR_OK;
    NSData *data = PCReadBoundedFileFailure(path, 32UL * 1024UL * 1024UL, &truncatedFile, &sourceHash, &readFailure);
    const unsigned char *bytes;
    unsigned long length, magic, offset, linkType;
    BOOL little;
    unsigned int packetCount = 0U, smbPackets = 0U, synCount = 0U, synAckCount = 0U, rstCount = 0U, unsupported = 0U;
    if (data == nil)   /* R2 F-READ */
        return PCBFRFailureRefusal(@"OBSERVATION", @"OBSERVATION_ARGUMENT_INVALID", PC_DISP_MODEL_OBLIGATION, @"OBSERVATION_HOST_OPERATION_FAILED",
            readFailure, path, @"PCAP evidence is missing or too short.");
    if ([data length] < 24U) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"PCAP evidence is missing or too short.");
    bytes = (const unsigned char *)[data bytes]; length = (unsigned long)[data length];
    magic = PCObsRead32(bytes, NO);
    if (magic == 0xa1b2c3d4UL || magic == 0xa1b23c4dUL) little = NO;
    else if (magic == 0xd4c3b2a1UL || magic == 0x4d3cb2a1UL) little = YES;
    else return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Only classic pcap byte streams are supported as typed network evidence.");
    linkType = PCObsRead32(bytes + 20U, little);
    offset = 24UL;
    if (maxPackets == 0U || maxPackets > 100000U) maxPackets = 10000U;
    while (offset + 16UL <= length && packetCount < maxPackets) {
        unsigned long incl = PCObsRead32(bytes + offset + 8UL, little);
        const unsigned char *packet;
        if (incl > length - (offset + 16UL)) { truncatedFile = YES; break; }
        packet = bytes + offset + 16UL;
        if (linkType == 1UL && incl >= 14UL) {
            unsigned int etherType = PCObsRead16BE(packet + 12U);
            if (etherType == 0x0800U && incl >= 34UL) {
                unsigned int ihl = (unsigned int)(packet[14U] & 0x0fU) * 4U;
                /* RC584 WO-06 (FAM-6, D-C): a non-first IPv4 fragment carries no TCP header (its payload is mid-stream bytes). */
                BOOL nonFirstFragment = ((((unsigned int)packet[20U] & 0x1fU) << 8) | (unsigned int)packet[21U]) != 0U;
                BOOL tcpDecodable = (ihl >= 20U && 14UL + (unsigned long)ihl + 20UL <= incl && packet[23U] == 6U && !nonFirstFragment);
                if (!tcpDecodable) unsupported++;   /* RC584 WO-06: UDP/ICMP/other IPv4 protocols, a bad IHL, a short TCP header or a non-first fragment: counted, never dropped */
                else {
                    const unsigned char *tcp = packet + 14U + ihl;
                    unsigned int sport = PCObsRead16BE(tcp);
                    unsigned int dport = PCObsRead16BE(tcp + 2U);
                    unsigned char flags = tcp[13U];
                    if (sport == 445U || dport == 445U || sport == 139U || dport == 139U) {
                        smbPackets++;
                        if ((flags & 0x02U) != 0U && (flags & 0x10U) != 0U) synAckCount++;
                        else if ((flags & 0x02U) != 0U) synCount++;
                        if ((flags & 0x04U) != 0U) rstCount++;
                    }
                }
            } else unsupported++;
        } else unsupported++;
        packetCount++;
        offset += 16UL + incl;
    }
    if (packetCount < maxPackets && offset < length) truncatedFile = YES; /* trailing partial record */
    return PCObsOK(@"binary_lab_capture_network_evidence",
        [NSDictionary dictionaryWithObjectsAndKeys:path,@"pcapPath",sourceHash,@"sha256",[NSNumber numberWithUnsignedInt:packetCount],@"packetCount",[NSNumber numberWithUnsignedInt:smbPackets],@"smbTransportPacketCount",[NSNumber numberWithUnsignedInt:synCount],@"tcpSynCount",[NSNumber numberWithUnsignedInt:synAckCount],@"tcpSynAckCount",[NSNumber numberWithUnsignedInt:rstCount],@"tcpResetCount",(smbPackets>0U?@"SMB_TRANSPORT_OBSERVED":(unsupported>0U?@"SMB_ABSENCE_NOT_ESTABLISHED_UNDECODED_PACKETS_PRESENT":@"NO_SMB_TRANSPORT_OBSERVED_WITHIN_CAPTURE")),@"protocolProgression",[NSNumber numberWithUnsignedInt:unsupported],@"unsupportedCount",
            @"ETHERNET_IPV4_TCP_ONLY",@"decoderEnvelope",[NSNumber numberWithBool:(!truncatedFile && offset == length && unsupported == 0U)],@"complete",[NSNumber numberWithBool:(truncatedFile || (packetCount == maxPackets && offset < length))],@"truncated",@"NON_OBSERVATION_NEVER_EXCLUSION",@"absenceRule",nil]);
}

- (BOOL)isSafeCaptureToken:(NSString *)value
{
    if (![value isKindOfClass:[NSString class]] || [value length] == 0U || [value length] > 255U) return NO;
    return [value rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"] invertedSet]].location == NSNotFound;
}

- (void)presentLiveCaptureAuthorizationOnMainThread:(NSMutableDictionary *)request
{
    NSAssert([NSThread isMainThread], @"Live-capture approval UI must run on the main thread.");
    NSString *interfaceName = [request objectForKey:@"interface"];
    NSString *targetHost = [request objectForKey:@"targetHost"];
    NSInteger response = NSRunAlertPanel(
        @"Pantheon Code - Live Network Capture",
        @"Pantheon Code wants to capture a bounded SMB network trace on interface '%@' for target '%@'.\n\nNo sudo or privilege escalation will be attempted. If tcpdump lacks permission, the capture will fail closed and retain that result. Approve this capture now?",
        @"Capture", @"Cancel", nil,
        (interfaceName != nil ? interfaceName : @""),
        (targetHost != nil ? targetHost : @""));
    [request setObject:[NSNumber numberWithBool:(response == NSAlertDefaultReturn)] forKey:@"approved"];
}

- (BOOL)requestLiveCaptureAuthorizationForInterface:(NSString *)interfaceName targetHost:(NSString *)targetHost
{
    NSMutableDictionary *request = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        (interfaceName != nil ? interfaceName : @""), @"interface",
        (targetHost != nil ? targetHost : @""), @"targetHost",
        [NSNumber numberWithBool:NO], @"approved", nil];
    if ([NSThread isMainThread])
        [self presentLiveCaptureAuthorizationOnMainThread:request];
    else
        [self performSelectorOnMainThread:@selector(presentLiveCaptureAuthorizationOnMainThread:)
                               withObject:request
                            waitUntilDone:YES];
    return [[request objectForKey:@"approved"] boolValue];
}

- (NSDictionary *)captureNetworkEvidenceWithMode:(NSString *)mode
                                pcapAbsolutePath:(NSString *)pcapAbsolutePath
                                       interface:(NSString *)interfaceName
                                      targetHost:(NSString *)targetHost
                                      maxPackets:(unsigned int)maxPackets
                                  userAuthorized:(BOOL)userAuthorized
{
    NSString *upper = ([mode isKindOfClass:[NSString class]] ? [mode uppercaseString] : @"IMPORT_PCAP");
    if ([upper isEqualToString:@"IMPORT_PCAP"]) return [self analyzePCAPAtPath:pcapAbsolutePath maxPackets:maxPackets];
    if (maxPackets>10000U)   /* every non-import path below enters the live capture backend */
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            [NSString stringWithFormat:@"LIVE_TCPDUMP permits at most 10000 packets; %u were requested.",maxPackets]);
    if (![self isSafeCaptureToken:interfaceName] || ![self isSafeCaptureToken:targetHost]) return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Interface and target host must be bounded literal capture tokens.");
    if (!userAuthorized && ![self requestLiveCaptureAuthorizationForInterface:interfaceName targetHost:targetHost])
        return PCObsEnvironmentRefusal(@"LIVE_CAPTURE_USER_DENIED", PC_DISP_SCIENTIFIC, @"explicit human authorisation was not granted. Pantheon Code never invokes sudo automatically.", nil);
    {
        NSString *tcpdump = ([[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/sbin/tcpdump"] ? @"/usr/sbin/tcpdump" : @"/usr/bin/tcpdump");
        NSString *dir = [self observationDirectory:@"Network"];
        NSString *pcap = nil, *stdoutPath = nil, *stderrPath = nil;
        NSArray *args = nil;
        NSMutableArray *argvStrings = [NSMutableArray arrayWithObject:tcpdump];
        char *envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
        char **argv;
        PCBinaryLabProcessLimits limits;
        PCBinaryLabProcessResult pr;
        if (![[NSFileManager defaultManager] isExecutableFileAtPath:tcpdump]) return PCObsEnvironmentRefusal(@"OBSERVATION_TOOL_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"tcpdump is unavailable on this host.", nil);
        NSString *identity = PCIdentityMintAtRoot(@"OBSNET",dir);
        if (identity == nil) return PCObsIdentityClaimFault(@"LIVE_TCPDUMP", @"Could not durably reserve the network observation output identity.");
        pcap = [dir stringByAppendingPathComponent:[identity stringByAppendingString:@".pcap"]];
        stdoutPath = [pcap stringByAppendingString:@".stdout"];
        stderrPath = [pcap stringByAppendingString:@".stderr"];
        args = [NSArray arrayWithObjects:@"-i",interfaceName,@"-c",[NSString stringWithFormat:@"%u",(maxPackets==0U?100U:maxPackets)],@"-w",pcap,@"host",targetHost,@"and",@"(",@"port",@"445",@"or",@"port",@"139",@")",nil];
        [argvStrings addObjectsFromArray:args]; argv = PCStringArrayCreate(argvStrings);
        PCBinaryLabProcessLimitsDefault(&limits); limits.wallClockSeconds = 0U; limits.cpuSeconds = 0U; limits.outputBytes = 4UL*1024UL*1024UL; /* RC584 WO-05: data and stack stay at the runner defaults (they were 0, applied literally as rlim_cur = rlim_max = 0: the tcpdump would die on SIGSEGV and a zero stack makes execve fail with E2BIG) */ limits.maxOpenFiles = 32U; limits.maxProcesses = 2U;
        pr = PCBinaryLabRunProcess([tcpdump fileSystemRepresentation], argv, envp, [dir fileSystemRepresentation], [stdoutPath fileSystemRepresentation], [stderrPath fileSystemRepresentation], &limits);
        PCStringArrayFree(argv);
        NSMutableDictionary *execution=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            stdoutPath,@"stdoutRetainedPath",stderrPath,@"stderrRetainedPath",
            [NSNumber numberWithBool:pr.pipesAbandoned],@"pipesAbandoned",
            [NSNumber numberWithBool:pr.cancelled],@"cancelled",
            [NSNumber numberWithBool:pr.terminationFailed],@"terminationFailed",
            [NSNumber numberWithBool:pr.outputLimitExceeded],@"outputLimitExceeded",nil];
        PCObsAddExecutionFacts(execution,pr);
        if (!pr.launched || pr.exitStatus != 0) {
            [execution addEntriesFromDictionary:[NSDictionary dictionaryWithObjectsAndKeys:@"LIVE_CAPTURE_FAILED_CLOSED",@"classification",[NSNumber numberWithBool:pr.launched],@"launched",[NSNumber numberWithInt:pr.exitStatus],@"exitStatus",[NSNumber numberWithInt:pr.signalNumber],@"signalNumber",@"NO_PRIVILEGE_ESCALATION_OR_SUDO_ATTEMPTED",@"privilegePolicy",[NSNumber numberWithBool:NO],@"complete",nil]];
            return PCObsOK(@"binary_lab_capture_network_evidence",execution);
        }
        {
            NSDictionary *parsed=[self analyzePCAPAtPath:pcap maxPackets:maxPackets];
            id payload=[parsed objectForKey:@"result"];
            /* The capture owner, not the PCAP parser or the call identity,
             * knows whether this output came from a completed new exposure.
             * An imported PCAP follows the other branch and has no such fact. */
            if ([[parsed objectForKey:@"ok"] boolValue] && [payload isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *marked=[NSMutableDictionary dictionaryWithDictionary:parsed];
                NSMutableDictionary *observed=[NSMutableDictionary dictionaryWithDictionary:payload];
                id decodeComplete=[payload objectForKey:@"complete"];
                if (decodeComplete != nil) [observed setObject:decodeComplete forKey:@"pcapDecodeComplete"];
                [observed addEntriesFromDictionary:execution];
                [observed setObject:[NSNumber numberWithBool:([decodeComplete boolValue] && [[execution objectForKey:@"executionClean"] boolValue] && PCBinaryLabProcessOutputComplete(&pr))] forKey:@"complete"];
                if (PCBinaryLabProcessOutputComplete(&pr) && [[execution objectForKey:@"executionClean"] boolValue] &&
                    [[payload objectForKey:@"sha256"] isKindOfClass:[NSString class]] && [[payload objectForKey:@"sha256"] length]>0U)
                    [observed setObject:[NSNumber numberWithBool:YES] forKey:@"ownerIndependentMeasurement"];
                [marked setObject:observed forKey:@"result"];
                return marked;
            }
            return PCRefusalWithExtras(parsed,execution);
        }
    }
}


static BOOL PCObsClassificationScalarTypesAreValid(NSDictionary *input, BOOL allowMissingExitStatus)
{
    if (![input isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *numberKeys=[NSArray arrayWithObjects:@"process_exited",@"exit_status",@"terminated_by_signal",
        @"signal_number",@"value_width_bytes",@"instruction_requires_alignment",@"required_alignment",nil];
    NSEnumerator *e=[numberKeys objectEnumerator]; NSString *key=nil;
    while ((key=[e nextObject])!=nil) {
        id value=[input objectForKey:key];
        if (allowMissingExitStatus && [key isEqualToString:@"exit_status"] && value==nil) continue;
        if (![value isKindOfClass:[NSNumber class]]) return NO;
    }
    NSArray *stringKeys=[NSArray arrayWithObjects:@"expected_value",@"observed_value",@"effective_address",nil];
    e=[stringKeys objectEnumerator];
    while ((key=[e nextObject])!=nil)
        if (![[input objectForKey:key] isKindOfClass:[NSString class]]) return NO;
    return YES;
}

static int PCObsDarwinSignalNumberForName(NSString *name)
{
    /* Darwin numbering.  Every named terminating signal maps, so a crash
       envelope that names a signal can never fall through to "exited". */
    if ([name isEqualToString:@"SIGHUP"]) return 1;
    if ([name isEqualToString:@"SIGINT"]) return 2;
    if ([name isEqualToString:@"SIGQUIT"]) return 3;
    if ([name isEqualToString:@"SIGTRAP"]) return 5;
    if ([name isEqualToString:@"SIGEMT"]) return 7;
    if ([name isEqualToString:@"SIGKILL"]) return 9;
    if ([name isEqualToString:@"SIGSYS"]) return 12;
    if ([name isEqualToString:@"SIGPIPE"]) return 13;
    if ([name isEqualToString:@"SIGALRM"]) return 14;
    if ([name isEqualToString:@"SIGTERM"]) return 15;
    if ([name isEqualToString:@"SIGXCPU"]) return 24;
    if ([name isEqualToString:@"SIGXFSZ"]) return 25;
    if ([name isEqualToString:@"SIGILL"]) return 4;
    if ([name isEqualToString:@"SIGABRT"]) return 6;
    if ([name isEqualToString:@"SIGFPE"]) return 8;
    if ([name isEqualToString:@"SIGBUS"]) return 10;
    if ([name isEqualToString:@"SIGSEGV"]) return 11;
    return 0;
}

- (NSDictionary *)classifyPPCFailureObservation:(NSDictionary *)input
{
    PCPPCFailureObservation observation;
    PCPPCFailureClassification classification;
    NSString *expectedText;
    NSString *observedText;
    NSString *effectiveAddressText;
    PCTargetUInt32 parsed;
    NSString *name;
    NSString *meaning;
    NSMutableDictionary *result;
    NSDictionary *classificationInput = input;
    NSDictionary *crashEvidence = nil;
    NSString *crashEvidenceIdentifier = nil;
    BOOL crashEnvelopeHostObserved = NO;

    crashEvidenceIdentifier = [input objectForKey:@"crash_evidence_identifier"];
    if ([crashEvidenceIdentifier isKindOfClass:[NSString class]] && [crashEvidenceIdentifier length] > 0U) {
        NSString *crashFailure=nil;
        crashEvidence = [PCCrashEvidenceStore crashEvidenceWithIdentifier:crashEvidenceIdentifier workspaceRoot:_workspaceRoot failure:&crashFailure];
        if (![crashEvidence isKindOfClass:[NSDictionary class]]) {
            if (crashFailure!=nil) return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_EVIDENCE_READABLE", PCObsStage(@"classifyPPCFailureObservation"), crashFailure);
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"The retained crash evidence is absent or outside the current workspace authority.");
        }
        id terminationObserved=[crashEvidence objectForKey:@"termination_observed"];
        id terminationSignal=[crashEvidence objectForKey:@"termination_signal"];
        id terminationStatus=[crashEvidence objectForKey:@"termination_status"];
        id alignmentRequired=[crashEvidence objectForKey:@"instruction_requires_alignment"];
        id requiredAlignment=[crashEvidence objectForKey:@"required_alignment"];
        id effectiveAddress=[crashEvidence objectForKey:@"effective_address"];
        id signalNameObject=[crashEvidence objectForKey:@"signal-name"];
        if (terminationObserved!=nil && (![terminationObserved isKindOfClass:[NSNumber class]] ||
            CFGetTypeID((CFTypeRef)terminationObserved)!=CFBooleanGetTypeID()))
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_TERMINATION_STATUS_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash termination_observed is malformed.");
        if (terminationSignal!=nil && ![terminationSignal isKindOfClass:[NSNumber class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_TERMINATION_SIGNAL_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash termination_signal is malformed.");
        if (terminationStatus!=nil && ![terminationStatus isKindOfClass:[NSNumber class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_TERMINATION_STATUS_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash termination_status is malformed.");
        if (alignmentRequired!=nil && ![alignmentRequired isKindOfClass:[NSNumber class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_INSTRUCTION_REQUIRES_ALIGNMENT_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash instruction_requires_alignment is malformed.");
        if (requiredAlignment!=nil && ![requiredAlignment isKindOfClass:[NSNumber class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_ALIGNMENT_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash required_alignment is malformed.");
        if (effectiveAddress!=nil && ![effectiveAddress isKindOfClass:[NSString class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_EFFECTIVE_ADDRESS_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash effective_address is malformed.");
        if (signalNameObject!=nil && ![signalNameObject isKindOfClass:[NSString class]])
            return PCObsHostFault(@"OBSERVATION_RETAINED_STATE_INVALID", @"CRASH_SIGNAL_NAME_MALFORMED_DURABLE", PCObsStage(@"classifyPPCFailureObservation"), @"Retained crash signal-name is malformed.");
        NSMutableDictionary *derived = [NSMutableDictionary dictionary];
        int signalNumber = ([terminationSignal isKindOfClass:[NSNumber class]] ? [terminationSignal intValue] : 0);
        NSString *signalName = ([signalNameObject isKindOfClass:[NSString class]] ? signalNameObject : @"");
        if (signalNumber <= 0) signalNumber = PCObsDarwinSignalNumberForName(signalName);
        id stop=[crashEvidence objectForKey:@"last_stop_record"], reason=nil;
        if ([[crashEvidence objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] && [stop isKindOfClass:[NSDictionary class]] &&
            [[stop objectForKey:@"type"] isEqual:@"exec"] && [[stop objectForKey:@"class"] isEqual:@"stopped"]) {
            id payload=[stop objectForKey:@"payload"];
            if ([payload isKindOfClass:[NSDictionary class]]) reason=[payload objectForKey:@"reason"];
        }
        BOOL processExited=([terminationObserved isKindOfClass:[NSNumber class]] && [terminationObserved boolValue]) ||
            [reason isEqual:@"exited"] || [reason isEqual:@"exited-normally"];
        BOOL terminatedBySignal=(processExited && [terminationSignal isKindOfClass:[NSNumber class]] && [terminationSignal intValue]>0);
        [derived setObject:[NSNumber numberWithBool:terminatedBySignal] forKey:@"terminated_by_signal"];
        [derived setObject:[NSNumber numberWithInt:signalNumber] forKey:@"signal_number"];
        [derived setObject:[NSNumber numberWithBool:processExited] forKey:@"process_exited"];
        if ([terminationStatus isKindOfClass:[NSNumber class]]) [derived setObject:terminationStatus forKey:@"exit_status"];
        [derived setObject:@"" forKey:@"expected_value"];
        [derived setObject:@"" forKey:@"observed_value"];
        [derived setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"value_width_bytes"];
        [derived setObject:[NSNumber numberWithBool:([alignmentRequired isKindOfClass:[NSNumber class]] ? [alignmentRequired boolValue] : NO)] forKey:@"instruction_requires_alignment"];
        [derived setObject:([effectiveAddress isKindOfClass:[NSString class]] ? effectiveAddress : @"") forKey:@"effective_address"];
        [derived setObject:([requiredAlignment isKindOfClass:[NSNumber class]] ? requiredAlignment : [NSNumber numberWithUnsignedInt:0U]) forKey:@"required_alignment"];
        classificationInput = derived;
        /* A retained envelope can establish the observed host architecture;
         * that alone does not identify the investigation's target. */
        crashEnvelopeHostObserved = ([[crashEvidence objectForKey:@"observation_environment_class"] isEqual:@"PANTHEON_HOST"] &&
            [[crashEvidence objectForKey:@"observation_host_architecture"] isEqual:@"powerpc"]);
    }

    /* Direct input includes the model's target-execution claim. Preserve it
     * as reported input; it is not a host observation. */
    BOOL targetExecutionObserved = YES;
    if (crashEvidence != nil) targetExecutionObserved = crashEnvelopeHostObserved;
    if (crashEvidence == nil) {
        id declared = [input objectForKey:@"target_execution_observed"];
        targetExecutionObserved = [declared boolValue];
    }
    if (!PCObsClassificationScalarTypesAreValid(classificationInput,crashEvidence!=nil))
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"PPC failure classification scalar fields are malformed; boolean/integer fields must be NSNumber values and target words/addresses must be strings.");

    memset(&observation, 0, sizeof(observation));
    observation.processExited = [[classificationInput objectForKey:@"process_exited"] boolValue] ? 1 : 0;
    observation.exitStatus = [[classificationInput objectForKey:@"exit_status"] intValue];
    observation.terminatedBySignal = [[classificationInput objectForKey:@"terminated_by_signal"] boolValue] ? 1 : 0;
    observation.signalNumber = [[classificationInput objectForKey:@"signal_number"] intValue];
    observation.valueWidthBytes = [[classificationInput objectForKey:@"value_width_bytes"] unsignedIntValue];
    observation.instructionRequiresAlignment = [[classificationInput objectForKey:@"instruction_requires_alignment"] boolValue] ? 1 : 0;
    observation.requiredAlignment = [[classificationInput objectForKey:@"required_alignment"] unsignedIntValue];

    expectedText = [classificationInput objectForKey:@"expected_value"];
    if ([expectedText isKindOfClass:[NSString class]] && [expectedText length] > 0U) {
        if (!PCObsParseTargetWord(expectedText, &parsed))
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"expected_value must be empty or a 32-bit target word (for example 0x12345678).");
        observation.hasExpectedValue = 1;
        observation.expectedValue = parsed;
    }

    observedText = [classificationInput objectForKey:@"observed_value"];
    if ([observedText isKindOfClass:[NSString class]] && [observedText length] > 0U) {
        if (!PCObsParseTargetWord(observedText, &parsed))
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"observed_value must be empty or a 32-bit target word (for example 0x78563412).");
        observation.hasObservedValue = 1;
        observation.observedValue = parsed;
    }

    effectiveAddressText = [classificationInput objectForKey:@"effective_address"];
    if ([effectiveAddressText isKindOfClass:[NSString class]] && [effectiveAddressText length] > 0U) {
        if (!PCObsParseTargetWord(effectiveAddressText, &parsed))
            return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"effective_address must be empty or a 32-bit target address.");
        observation.hasEffectiveAddress = 1;
        observation.effectiveAddress = parsed;
    }

    if (observation.valueWidthBytes != 0U &&
        observation.valueWidthBytes != 1U &&
        observation.valueWidthBytes != 2U &&
        observation.valueWidthBytes != 4U)
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"value_width_bytes must be 0, 1, 2 or 4.");
    if (observation.requiredAlignment > 64U)
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"required_alignment must be between 0 and 64 bytes.");
    if ((observation.hasExpectedValue && !PCPPCValueFitsWidth(observation.expectedValue, observation.valueWidthBytes)) ||
        (observation.hasObservedValue && !PCPPCValueFitsWidth(observation.observedValue, observation.valueWidthBytes)))
        return PCObsModelRefusal(@"OBSERVATION_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"expected_value/observed_value do not fit value_width_bytes; high-order bits would be silently discarded.");

    classification = PCPPCClassifyFailure(&observation);
    name = [NSString stringWithUTF8String:PCPPCFailureClassificationName(classification)];
    if (classification == PC_PPC_FAILURE_ALIGNMENT_CONSISTENT)
        meaning = @"Observation is consistent with an alignment fault because Darwin SIGBUS is paired with an alignment-requiring instruction and a demonstrably misaligned target effective address. This is evidence, not causal proof.";
    else if (classification == PC_PPC_FAILURE_ENDIAN_SEMANTIC)
        meaning = @"Observed value is the byte-reverse of the expected target value without a memory-fault signal. This is evidence of an endian semantic mismatch, not an alignment crash.";
    else if (classification == PC_PPC_FAILURE_LOGIC)
        meaning = @"Process behaviour shows an ordinary wrong-result/nonzero-exit control without memory-fault evidence.";
    else if (classification == PC_PPC_FAILURE_NON_MEMORY_SIGNAL)
        meaning = @"The process was terminated by a signal that is not memory-fault evidence (for example SIGILL, SIGABRT, a timeout SIGKILL/SIGTERM or a resource-limit signal). Neither alignment nor byte-order is implicated by this signal alone.";
    else if (classification == PC_PPC_FAILURE_MEMORY_FAULT_UNCLASSIFIED)
        meaning = @"The available observation does not classify this memory fault. Faulting-instruction and effective-address evidence may help distinguish explanations.";
    else
        meaning = @"Available fields do not discriminate the failure class.";

    result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        (name != nil ? name : @"UNKNOWN_FAILURE_CLASS"), @"classification",
        meaning, @"evidenceMeaning",
        [NSNumber numberWithBool:NO], @"causalProof", nil];
    if (crashEvidence!=nil) {
        NSString *environment=[crashEvidence objectForKey:@"observation_environment_class"];
        NSString *architecture=[crashEvidence objectForKey:@"observation_host_architecture"];
        BOOL knownArchitecture=([architecture isEqual:@"powerpc"] || [architecture isEqual:@"i386"] || [architecture isEqual:@"i386-rosetta"] || [architecture isEqual:@"x86_64"] || [architecture isEqual:@"arm64"]);
        BOOL knownHost=([environment isEqual:@"PANTHEON_HOST"] && knownArchitecture);
        if (knownHost) {
            /* The host architecture is recorded, but it does not identify
             * the investigation's target or prove target execution. */
            [result setObject:(targetExecutionObserved ? @"HOST_OBSERVED_POWERPC_CLASSIFICATION" : @"HOST_OBSERVED_NON_POWERPC_CLASSIFICATION") forKey:@"authority"];
            [result setObject:@"RETAINED_HOST_CRASH" forKey:@"observationSource"];
        } else {
            [result setObject:@"RETAINED_CRASH_ENVIRONMENT_NOT_ESTABLISHED" forKey:@"authority"];
            [result setObject:@"RETAINED_CRASH_ENVIRONMENT_UNRECORDED" forKey:@"observationSource"];
        }
    } else {
        /* The flag and observation fields came from the model, not a host
         * capture. Preserve the claim without upgrading it to a machine fact. */
        [result setObject:@"MODEL_REPORTED_OBSERVATION_NOT_HOST_VERIFIED" forKey:@"authority"];
        [result setObject:@"MODEL_SUPPLIED_UNVERIFIED" forKey:@"observationSource"];
        [result setObject:[NSNumber numberWithBool:targetExecutionObserved] forKey:@"reportedTargetExecutionObserved"];
    }
    [result setObject:[NSNumber numberWithBool:(classification == PC_PPC_FAILURE_ALIGNMENT_CONSISTENT)]
               forKey:@"alignmentConsistent"];
    [result setObject:[NSNumber numberWithBool:(classification == PC_PPC_FAILURE_ENDIAN_SEMANTIC)]
               forKey:@"endianSemanticMismatch"];
    if ([crashEvidenceIdentifier length] > 0U) {
        [result setObject:crashEvidenceIdentifier forKey:@"crashEvidenceIdentifier"];
        id sourceKind = [crashEvidence objectForKey:@"source_kind"];
        if (sourceKind != nil) [result setObject:sourceKind forKey:@"crashEvidenceSourceKind"];
        [result setObject:@"CLASSIFIED_FROM_RETAINED_CRASH_ENVELOPE" forKey:@"classificationBasis"];
        [result setObject:([[crashEvidence objectForKey:@"observation_environment_class"] isKindOfClass:[NSString class]]
            ? [crashEvidence objectForKey:@"observation_environment_class"] : @"UNRECORDED") forKey:@"crashEnvelopeEnvironmentClass"];
        if ([[crashEvidence objectForKey:@"observation_host_architecture"] isKindOfClass:[NSString class]])
            [result setObject:[crashEvidence objectForKey:@"observation_host_architecture"] forKey:@"crashEnvelopeHostArchitecture"];
        /* Rev6 V2 (provenance family of PV-01): a crash envelope Pantheon recorded on its own host is a host observation.  The
         * classification evidence carries the envelope's own recorded host provenance (not this run's), so recordAgentToolEvidence copies
         * it and the one verification-basis rule (version and architecture) applies to it, as to the DYLD run.  An envelope recording no
         * environment (a core dump of unknown origin) is not stamped. */
        if ([[crashEvidence objectForKey:@"observation_environment_class"] isEqual:@"PANTHEON_HOST"]) {
            NSString *envelopeVersion = ([[crashEvidence objectForKey:@"observation_host_product_version"] isKindOfClass:[NSString class]]
                ? [crashEvidence objectForKey:@"observation_host_product_version"] : @"unknown");
            NSString *envelopeArchitecture = ([[crashEvidence objectForKey:@"observation_host_architecture"] isKindOfClass:[NSString class]]
                ? [crashEvidence objectForKey:@"observation_host_architecture"] : @"unknown");
            [result setObject:@"PANTHEON_HOST" forKey:@"observationEnvironmentClass"];
            [result setObject:[NSString stringWithFormat:@"PANTHEON_HOST Mac OS X %@ %@", envelopeVersion, envelopeArchitecture] forKey:@"observationEnvironment"];
            [result setObject:envelopeVersion forKey:@"observationHostProductVersion"];
            [result setObject:envelopeArchitecture forKey:@"observationHostArchitecture"];
            [result setObject:[NSString stringWithFormat:@"This crash was observed on the Pantheon host (Mac OS X %@, %@). It shows behaviour on that host only.", envelopeVersion, envelopeArchitecture] forKey:@"observationEnvironmentLimitation"];
        }
    }
    return PCObsOK(@"binary_lab_classify_ppc_failure_observation", result);
}

@end
