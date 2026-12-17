#import "PCDebuggerManager.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCDebuggerMIParser.h"
#import "PCDebuggerHistoryStore.h"
#import "../Runtime/PCCrashEvidenceStore.h"
#import "../Runtime/PCRuntimeManager.h"
#import "../Runtime/PCRuntimeScenarioStore.h"
#import "../Workspace/PCWorkspace.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Build/PCBuildHistoryStore.h"
#import "../Process/PCProcessLauncher.h"
#import "../Process/PCProcessSpawn.h"
#import "../Tools/PCRefusalDeclaration.h"
#include "../Stage16/PCLineageCore.h"
#include "../Stage16/PCMutationJournal.h"
#include "../Changes/PCDurableFile.h"
#include "../Stage16/PCFaultPoint.h"   /* Rev6 V1: Debug-only named fault points (0 in Release) */
#import <CommonCrypto/CommonDigest.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

extern char **environ;

NSString *PCDebuggerManagerDidUpdateNotification =
    @"PCDebuggerManagerDidUpdateNotification";

static NSMutableDictionary *PCSharedDebuggerManagers = nil;
static const unsigned int PCDebuggerMaximumUnclassifiedRecords = 64U;
static const unsigned int PCDebuggerSourceFingerprintMaximumFiles = 5000U;
static const unsigned long long PCDebuggerSourceFingerprintMaximumBytes =
    (64ULL * 1024ULL * 1024ULL);

static void PCDebuggerCloseFD(int *fd)
{
    if (fd != NULL && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

/* Rev5 D-01: the debugged program must not share gdb's MI channel.  A program that inherits the MI pipes can print "^done" or
 * "*stopped,..." and be read as a gdb record, and it reads its stdin from the MI command stream.  The inferior is given its own
 * terminal: a pseudo-terminal pair (/dev/ptmx, as the human Terminal).  gdb is told to use the slave with its "tty" command
 * (the long-standing console command; -inferior-tty-set is newer than Apple's 6.3.50-based gdb-967).  The master is drained by the
 * reader thread into the transcript as "[inferior]" lines, which are never parsed as MI.  Returns NO (descriptors closed) on failure. */
static BOOL PCDebuggerOpenInferiorTerminal(int *masterFD, int *slaveFD, char *path, size_t capacity)
{
    /* Rev6 V1: the master is opened exactly as the human Terminal opens its own (PCTerminalSession -start: /dev/ptmx, then
     * grantpt/unlockpt/ptsname), the sequence already in the shipped Rev5 build, rather than through posix_openpt (the same clone
     * device on Darwin, but a symbol this tree has not yet linked on 10.5).  Close-on-exec is set before anything else happens. */
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) return NO;
    (void)fcntl(master, F_SETFD, FD_CLOEXEC);
    const char *name = NULL;
    int slave = -1;
    if (grantpt(master) != 0 || unlockpt(master) != 0 || (name = ptsname(master)) == NULL ||
        strlen(name) + 1U > capacity) {
        close(master);
        return NO;
    }
    strlcpy(path, name, capacity);
    slave = open(path, O_RDWR | O_NOCTTY);
    if (slave < 0) { close(master); return NO; }
    (void)fcntl(slave, F_SETFD, FD_CLOEXEC);
    *masterFD = master;
    *slaveFD = slave;
    return YES;
}

/* The tty path goes into a gdb console command: only the characters of a device path are accepted. */
static BOOL PCDebuggerInferiorTerminalPathIsSafe(const char *path)
{
    size_t index;
    if (path == NULL || strncmp(path, "/dev/", 5) != 0 || path[5] == '\0') return NO;
    for (index = 5; path[index] != '\0'; index++) {
        char c = path[index];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '.' || c == '-'))
            return NO;
    }
    return YES;
}

static int PCDebuggerOpenExclusiveOutputFile(const char *path)
{
    struct stat opened;
    int descriptor;
    if (path == NULL || path[0] == '\0') return -1;
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) return -1;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        close(descriptor);
        return -1;
    }
    return descriptor;
}

/* Confirm the already-open transcript without creating a new journal mutation. */
static BOOL PCDebuggerConfirmTranscript(int fd, NSString *path)
{
    struct stat opened,named,after; int synced;
    if (fd<0 || ![path isKindOfClass:[NSString class]] || [path length]==0U ||
        fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) ||
        lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino) return NO;
    pc_mj_labelled_enter(); synced=pc_ln_durable_sync(fd); pc_mj_labelled_leave();
    return synced==0 && pc_df_confirm_parent_directory([path fileSystemRepresentation])==0 &&
        lstat([path fileSystemRepresentation],&after)==0 && S_ISREG(after.st_mode) &&
        after.st_dev==opened.st_dev && after.st_ino==opened.st_ino;
}

static BOOL PCDebuggerWriteAll(int fd, const unsigned char *bytes, size_t length)
{
    if (fd < 0 || bytes == NULL) return NO;
    while (length > 0) {
        ssize_t written = PCWriteNoSigPipe(fd, bytes, length);   /* audit RP-01: gdb may have exited */
        if (written > 0) {
            bytes += written;
            length -= (size_t)written;
        }
        else if (written < 0 && errno == EINTR) {
            continue;
        }
        else return NO;
    }
    return YES;
}

static NSString *PCDebuggerHostArchitecture(void)
{
#if defined(__ppc__)
    return @"ppc";
#elif defined(__i386__)
    return @"i386";
#else
    return @"unknown";
#endif
}

static BOOL PCDebuggerIsFatalSignalName(NSString *signalName)
{
    if (![signalName isKindOfClass:[NSString class]]) return NO;
    return ([signalName isEqualToString:@"SIGSEGV"] ||
            [signalName isEqualToString:@"SIGBUS"] ||
            [signalName isEqualToString:@"SIGILL"] ||
            [signalName isEqualToString:@"SIGABRT"] ||
            [signalName isEqualToString:@"SIGFPE"]);
}

static BOOL PCDebuggerFingerprintPathIncluded(NSString *relativePath)
{
    if ([relativePath length] == 0) return NO;
    NSArray *components = [relativePath pathComponents];
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@"build"] ||
            [component isEqualToString:@"DerivedData"] ||
            [component isEqualToString:@".git"] ||
            [component isEqualToString:@".svn"] ||
            [component isEqualToString:@"xcuserdata"] ||
            [component isEqualToString:@"__MACOSX"])
            return NO;
    }
    return YES;
}

static BOOL PCDebuggerShouldFingerprintPath(NSString *relativePath)
{
    if (!PCDebuggerFingerprintPathIncluded(relativePath)) return NO;

    NSString *name = [[relativePath lastPathComponent] lowercaseString];
    NSString *ext = [[relativePath pathExtension] lowercaseString];
    if ([name isEqualToString:@"makefile"] ||
        [name isEqualToString:@"gnu makefile"] ||
        [name isEqualToString:@"configure"] ||
        [name isEqualToString:@"jamfile"] ||
        [name isEqualToString:@"jamroot"])
        return YES;

    NSArray *extensions = [NSArray arrayWithObjects:
        @"h", @"m", @"mm", @"c", @"cc", @"cpp", @"cxx", @"hpp",
        @"pch", @"s", @"asm", @"plist", @"strings", @"pbxproj",
        @"xcconfig", @"sh", @"command", @"py", @"rb", @"pl", @"txt",
        @"md", @"xml", @"xib", nil];
    return [extensions containsObject:ext];
}

static NSString *PCDebuggerMIQuotedField(NSString *raw, NSString *field)
{
    if (![raw isKindOfClass:[NSString class]] || [field length] == 0)
        return nil;

    NSString *needle = [NSString stringWithFormat:@"%@=\"", field];
    NSRange fieldRange = [raw rangeOfString:needle];
    if (fieldRange.location == NSNotFound)
        return nil;

    NSUInteger index = NSMaxRange(fieldRange);
    NSMutableString *value = [NSMutableString string];
    BOOL escaped = NO;
    while (index < [raw length]) {
        unichar c = [raw characterAtIndex:index++];
        if (escaped) {
            switch (c) {
                case 'n': [value appendString:@"\n"]; break;
                case 'r': [value appendString:@"\r"]; break;
                case 't': [value appendString:@"\t"]; break;
                default: [value appendFormat:@"%C", c]; break;
            }
            escaped = NO;
            continue;
        }
        if (c == '\\') {
            escaped = YES;
            continue;
        }
        if (c == '"')
            return value;
        [value appendFormat:@"%C", c];
    }
    return nil;
}

static BOOL PCDebuggerIsSafeMemoryAddressExpression(NSString *expression)
{
    if (![expression isKindOfClass:[NSString class]]) return NO;
    NSString *value = [expression stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([value length] == 0) return NO;

    /* A memory-read tool is observational.  Accept only a literal address,
       a variable/symbol name, &symbol, or a debugger register such as $sp.
       Parentheses/operators are deliberately excluded so this path cannot
       become arbitrary GDB expression evaluation. */
    if ([value hasPrefix:@"0x"] || [value hasPrefix:@"0X"]) {
        if ([value length] <= 2) return NO;
        NSUInteger i;
        for (i = 2; i < [value length]; i++) {
            unichar c = [value characterAtIndex:i];
            BOOL hex = ((c >= '0' && c <= '9') ||
                (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
            if (!hex) return NO;
        }
        return YES;
    }

    NSUInteger index = 0;
    if ([value characterAtIndex:0] == '&' || [value characterAtIndex:0] == '$') {
        index = 1;
        if (index >= [value length]) return NO;
    }
    unichar first = [value characterAtIndex:index];
    if (!((first >= 'a' && first <= 'z') ||
          (first >= 'A' && first <= 'Z') || first == '_'))
        return NO;
    index++;
    while (index < [value length]) {
        unichar c = [value characterAtIndex:index++];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_'))
            return NO;
    }
    return YES;
}

@interface PCDebuggerManager (Private)
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (NSDictionary *)debuggerRefusal:(NSDictionary *)refusal;
- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts;
- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message;
- (NSDictionary *)buildAuthorityRefusalForError:(NSError *)error defaultCode:(NSString *)code defaultMessage:(NSString *)message;
- (NSDictionary *)declaredRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition records:(NSArray *)records message:(NSString *)message;
- (NSDictionary *)refusal:(NSDictionary *)refusal declaringSessionRecords:(NSArray *)records;
- (NSDictionary *)refusal:(NSDictionary *)refusal afterTranscriptKind:(int)kind records:(NSArray *)records;
- (NSDictionary *)sendMICommandWire:(NSString *)wire token:(unsigned long long)token baselineStop:(unsigned long long)baselineStop
                            context:(NSDictionary *)context waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout;
- (NSArray *)activeRecordIdentifiers;
- (NSDictionary *)sessionLostRefusalForState:(NSString *)priorState session:(NSString *)session;
- (NSString *)stateCapturingSession:(NSString **)session;
- (NSDictionary *)startFailureResultForStage:(NSString *)stage hostFault:(BOOL)hostFault records:(NSArray *)records;
- (NSString *)quotedMIArgument:(NSString *)argument;
- (BOOL)startDebuggerWithTaskIdentifier:(NSString *)taskIdentifier mode:(NSString *)mode
                           failureStage:(NSString **)failureStage hostFault:(BOOL *)hostFault records:(NSArray **)records failureResult:(NSDictionary **)failureResult;
- (void)readerThread:(id)unused;
- (void)consumeBytes:(const unsigned char *)bytes length:(NSUInteger)length stdoutStream:(BOOL)stdoutStream;
- (void)consumeInferiorBytes:(const unsigned char *)bytes length:(NSUInteger)length;
- (BOOL)drainDescriptorsAfterExit;
- (void)consumeCompleteLine:(NSString *)line stdoutStream:(BOOL)stdoutStream;
- (void)handleMIRecord:(NSDictionary *)record;
- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix;
- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix outcome:(int *)outcome;
- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix outcome:(int *)outcome session:(NSString *)session descriptor:(int)descriptor;
- (NSDictionary *)evidenceRetentionStatusLocked;

- (NSDictionary *)sendMICommand:(NSString *)command waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout;
- (NSDictionary *)sendMICommand:(NSString *)command waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout expectedSession:(NSString *)expectedSession requireStopped:(BOOL)requireStopped;
- (void)setStateLocked:(NSString *)state;
- (BOOL)persistActiveRecordLocked;
- (void)publishUpdate;
- (void)publishUpdateOnMainThread:(id)unused;
- (void)finalizeDebuggerExitStatus:(int)waitStatus observed:(BOOL)observed waitErrno:(int)waitErrno;
- (NSDictionary *)sourceStateEvidence;
- (NSDictionary *)provenanceForApplicationPath:(NSString *)applicationPath executablePath:(NSString *)executablePath buildResult:(NSDictionary *)buildResult;
- (NSString *)sha256ForFilePath:(NSString *)path;
- (NSString *)debugSymbolsPathForApplicationPath:(NSString *)applicationPath executablePath:(NSString *)executablePath;
- (void)confirmActiveDebugSymbolEvidenceFromBreakpointResult:(NSDictionary *)breakResult session:(NSString *)session;
- (NSDictionary *)notStoppedRefusalForOperation:(NSString *)operation state:(NSString *)current session:(NSString *)session;
- (NSDictionary *)startPreflightRefusal;
- (NSString *)breakpointKeyForPath:(NSString *)relativePath line:(unsigned int)line;
- (NSDictionary *)insertActiveBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line;
- (NSDictionary *)insertActiveBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line expectedSession:(NSString *)session requireStopped:(BOOL)requireStopped;
- (BOOL)applyStoredBreakpointsToSession:(NSString *)session;
- (BOOL)persistRuntimeScenarioLocked;
- (void)addEvidenceRetentionStatusToDictionary:(NSMutableDictionary *)dictionary;
- (NSDictionary *)terminateDebuggerForSession:(NSString *)session attempted:(BOOL *)attempted;
- (void)captureFatalStopSnapshotThread:(NSDictionary *)context;
- (NSDictionary *)captureMachineStateSnapshot;
- (NSDictionary *)captureMachineStateSnapshotForStopContext:(NSDictionary *)context;
- (BOOL)stopContextIsCurrent:(NSDictionary *)context;
- (NSDictionary *)snapshotCommand:(NSString *)command context:(NSDictionary *)context changed:(BOOL *)changed;
@end

/* Add this call's known breakpoint-store write without changing the
 * originating refusal. UNKNOWN remains unknown and scoped rollback evidence
 * stays distinct from surviving records. */
NSDictionary *PCDBGRefusalAddingWrittenRecords(NSDictionary *refusal, NSArray *records)
{
    if (![refusal isKindOfClass:[NSDictionary class]] || [[refusal objectForKey:@"ok"] boolValue]) return refusal;
    return PCRefusalAddingKnownEffects(refusal, records, NO);
}

/* A completed MI command can still omit the requested observation. */
static void PCDBGMarkObservationUnavailable(NSMutableDictionary *result, NSString *field)
{
    id prior=[result objectForKey:@"missing_evidence"];
    NSMutableArray *missing=([prior isKindOfClass:[NSArray class]] ? [NSMutableArray arrayWithArray:prior] : [NSMutableArray array]);
    if (![missing containsObject:field]) [missing addObject:field];
    [result setObject:missing forKey:@"missing_evidence"];
    [result setObject:@"PARTIAL" forKey:@"completeness"];
    [result setObject:@"GDB completed the command but did not provide the requested typed observation." forKey:@"message"];
}

/* Only the host-generated fixed setup commands use this translation. */
static NSDictionary *PCDebuggerHostSetupFailure(NSDictionary *result, NSString *stage, BOOL breakpoint, NSArray *records)
{
    if (![[result objectForKey:@"code"] isEqual:@"DEBUGGER_MI_ERROR"]) return result;
    id mi=[result objectForKey:@"mi_result"];
    id payload=([mi isKindOfClass:[NSDictionary class]] ? [mi objectForKey:@"payload"] : nil);
    id native=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"msg"] : nil);
    NSString *message=([native isKindOfClass:[NSString class]] && [native length]>0U ? native : @"GDB rejected the host-generated setup command.");
    int mutation=PCRefusalMutationOf(result);
    NSArray *prior=[result objectForKey:@"mutation_records"];
    NSDictionary *refusal;
    if (mutation==PC_MUT_DECLARED && [prior isKindOfClass:[NSArray class]] && [prior count]>0U)
        refusal=(breakpoint ? PCRefusalDeclared(@"DEBUGGER",@"DEBUGGER_LAUNCH_BREAKPOINT_FAILED",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,prior,message)
                            : PCRefusalDeclared(@"DEBUGGER",@"DEBUGGER_FAILED",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,prior,message));
    else if (mutation==PC_MUT_UNKNOWN || mutation==PC_MUT_ROLLED_BACK)
        refusal=(breakpoint ? PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_LAUNCH_BREAKPOINT_FAILED",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message)
                            : PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_FAILED",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message));
    else refusal=(breakpoint ? PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_LAUNCH_BREAKPOINT_FAILED",PC_DISP_SCIENTIFIC,message,nil)
                             : PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_FAILED",PC_DISP_SCIENTIFIC,message,nil));
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:result];
    [extras removeObjectForKey:@"error"]; [extras setObject:stage forKey:@"stage"];
    refusal=PCRefusalWithExtras(refusal,extras);
    return PCRefusalAddingKnownEffects(refusal,([records isKindOfClass:[NSArray class]] ? records : [NSArray array]),NO);
}

/* Rev5 closure S5 (W1-19-007/W1-19-009): is a breakpoint retained at exactly this workspace-relative path and line? */
static BOOL PCDBGRetainedBreakpointExists(NSArray *records, NSString *relativePath, unsigned int line)
{
    NSUInteger i;
    if (![records isKindOfClass:[NSArray class]]) return NO;
    for (i = 0; i < [records count]; i++) {
        NSDictionary *record = [records objectAtIndex:i];
        if ([record isKindOfClass:[NSDictionary class]] &&
            [[record objectForKey:@"path"] isKindOfClass:[NSString class]] &&
            [[record objectForKey:@"path"] isEqualToString:relativePath] &&
            [[record objectForKey:@"line"] respondsToSelector:@selector(unsignedIntValue)] &&
            [[record objectForKey:@"line"] unsignedIntValue] == line)
            return YES;
    }
    return NO;
}

/* Rev5 closure S5 (F8-020): the GDB console command that opens `absolutePath` as a core file, or nil when GDB cannot address it:
 * not absolute (a leading '~' would be expanded), a control character, or trailing blanks (GDB strips them from the line). */
static NSString *PCDebuggerCoreFileConsoleCommand(NSString *absolutePath)
{
    NSUInteger n, i;
    unichar last;
    NSMutableString *command;
    if (absolutePath == nil) return nil;
    n = [absolutePath length];
    if (n == 0U || [absolutePath characterAtIndex:0] != '/') return nil;
    for (i = 0U; i < n; i++) {
        unichar c = [absolutePath characterAtIndex:i];
        if (c < 0x20 || c == 0x7f) return nil;
    }
    last = [absolutePath characterAtIndex:n - 1U];
    if (last == ' ' || last == '\t') return nil;
    command = [NSMutableString stringWithString:@"core-file "];
    [command appendString:absolutePath];
    return command;
}

@implementation PCDebuggerManager

+ (PCDebuggerManager *)sharedManagerForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *canonical = [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonical length] == 0) return nil;

    PCDebuggerManager *manager = nil;
    @synchronized(self) {
        if (PCSharedDebuggerManagers == nil)
            PCSharedDebuggerManagers = [[NSMutableDictionary alloc] init];
        manager = [PCSharedDebuggerManagers objectForKey:canonical];
        if (manager == nil) {
            manager = [[[PCDebuggerManager alloc] initWithWorkspaceRoot:canonical] autorelease];
            if (manager != nil)
                [PCSharedDebuggerManagers setObject:manager forKey:canonical];
        }
    }
    return manager;
}

+ (void)terminateAllDebuggerSessions
{
    NSArray *managers = nil;
    @synchronized(self) {
        managers = [[PCSharedDebuggerManagers allValues] retain];
    }
    NSEnumerator *enumerator = [managers objectEnumerator];
    PCDebuggerManager *manager = nil;
    while ((manager = [enumerator nextObject]) != nil) {
        if ([manager hasUnsettledOperation])
            [manager terminateDebugger];
    }
    [managers release];
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot = [workspaceRoot copy];
        _condition = [[NSCondition alloc] init];
        _descriptorLock = [[NSLock alloc] init];
        _gdbPID = -1;
        _gdbProcessGroup = -1;
        _gdbInputFD = -1;
        _gdbOutputFD = -1;
        _gdbErrorFD = -1;
        _inferiorFD = -1;
        _inferiorSlaveFD = -1;
        _transcriptFD = -1;
        _readerRunning = NO;
        _expectedShutdown = NO;
        _readerShouldStop = NO;
        _transcriptCaptureComplete = YES;
        _state = [@"DISCONNECTED" copy];
        _activeRecord = nil;
        _commandResults = [[NSMutableDictionary alloc] init];
        _lastStopRecord = nil;
        _unclassifiedRecords = [[NSMutableArray alloc] init];
        _stdoutBuffer = [[NSMutableData alloc] init];
        _stderrBuffer = [[NSMutableData alloc] init];
        _inferiorBuffer = [[NSMutableData alloc] init];
        _breakpointNumbersByKey = [[NSMutableDictionary alloc] init];
        _nextToken = 1ULL;
        _stopGeneration = 0ULL;
        _correlationFailures = 0U;
        _structuralFailures = 0U;
    }
    return self;
}

- (NSString *)workspaceRoot { return _workspaceRoot; }

- (NSString *)state
{ return [self stateCapturingSession:NULL]; }

- (NSString *)stateCapturingSession:(NSString **)session
{
    [_condition lock];
    NSString *value = [[_state retain] autorelease];
    if (session!=NULL) *session=[[[_activeRecord objectForKey:@"debugger_identifier"] retain] autorelease];
    [_condition unlock];
    return value;
}

- (BOOL)isSessionActive
{
    [_condition lock];
    BOOL active = (_gdbPID > 0 && _readerRunning);
    [_condition unlock];
    return active;
}

/* G5C16 R3 (provenance A.2 row; amend-provenance §3.2): the debugger's refusal families, thin wrappers over the
 * PCRefusalDeclaration constructors with emitter DEBUGGER.  Every refusal keeps the debugger `state` (A.2) and carries
 * the evidence retention status, flat (as before) and as `evidence_retention_status` (F37-09).  Callers never hold
 * _condition (state and evidenceRetentionStatus lock it). */
- (NSDictionary *)debuggerRefusal:(NSDictionary *)refusal
{
    NSDictionary *retention = [self evidenceRetentionStatus];
    NSMutableDictionary *extras = [NSMutableDictionary dictionaryWithDictionary:retention];
    NSString *state = [self state];
    [extras setObject:retention forKey:@"evidence_retention_status"];
    [extras setObject:(state != nil ? state : @"DISCONNECTED") forKey:@"state"];
    return PCRefusalWithExtras(refusal, extras);
}

- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message
{
    return [self debuggerRefusal:PCRefusalModel(@"DEBUGGER", code, provenance, disposition, message)];
}

- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts
{
    return [self debuggerRefusal:PCRefusalEnvironment(@"DEBUGGER", code, disposition, message, facts)];
}

- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message
{
    return [self debuggerRefusal:PCRefusalHost(@"DEBUGGER", code, invariant, facts, message)];
}

- (NSDictionary *)buildAuthorityRefusalForError:(NSError *)error defaultCode:(NSString *)code defaultMessage:(NSString *)message
{
    NSString *text=(error!=nil ? [error localizedDescription] : message);
    if (![[error domain] isEqual:@"PantheonCode.BuildHistory"])
        return [self debuggerRefusal:PCRefusalUnknown(@"DEBUGGER",code,text)];
    NSInteger cause=[error code];
    if (cause==15 || cause==24 || cause==28)
        return [self hostFault:@"DEBUGGER_BUILD_HISTORY_UNAVAILABLE" invariant:@"DEBUGGER_BUILD_HISTORY_READABLE" facts:[NSDictionary dictionaryWithObject:[NSNumber numberWithInteger:cause] forKey:@"build_history_error"] message:text];
    if (cause==10 || cause==11 || cause==12 || cause==13 || cause==14 || cause==16)
        return [self modelRefusal:@"DEBUGGER_BUILD_AUTHORITY_INVALID" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:text];
    if (cause==25 || cause==26 || cause==27)
        return [self modelRefusal:@"DEBUGGER_BUILD_PRODUCT_STALE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:text];
    return [self debuggerRefusal:PCRefusalUnknown(@"DEBUGGER",code,text)];
}

/* G5C16 S5/S6: a failed durable write (or a failure after the session transcript file may have been created) does not prove nothing was
 * written, so the host fault declares mutation UNKNOWN, not NONE. */
- (NSDictionary *)hostFaultUnknown:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message
{
    return [self debuggerRefusal:PCRefusalHostWithMutation(@"DEBUGGER", code, invariant, facts, PC_MUT_UNKNOWN, nil, message)];
}

/* A.3: a refusal after this call durably wrote the session transcript/scenario records (an evidence transcript, not
 * authority): DECLARED with those record ids. */
- (NSDictionary *)declaredRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition records:(NSArray *)records message:(NSString *)message
{
    return [self debuggerRefusal:PCRefusalDeclared(@"DEBUGGER", code, provenance, disposition, records, message)];
}

/* A refusal produced inside a launch/attach/core call (e.g. an MI failure) after the session records of this call were
 * written: the same code, provenance and disposition, declaring the written records (A.3).  A result that already
 * declares a mutation, merge any other known session records; keep the existing classification and extra keys. */
- (NSDictionary *)refusal:(NSDictionary *)refusal declaringSessionRecords:(NSArray *)records
{
    NSString *code = [refusal objectForKey:@"code"];
    NSString *text = [refusal objectForKey:@"error"];
    NSString *prefix;
    NSString *message;
    NSMutableDictionary *extras;
    NSDictionary *declared;
    int provenance = PCRefusalProvenanceOf(refusal);
    if (![[refusal objectForKey:@"ok"] boolValue] && PCRefusalMutationOf(refusal) == PC_MUT_DECLARED && [records count] > 0U)
        return PCRefusalAddingKnownEffects(refusal, records, NO);
    if ([[refusal objectForKey:@"ok"] boolValue] || PCRefusalMutationOf(refusal) != PC_MUT_NONE ||
        [records count] == 0U || ![code isKindOfClass:[NSString class]] || provenance == PC_PROV_ABSENT)
        return refusal;
    prefix = [code stringByAppendingString:@": "];
    message = ([text isKindOfClass:[NSString class]] && [text hasPrefix:prefix]) ? [text substringFromIndex:[prefix length]] : text;
    if (provenance == PC_PROV_HOST)
        declared = PCRefusalHostWithMutation([refusal objectForKey:@"emitter"], code, [refusal objectForKey:@"invariant"],
            [refusal objectForKey:@"host_facts"], PC_MUT_DECLARED, records, message);
    else
        declared = PCRefusalDeclared([refusal objectForKey:@"emitter"], code, provenance, PCRefusalDispositionOf(refusal),
            records, message);
    extras = [NSMutableDictionary dictionaryWithDictionary:refusal];
    return PCRefusalWithExtras(declared, extras);
}

/* What the transcript append of a sendMICommand: call did, composed onto that call's result (owner 10 Oct, item 5): kind 0 nothing was
 * written (unchanged); 1 a complete line in the active record (a NONE refusal becomes DECLARED with its identifiers, as for every
 * session-record write); 2 a failed or partial write (a NONE or DECLARED refusal becomes UNKNOWN: never proven NONE).  The failure itself
 * stays best-effort evidence retention, latched in the record. */
- (NSDictionary *)refusal:(NSDictionary *)refusal afterTranscriptKind:(int)kind records:(NSArray *)records
{
    /* sendMICommandWire: can return exactly three refusals; each is re-declared with its own literal code (no computed code, so the
     * declaration stays checkable by the gate's literal-code rules).  A successful result is returned as it is. */
    NSString *code = [refusal objectForKey:@"code"];
    NSString *text = [refusal objectForKey:@"error"];
    NSString *message;
    NSMutableDictionary *merged;
    NSMutableArray *declared;
    NSArray *prior;
    if (kind == 0 || [[refusal objectForKey:@"ok"] boolValue] || ![code isKindOfClass:[NSString class]])
        return refusal;
    if (PCRefusalMutationOf(refusal) == PC_MUT_UNKNOWN)
        return PCRefusalAddingKnownEffects(refusal,(kind==1 ? records : [NSArray array]),kind!=1);
    if ([code isEqualToString:@"DEBUGGER_SESSION_LOST"])
        return PCRefusalAddingKnownEffects(refusal,(kind==1 ? records : [NSArray array]),kind!=1);
    message = ([text isKindOfClass:[NSString class]] && [text hasPrefix:[code stringByAppendingString:@": "]])
        ? [text substringFromIndex:[code length] + 2U] : text;
    merged = [NSMutableDictionary dictionaryWithDictionary:refusal];
    prior = [refusal objectForKey:@"mutation_records"];
    declared = [NSMutableArray arrayWithArray:(kind == 1 && [prior isKindOfClass:[NSArray class]] ? prior : [NSArray array])];
    if (kind == 1) {
        NSUInteger index;
        for (index = 0U; index < [records count]; index++)
            if (![declared containsObject:[records objectAtIndex:index]]) [declared addObject:[records objectAtIndex:index]];
    }
    if ([code isEqualToString:@"DEBUGGER_WRITE_FAILED"])
        return PCRefusalWithExtras(PCRefusalHostWithMutation(@"DEBUGGER", @"DEBUGGER_WRITE_FAILED", @"DEBUGGER_MI_COMMAND_WRITTEN",
            [refusal objectForKey:@"host_facts"], (kind == 1 ? PC_MUT_DECLARED : PC_MUT_UNKNOWN), declared, message), merged);
    if ([code isEqualToString:@"DEBUGGER_MI_TIMEOUT"])
        return PCRefusalWithExtras(kind == 1
            ? PCRefusalDeclared(@"DEBUGGER", @"DEBUGGER_MI_TIMEOUT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, declared, message)
            : PCRefusalRolledBack(@"DEBUGGER", @"DEBUGGER_MI_TIMEOUT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, nil, nil, nil, nil, message),
            merged);
    if ([code isEqualToString:@"DEBUGGER_MI_ERROR"])
        return PCRefusalWithExtras(kind == 1
            ? PCRefusalDeclared(@"DEBUGGER", @"DEBUGGER_MI_ERROR", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, declared, message)
            : PCRefusalRolledBack(@"DEBUGGER", @"DEBUGGER_MI_ERROR", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, nil, nil, nil, nil, message),
            merged);
    return refusal;
}

- (NSArray *)activeRecordIdentifiers
{
    NSMutableArray *records = [NSMutableArray array];
    [_condition lock];
    if (_activeRecord != nil) {
        id debuggerIdentifier = [_activeRecord objectForKey:@"debugger_identifier"];
        id scenarioIdentifier = [_activeRecord objectForKey:@"scenario_identifier"];
        if ([debuggerIdentifier isKindOfClass:[NSString class]]) [records addObject:debuggerIdentifier];
        if ([scenarioIdentifier isKindOfClass:[NSString class]]) [records addObject:scenarioIdentifier];
    }
    [_condition unlock];
    return records;
}

/* O-28 (provenance B.2) / PD-2: a LOST or DESYNCHRONIZED session.  The manager first tears the session down (the host
 * teardown, which persists the scenario transcript record), then refuses with DEBUGGER_SESSION_LOST (ENVIRONMENT, 3),
 * DECLARED with that record.  A "DEBUGGER FAILED" state (initial evidence transcript not persisted) is HOST
 * DEBUGGER_WRITE_FAILED. */
- (NSDictionary *)sessionLostRefusalForState:(NSString *)priorState session:(NSString *)session
{
    [_condition lock];
    BOOL same=(session!=nil && [_state isEqualToString:priorState] &&
               [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]);
    NSString *scenario=(same ? [[[_activeRecord objectForKey:@"scenario_identifier"] copy] autorelease] : nil);
    NSDictionary *retention=(same ? [self evidenceRetentionStatusLocked] : [NSDictionary dictionary]);
    [_condition unlock];
    BOOL attempted=NO;
    NSDictionary *teardown=(same && ![priorState isEqualToString:@"DEBUGGER FAILED"]
        ? [self terminateDebuggerForSession:session attempted:&attempted] : nil);
    NSDictionary *refusal=([priorState isEqualToString:@"DEBUGGER FAILED"]
        ? PCRefusalHost(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_EVIDENCE_PERSISTED",
            [NSDictionary dictionaryWithObject:priorState forKey:@"prior_state"],@"The debugger session's initial evidence transcript could not be persisted.")
        : PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
            @"The debugger session is unavailable. Launch or attach again.",nil));
    if (teardown!=nil && attempted) {
        NSMutableArray *known=[NSMutableArray array];
        if ([[teardown objectForKey:@"debugger_history_persisted"] boolValue]) [known addObject:session];
        if ([[teardown objectForKey:@"runtime_scenario_persisted"] boolValue] && [scenario length]>0U) [known addObject:scenario];
        BOOL uncertain=(![[teardown objectForKey:@"debugger_history_persisted"] boolValue] ||
                        ![[teardown objectForKey:@"runtime_scenario_persisted"] boolValue]);
        refusal=PCRefusalAddingKnownEffects(refusal,known,uncertain);
        retention=([teardown objectForKey:@"evidence_retention_status"] ?: retention);
    }
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:retention];
    [extras setObject:retention forKey:@"evidence_retention_status"];
    [extras setObject:(priorState ?: @"LOST") forKey:@"state"];
    return PCRefusalWithExtras(refusal,extras);
}

/* PD-2: gdb (an external tool) could not be started or did not answer its handshake -> DEBUGGER_FAILED (ENVIRONMENT, 3);
 * Pantheon's own evidence storage failed -> DEBUGGER_WRITE_FAILED (HOST, 2, invariant DEBUGGER_EVIDENCE_PERSISTED). */
- (NSDictionary *)startFailureResultForStage:(NSString *)stage hostFault:(BOOL)hostFault records:(NSArray *)records
{
    NSDictionary *facts = [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"UNKNOWN") forKey:@"stage"];
    /* G5C16 S5/S6: every caller runs -startPreflightRefusal first, so a failure reported here comes from the attempt itself, which may have
     * created the debugger log directory and the session transcript file.  A host fault (log root, transcript create, initial evidence
     * persistence, a lost start race) is a failed write: UNKNOWN.  A failure after the transcript exists declares its records. */
    if (hostFault || [records count] == 0U)
        return [self hostFaultUnknown:@"DEBUGGER_WRITE_FAILED" invariant:@"DEBUGGER_EVIDENCE_PERSISTED" facts:facts
                              message:@"Pantheon Code could not create or persist the debugger session's evidence transcript."];
    return PCRefusalWithExtras([self declaredRefusal:@"DEBUGGER_FAILED" provenance:PC_PROV_ENVIRONMENT
                                           disposition:PC_DISP_SCIENTIFIC records:records
                                               message:@"Pantheon Code could not start Apple GDB in MI2 mode."],
                               [NSDictionary dictionaryWithObject:facts forKey:@"environment_facts"]);
}

/* G5C16 S5/S6: the checks that fail before the attempt creates anything (nothing was written, so these refusals declare NONE truthfully).
 * Each launch / attach / core entry runs this immediately before -startDebuggerWithTaskIdentifier:...; nil = proceed. */
- (NSDictionary *)startPreflightRefusal
{
    if ([self hasUnsettledOperation])
        return [self modelRefusal:@"DEBUGGER_ALREADY_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"A debugger session is already active for this workspace."];
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/bin/gdb"])
        return [self environmentRefusal:@"DEBUGGER_FAILED" disposition:PC_DISP_SCIENTIFIC
                                message:@"Pantheon Code could not start Apple GDB in MI2 mode."
                                  facts:[NSDictionary dictionaryWithObject:@"GDB_NOT_EXECUTABLE" forKey:@"stage"]];
    return nil;
}

- (NSDictionary *)capabilities
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"mi2", @"machine_interface",
        @"Apple gdb-967 Leopard qualification", @"qualification_family",
        PCDebuggerHostArchitecture(), @"host_architecture",
        [NSNumber numberWithBool:YES], @"debug_launch",
        [NSNumber numberWithBool:YES], @"debug_attach",
        [NSNumber numberWithBool:YES], @"breakpoint",
        [NSNumber numberWithBool:YES], @"continue",
        [NSNumber numberWithBool:NO], @"pause",
        @"UNSUPPORTED: gdb-967 rejected target-async and qualified controller SIGINT did not stop the inferior.", @"pause_detail",
        [NSNumber numberWithBool:YES], @"step",
        [NSNumber numberWithBool:YES], @"next",
        [NSNumber numberWithBool:YES], @"finish",
        [NSNumber numberWithBool:YES], @"threads",
        [NSNumber numberWithBool:YES], @"stack",
        [NSNumber numberWithBool:YES], @"locals",
        [NSNumber numberWithBool:YES], @"arguments",
        [NSNumber numberWithBool:YES], @"memory_read_legacy",
        [NSNumber numberWithBool:NO], @"memory_read_bytes",
        [NSNumber numberWithBool:YES], @"detach",
        nil];
}

- (NSArray *)debuggerHistory
{
    NSArray *rows=[PCDebuggerHistoryStore debuggerHistoryForWorkspaceRoot:_workspaceRoot];
    [_condition lock];
    NSDictionary *active=(_gdbPID>0 && _readerRunning && _activeRecord!=nil
        ? [[NSDictionary alloc] initWithDictionary:_activeRecord] : nil);
    [_condition unlock];
    NSString *activeID=[active objectForKey:@"debugger_identifier"];
    NSMutableArray *owned=[NSMutableArray array];
    if (rows==nil) [owned addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"state",@"Debugger history is unavailable; workspace association is unknown.",@"message",nil]];
    NSArray *scenarios=([PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:_workspaceRoot childName:@"RuntimeScenarios" createIfMissing:NO error:NULL]!=nil
        ? [PCRuntimeScenarioStore scenariosForWorkspaceRoot:_workspaceRoot] : nil);
    for (NSDictionary *row in rows) {
        id session=[row objectForKey:@"debugger_identifier"], scenario=[row objectForKey:@"scenario_identifier"];
        NSUInteger matches=0U;
        if (activeID!=nil && [activeID isEqual:session]) continue;
        if ([session isKindOfClass:[NSString class]] && [session length]>0U && [scenario isKindOfClass:[NSString class]] && [scenario length]>0U)
            for (NSDictionary *witness in scenarios) {
                id captured=[witness objectForKey:@"captured_evidence"];
                if ([[witness objectForKey:@"scenario_identifier"] isEqual:scenario] && [captured isKindOfClass:[NSDictionary class]] && [[captured objectForKey:@"debugger_identifier"] isEqual:session]) matches++;
            }
        if ([[row objectForKey:@"state"] isEqual:@"UNAVAILABLE"] || matches==1U) [owned addObject:row];
    }
    if (active!=nil) [owned insertObject:active atIndex:0U];
    [active release];
    return owned;
}

/* A retained scenario in the currently owned history binds the exact
 * debugger session. A workspace pathname alone does not survive Start Fresh. */
- (BOOL)recordHasCurrentHistoryOwner:(NSDictionary *)record
{
    id session=[record objectForKey:@"debugger_identifier"], scenario=[record objectForKey:@"scenario_identifier"];
    if (![session isKindOfClass:[NSString class]] || [session length]==0U ||
        ![scenario isKindOfClass:[NSString class]] || [scenario length]==0U) return NO;
    if ([PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:_workspaceRoot childName:@"RuntimeScenarios" createIfMissing:NO error:NULL]==nil) return NO;
    NSArray *rows=[PCRuntimeScenarioStore scenariosForWorkspaceRoot:_workspaceRoot];
    NSUInteger matches=0U;
    for (NSDictionary *row in rows) {
        id captured=[row objectForKey:@"captured_evidence"];
        if ([[row objectForKey:@"scenario_identifier"] isEqual:scenario] &&
            [captured isKindOfClass:[NSDictionary class]] && [[captured objectForKey:@"debugger_identifier"] isEqual:session]) matches++;
    }
    return (matches==1U);
}

- (NSDictionary *)debuggerStatus
{
    [_condition lock];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        _state, @"state",
        [self capabilities], @"capabilities",
        [NSNumber numberWithInt:_gdbPID], @"gdb_pid",
        [NSNumber numberWithBool:(_gdbPID > 0 && _readerRunning)], @"session_active",
        nil];
    if (_activeRecord != nil)
        [result setObject:[NSDictionary dictionaryWithDictionary:_activeRecord] forKey:@"record"];
    if (_lastStopRecord != nil)
        [result setObject:_lastStopRecord forKey:@"last_stop_record"];
    if ([_unclassifiedRecords count] > 0)
        [result setObject:[NSArray arrayWithArray:_unclassifiedRecords]
                   forKey:@"unclassified_debugger_output"];
    [_condition unlock];
    NSDictionary *record=[result objectForKey:@"record"];
    BOOL current=(record!=nil && [self recordHasCurrentHistoryOwner:record]);
    if (current) {
        [_condition lock];
        current=([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:[record objectForKey:@"debugger_identifier"]] &&
                 [[_activeRecord objectForKey:@"scenario_identifier"] isEqual:[record objectForKey:@"scenario_identifier"]]);
        [_condition unlock];
    }
    if (record!=nil && !current) {
        [result removeObjectForKey:@"record"];
        [result removeObjectForKey:@"last_stop_record"];
        [result removeObjectForKey:@"unclassified_debugger_output"];
        [result setObject:@"Current workspace association is unavailable; existing debugger process custody is unchanged." forKey:@"message"];
    }
    return result;
}

/* A status offer does not grant access to debugger records or raw inferior data. */
- (NSDictionary *)debuggerStatusSummary
{
    NSDictionary *full=[self debuggerStatus];
    NSMutableDictionary *summary=[NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"ok", @"state", @"capabilities", @"gdb_pid", @"session_active", @"message", nil]) {
        id value=[full objectForKey:key];
        if (value!=nil) [summary setObject:value forKey:key];
    }
    return summary;
}

- (NSString *)quotedMIArgument:(NSString *)argument
{
    NSString *value = (argument != nil ? argument : @"");
    value = [value stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
    value = [value stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
    value = [value stringByReplacingOccurrencesOfString:@"\n" withString:@"\\n"];
    value = [value stringByReplacingOccurrencesOfString:@"\r" withString:@"\\r"];
    return [NSString stringWithFormat:@"\"%@\"", value];
}

- (BOOL)hasUnsettledOperation
{
    BOOL unsettled=NO;
    @synchronized(self) {
        [_condition lock];
        if (_gdbPID<=0 && !_readerRunning && _gdbProcessGroup>1 && kill((pid_t)-_gdbProcessGroup,0)<0 && errno==ESRCH)
            _gdbProcessGroup=-1;
        unsettled=(_supervisionStartReserved || _supervisionFinishing || (_gdbPID>0 && _readerRunning) || _gdbProcessGroup>1);
        [_condition unlock];
    }
    return unsettled;
}

- (BOOL)hasUnsettledOperationForTaskIdentifier:(NSString *)taskIdentifier
{
    BOOL owned=NO;
    if (![taskIdentifier isKindOfClass:[NSString class]] || [taskIdentifier length]==0U) return NO;
    [self hasUnsettledOperation]; /* Retire only an observed absent owned group. */
    @synchronized(self) {
        [_condition lock];
        owned=(_supervisionStartReserved && [_supervisionStartTaskIdentifier isEqual:taskIdentifier]) ||
            ((_supervisionFinishing || (_gdbPID>0 && _readerRunning) || _gdbProcessGroup>1) &&
             [[_activeRecord objectForKey:@"task_identifier"] isEqual:taskIdentifier]);
        [_condition unlock];
    }
    return owned;
}

/* G5C16 PD-2: the failing fact is reported so the caller can tell the external tool (gdb, the OS process facilities:
 * ENVIRONMENT) from Pantheon's own evidence storage (HOST).  *records names the session records this call wrote
 * before failing (the handshake failure after the initial evidence was persisted). */
- (BOOL)startDebuggerWithTaskIdentifier:(NSString *)taskIdentifier mode:(NSString *)mode
                           failureStage:(NSString **)failureStage hostFault:(BOOL *)hostFault records:(NSArray **)records failureResult:(NSDictionary **)failureResult
{
    if (failureResult != NULL) *failureResult = nil;
    if (failureStage != NULL) *failureStage = nil;
    if (hostFault != NULL) *hostFault = NO;
    if (records != NULL) *records = nil;
    /* G5C16 S5/S6: the pure pre-effect checks (a session is already running; gdb is not executable) now run in -startPreflightRefusal, which each
     * caller runs BEFORE this method.  Only the lost-race guard stays here: a session that appeared between that check and this one is reported
     * as a host fault (declared UNKNOWN by -startFailureResultForStage:...), never as a refusal that claims nothing happened. */
    BOOL alreadyReserved=NO;
    @synchronized(self) {
        alreadyReserved=(_supervisionStartReserved || _supervisionFinishing);
        if (!alreadyReserved) { _supervisionStartTaskIdentifier=[taskIdentifier copy]; _supervisionStartReserved=YES; }
    }
    if (alreadyReserved) {
        if (failureStage != NULL) *failureStage = @"SESSION_ALREADY_RUNNING";
        if (hostFault != NULL) *hostFault = YES;
        return NO;
    }
    @try {
    [_condition lock];
    if (_gdbPID > 0 || _readerRunning || _gdbProcessGroup > 1) {
        [_condition unlock];
        if (failureStage != NULL) *failureStage = @"SESSION_ALREADY_RUNNING";
        if (hostFault != NULL) *hostFault = YES;
        return NO;
    }
    [_condition unlock];

    NSString *gdbPath = @"/usr/bin/gdb";

    NSString *logsRoot = [PCDebuggerHistoryStore debuggerLogsRoot];
    if ([logsRoot length] == 0) {
        if (failureStage != NULL) *failureStage = @"DEBUGGER_LOGS_ROOT_UNAVAILABLE";
        if (hostFault != NULL) *hostFault = YES;
        return NO;
    }
    NSString *identifier=PCIdentityMintAtRoot(@"SESSION",[PCDebuggerHistoryStore debuggerHistoryRoot]);
    if (identifier==nil) {
        if (failureStage!=NULL) *failureStage=@"IDENTITY_RESERVATION_FAILED";
        if (hostFault!=NULL) *hostFault=YES;
        return NO;
    }
    /* A scenario is a separate durable record owned by RuntimeScenarios,
       not an alias for the DebuggerHistory session. Reserve both before
       creating a transcript or spawning gdb. */
    NSString *scenarioRoot=[PCRuntimeScenarioStore scenarioRootForWorkspaceRoot:_workspaceRoot error:NULL];
    NSString *scenarioIdentifier=PCIdentityMintAtRoot(@"SCENARIO",scenarioRoot);
    if (scenarioIdentifier==nil) {
        if (failureStage!=NULL) *failureStage=@"SCENARIO_IDENTITY_RESERVATION_FAILED";
        if (hostFault!=NULL) *hostFault=YES;
        return NO;
    }
    NSString *transcriptPath = [logsRoot stringByAppendingPathComponent:
        [NSString stringWithFormat:@"debugger-%@.log", identifier]];
    int transcriptFD = PCDebuggerOpenExclusiveOutputFile([transcriptPath fileSystemRepresentation]);
    if (transcriptFD < 0) {
        if (failureStage != NULL) *failureStage = @"TRANSCRIPT_CREATE_FAILED";
        if (hostFault != NULL) *hostFault = YES;
        return NO;
    }
    BOOL initialTranscriptComplete=PCDebuggerConfirmTranscript(transcriptFD,transcriptPath);
    /* G5C16 S5/S6: from here the session transcript file `debugger-<identifier>.log` exists, so every later failure of this call declares it. */
    if (records != NULL) *records = [NSArray arrayWithObject:identifier];

    const char *workspaceBytes = [_workspaceRoot fileSystemRepresentation];
    char *workspaceFileSystemPath =
        (workspaceBytes != NULL ? strdup(workspaceBytes) : NULL);
    if (workspaceFileSystemPath == NULL) {
        PCDebuggerCloseFD(&transcriptFD);
        if (failureStage != NULL) *failureStage = @"WORKSPACE_PATH_UNAVAILABLE";   /* allocation failure: environment */
        return NO;
    }

    int inputPipe[2] = {-1, -1};
    int outputPipe[2] = {-1, -1};
    int errorPipe[2] = {-1, -1};
    if (pipe(inputPipe) != 0 || pipe(outputPipe) != 0 || pipe(errorPipe) != 0) {
        PCDebuggerCloseFD(&inputPipe[0]); PCDebuggerCloseFD(&inputPipe[1]);
        PCDebuggerCloseFD(&outputPipe[0]); PCDebuggerCloseFD(&outputPipe[1]);
        PCDebuggerCloseFD(&errorPipe[0]); PCDebuggerCloseFD(&errorPipe[1]);
        PCDebuggerCloseFD(&transcriptFD);
        free(workspaceFileSystemPath);
        if (failureStage != NULL) *failureStage = @"PIPE_CREATE_FAILED";
        return NO;
    }
    /* Rev5 D-01: the inferior's own terminal (see PCDebuggerOpenInferiorTerminal). */
    int inferiorMaster = -1;
    int inferiorSlave = -1;
    char inferiorTerminalPath[128];
    inferiorTerminalPath[0] = '\0';
    /* Rev6 V1 (R6-002): REV6.DEBUGGER.INFERIOR_TERMINAL_OPEN takes the pty-failure branch (Debug only). */
    if (PC_FAULT_FAILS("REV6.DEBUGGER.INFERIOR_TERMINAL_OPEN") ||
        !PCDebuggerOpenInferiorTerminal(&inferiorMaster, &inferiorSlave, inferiorTerminalPath, sizeof(inferiorTerminalPath)) ||
        !PCDebuggerInferiorTerminalPathIsSafe(inferiorTerminalPath)) {
        PCDebuggerCloseFD(&inferiorMaster); PCDebuggerCloseFD(&inferiorSlave);
        PCDebuggerCloseFD(&inputPipe[0]); PCDebuggerCloseFD(&inputPipe[1]);
        PCDebuggerCloseFD(&outputPipe[0]); PCDebuggerCloseFD(&outputPipe[1]);
        PCDebuggerCloseFD(&errorPipe[0]); PCDebuggerCloseFD(&errorPipe[1]);
        PCDebuggerCloseFD(&transcriptFD);
        free(workspaceFileSystemPath);
        if (failureStage != NULL) *failureStage = @"INFERIOR_TERMINAL_FAILED";
        return NO;
    }

    /* D18-09: gdb is created by the canonical spawn primitive. */
    char *gdbArgv[5];
    gdbArgv[0] = (char *)"/usr/bin/gdb";
    gdbArgv[1] = (char *)"--quiet";
    gdbArgv[2] = (char *)"--nx";
    gdbArgv[3] = (char *)"--interpreter=mi2";
    gdbArgv[4] = NULL;
    PCProcessSpawnSpec spawnSpec;
    PCProcessSpawnHandle spawnHandle;
    PCProcessSpawnStatus spawnStatus;
    memset(&spawnSpec, 0, sizeof(spawnSpec));
    memset(&spawnStatus, 0, sizeof(spawnStatus));
    spawnSpec.path = gdbArgv[0];
    spawnSpec.argv = gdbArgv;
    spawnSpec.envp = environ;
    spawnSpec.workingDirectory = workspaceFileSystemPath;
    spawnSpec.standardInputFD = inputPipe[0];
    spawnSpec.standardOutputFD = outputPipe[1];
    spawnSpec.standardErrorFD = errorPipe[1];
    spawnSpec.newSession = 0;
    int spawned = PCProcessSpawn(&spawnSpec, &spawnHandle);
    pid_t pid = (spawned ? (pid_t)spawnHandle.pid : (pid_t)-1);
    if (spawned) {
        PCProcessSpawnCollectStatus(&spawnHandle, &spawnStatus);
        if (spawnStatus.execFailed) {
            int reaped = 0;
            while (waitpid(pid, &reaped, 0) < 0 && errno == EINTR) {}
            pid = (pid_t)-1;
        }
    }

    close(inputPipe[0]); inputPipe[0] = -1;
    close(outputPipe[1]); outputPipe[1] = -1;
    close(errorPipe[1]); errorPipe[1] = -1;
    free(workspaceFileSystemPath);
    workspaceFileSystemPath = NULL;

    if (pid < 0) {
        PCDebuggerCloseFD(&inputPipe[1]);
        PCDebuggerCloseFD(&outputPipe[0]);
        PCDebuggerCloseFD(&errorPipe[0]);
        PCDebuggerCloseFD(&inferiorMaster);
        PCDebuggerCloseFD(&inferiorSlave);
        PCDebuggerCloseFD(&transcriptFD);
        if (failureStage != NULL) *failureStage = @"GDB_SPAWN_FAILED";
        return NO;
    }

    [_condition lock];
    _gdbPID = (int)pid;
    _gdbProcessGroup = (int)pid;
    _gdbInputFD = inputPipe[1];
    _gdbOutputFD = outputPipe[0];
    _gdbErrorFD = errorPipe[0];
    _inferiorFD = inferiorMaster;
    _inferiorSlaveFD = inferiorSlave;
    _transcriptFD = transcriptFD;
    _readerRunning = YES;
    _expectedShutdown = NO;
    _readerShouldStop = NO;
    _transcriptCaptureComplete = initialTranscriptComplete;
    _nextToken = 1ULL;
    _stopGeneration = 0ULL;
    _correlationFailures = 0U;
    _structuralFailures = 0U;
    [_commandResults removeAllObjects];
    [_unclassifiedRecords removeAllObjects];
    [_breakpointNumbersByKey removeAllObjects];
    [_stdoutBuffer setLength:0];
    [_stderrBuffer setLength:0];
    [_inferiorBuffer setLength:0];
    [_lastStopRecord release];
    _lastStopRecord = nil;
    [self setStateLocked:@"CONNECTED"];

    [_activeRecord release];
    _activeRecord = [[NSMutableDictionary alloc] initWithObjectsAndKeys:
        identifier, @"debugger_identifier",
        _workspaceRoot, @"workspace_root",
        [NSDate date], @"started_at",
        @"CONNECTED", @"state",
        gdbPath, @"gdb_path",
        @"mi2", @"machine_interface",
        PCDebuggerHostArchitecture(), @"host_architecture",
        (mode != nil ? mode : @"unknown"), @"mode",
        transcriptPath, @"transcript_path",
        [self capabilities], @"capabilities",
        scenarioIdentifier, @"scenario_identifier",
        PCProcessIncarnationToken(), @"owner_process_incarnation",
        nil];
    if ([taskIdentifier length] > 0)
        [_activeRecord setObject:taskIdentifier forKey:@"task_identifier"];
    [_activeRecord setObject:[NSNumber numberWithBool:initialTranscriptComplete] forKey:@"transcript_capture_complete"];
    if (!initialTranscriptComplete) [_activeRecord setObject:@"Debugger transcript durability could not be confirmed." forKey:@"transcript_capture_error"];
    BOOL initialEvidencePersisted = [self persistActiveRecordLocked];
    if (!initialEvidencePersisted) {
        int failedPID = _gdbPID;
        int failedGroup = _gdbProcessGroup;
        _expectedShutdown = YES;
        _readerShouldStop = YES;
        [self setStateLocked:@"DEBUGGER FAILED"];
        if (_activeRecord != nil) {
            [_activeRecord setObject:@"INITIAL_EVIDENCE_PERSISTENCE_FAILED" forKey:@"terminal_outcome"];
            [self persistRuntimeScenarioLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
        PCDebuggerCloseFD(&_gdbInputFD);
        PCDebuggerCloseFD(&_gdbOutputFD);
        PCDebuggerCloseFD(&_gdbErrorFD);
        PCDebuggerCloseFD(&_inferiorFD);
        PCDebuggerCloseFD(&_inferiorSlaveFD);
        PCDebuggerCloseFD(&_transcriptFD);
        _gdbPID = -1;
        _gdbProcessGroup = -1;
        _readerRunning = NO;
        [_activeRecord release];
        _activeRecord = nil;
        [self setStateLocked:@"DISCONNECTED"];
        [_condition unlock];
        if (failedGroup > 1) kill(-failedGroup, SIGKILL);
        else if (failedPID > 1) kill(failedPID, SIGKILL);
        if (failedPID > 1) {
            int ignoredStatus = 0;
            while (waitpid((pid_t)failedPID, &ignoredStatus, 0) < 0 && errno == EINTR) { }
        }
        if (failureStage != NULL) *failureStage = @"INITIAL_EVIDENCE_NOT_PERSISTED";
        if (hostFault != NULL) *hostFault = YES;
        return NO;
    }
    if (records != NULL) {
        NSMutableArray *written = [NSMutableArray arrayWithObject:identifier];
        id scenarioIdentifier = [_activeRecord objectForKey:@"scenario_identifier"];
        if ([scenarioIdentifier isKindOfClass:[NSString class]]) [written addObject:scenarioIdentifier];
        *records = written;
    }
    [_condition unlock];

    [NSThread detachNewThreadSelector:@selector(readerThread:)
                             toTarget:self
                           withObject:nil];

    /* Initial commands also prove token/result correlation on this host. */
    NSDictionary *pagination = [self sendMICommand:@"-gdb-set pagination off"
                                       waitForStop:NO timeout:5.0 expectedSession:identifier requireStopped:NO];
    if (![[pagination objectForKey:@"ok"] boolValue]) {
        NSDictionary *qualified=PCDebuggerHostSetupFailure(pagination,@"GDB_HANDSHAKE_PAGINATION",NO,(records!=NULL ? *records : nil));
        if (failureResult != NULL) *failureResult = [[qualified retain] autorelease];
        [self terminateDebuggerForSession:identifier attempted:NULL];
        if (failureStage != NULL) *failureStage = @"GDB_HANDSHAKE_PAGINATION";
        return NO;
    }
    NSDictionary *confirm = [self sendMICommand:@"-gdb-set confirm off"
                                    waitForStop:NO timeout:5.0 expectedSession:identifier requireStopped:NO];
    if (![[confirm objectForKey:@"ok"] boolValue]) {
        NSDictionary *qualified=PCDebuggerHostSetupFailure(confirm,@"GDB_HANDSHAKE_CONFIRM",NO,(records!=NULL ? *records : nil));
        if (failureResult != NULL) *failureResult = [[qualified retain] autorelease];
        [self terminateDebuggerForSession:identifier attempted:NULL];
        if (failureStage != NULL) *failureStage = @"GDB_HANDSHAKE_CONFIRM";
        return NO;
    }
    /* Rev5 D-01: from here on, any program gdb starts uses the pty as its terminal, not the MI pipes.  A session that cannot be
     * given that isolation is not started: its stop and result records could be forged by the program. */
    NSDictionary *terminal = [self sendMICommand:[NSString stringWithFormat:@"-interpreter-exec console \"tty %s\"", inferiorTerminalPath]
                                     waitForStop:NO timeout:5.0 expectedSession:identifier requireStopped:NO];
    /* Rev6 V1 (R6-002): REV6.DEBUGGER.TTY_NOT_ACCEPTED treats gdb's answer as a rejection (Debug only): the fail-closed path below. */
    if (![[terminal objectForKey:@"ok"] boolValue] || PC_FAULT_FAILS("REV6.DEBUGGER.TTY_NOT_ACCEPTED")) {
        if (![[terminal objectForKey:@"ok"] boolValue] && failureResult != NULL) {
            NSDictionary *qualified=PCDebuggerHostSetupFailure(terminal,@"INFERIOR_TERMINAL_NOT_ACCEPTED",NO,(records!=NULL ? *records : nil));
            *failureResult=[[qualified retain] autorelease];
        }
        [self terminateDebuggerForSession:identifier attempted:NULL];
        if (failureStage != NULL) *failureStage = @"INFERIOR_TERMINAL_NOT_ACCEPTED";
        return NO;
    }
    [_condition lock];
    if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:identifier])
        [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"inferior_terminal_isolated"];
    [_condition unlock];
    return YES;
    } @finally { @synchronized(self) { _supervisionStartReserved=NO; [_supervisionStartTaskIdentifier release]; _supervisionStartTaskIdentifier=nil; } }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return NO;
}

- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix
{
    [self appendTranscriptLine:line prefix:prefix outcome:NULL];
}

/* G5C16 SP3 (owner 10 Oct, item 5): best-effort transcript capture, with what this call did to the transcript reported through *outcome:
 * 0 = nothing was written (no transcript open, or nothing to write); 1 = the line was written completely; 2 = the write failed or was
 * partial (latched exactly as before in the record: transcript_capture_complete / evidence_retention_complete NO).  A diagnostic
 * failure never stops the run: the outcome only lets a refusal that follows declare the truth about the transcript. */
- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix outcome:(int *)outcome
{ [self appendTranscriptLine:line prefix:prefix outcome:outcome session:nil descriptor:-1]; }

- (void)appendTranscriptLine:(NSString *)line prefix:(NSString *)prefix outcome:(int *)outcome session:(NSString *)session descriptor:(int)descriptor
{
    if (outcome != NULL) *outcome = 0;
    if (line == nil) return;
    NSString *combined = [NSString stringWithFormat:@"%@%@\n",
        (prefix != nil ? prefix : @""), line];
    NSData *data = [combined dataUsingEncoding:NSUTF8StringEncoding];
    BOOL writeFailed = NO;
    /* Rev5 closure S5 (W1-19-010): the descriptor is read and written under the descriptor lock, which the closer also takes, so a
     * transcript write can never reach a descriptor number the reader thread closed (and the system reused). */
    [_descriptorLock lock];
    [_condition lock];
    int transcriptFD = _transcriptFD;
    NSString *transcriptPath=[[[_activeRecord objectForKey:@"transcript_path"] retain] autorelease];
    BOOL current=(session==nil || ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session] && transcriptFD==descriptor));
    [_condition unlock];
    if (!current) { if (outcome!=NULL) *outcome=-1; [_descriptorLock unlock]; return; }
    if (transcriptFD < 0) { [_descriptorLock unlock]; return; }
    if (data != nil && outcome != NULL) *outcome = 1;
    if (data != nil && (!PCDebuggerWriteAll(transcriptFD, [data bytes], [data length]) ||
        (outcome!=NULL && !PCDebuggerConfirmTranscript(transcriptFD,transcriptPath)))) writeFailed = YES;
    [_descriptorLock unlock];
    if (writeFailed) {
        if (outcome != NULL) *outcome = 2;
        [_condition lock];
        if (session==nil || ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session] && _transcriptFD==descriptor)) {
        _transcriptCaptureComplete = NO;
        if (_activeRecord != nil) {
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"transcript_capture_complete"];
            [_activeRecord setObject:@"Debugger transcript write failed; later live debugger observations are not fully retained."
                              forKey:@"transcript_capture_error"];
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
            [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
        }
        [_condition unlock];
    }
}

- (void)consumeBytes:(const unsigned char *)bytes length:(NSUInteger)length stdoutStream:(BOOL)stdoutStream
{
    if (bytes == NULL || length == 0) return;
    NSMutableData *buffer = (stdoutStream ? _stdoutBuffer : _stderrBuffer);
    [buffer appendBytes:bytes length:length];

    while ([buffer length] > 0) {
        const unsigned char *all = (const unsigned char *)[buffer bytes];
        NSUInteger count = [buffer length];
        NSUInteger index;
        BOOL found = NO;
        for (index = 0; index < count; index++) {
            if (all[index] == '\n') { found = YES; break; }
        }
        if (!found) break;

        NSData *lineData = [buffer subdataWithRange:NSMakeRange(0, index + 1)];
        [buffer replaceBytesInRange:NSMakeRange(0, index + 1)
                         withBytes:NULL length:0];
        NSString *line = [[[NSString alloc] initWithData:lineData
                                                 encoding:NSUTF8StringEncoding] autorelease];
        if (line == nil)
            line = [[[NSString alloc] initWithData:lineData
                                           encoding:NSISOLatin1StringEncoding] autorelease];
        if (line == nil) line = @"<undecodable debugger bytes>\n";
        [self consumeCompleteLine:line stdoutStream:stdoutStream];
    }
}

/* Rev5 D-01: what the debugged program wrote to its own terminal.  Retained in the transcript as "[inferior]" lines; it is never
 * given to the MI parser, so it cannot become a gdb record.  A line longer than one read buffer chain is cut at 64 KiB. */
- (void)consumeInferiorBytes:(const unsigned char *)bytes length:(NSUInteger)length
{
    if (bytes == NULL || length == 0) return;
    [_inferiorBuffer appendBytes:bytes length:length];
    while ([_inferiorBuffer length] > 0) {
        const unsigned char *all = (const unsigned char *)[_inferiorBuffer bytes];
        NSUInteger count = [_inferiorBuffer length];
        NSUInteger index;
        BOOL found = NO;
        for (index = 0; index < count; index++) {
            if (all[index] == '\n') { found = YES; break; }
        }
        if (!found && count < 65536U) break;
        NSUInteger take = (found ? index + 1 : count);
        NSData *lineData = [_inferiorBuffer subdataWithRange:NSMakeRange(0, take)];
        [_inferiorBuffer replaceBytesInRange:NSMakeRange(0, take) withBytes:NULL length:0];
        NSString *line = [[[NSString alloc] initWithData:lineData encoding:NSUTF8StringEncoding] autorelease];
        if (line == nil) line = [[[NSString alloc] initWithData:lineData encoding:NSISOLatin1StringEncoding] autorelease];
        if (line == nil) line = @"<undecodable inferior bytes>";
        while ([line hasSuffix:@"\n"] || [line hasSuffix:@"\r"]) line = [line substringToIndex:[line length] - 1];
        [self appendTranscriptLine:line prefix:@"[inferior] "];
    }
}

/* Rev5 D-07: gdb has been reaped (or the reader was told to stop).  Whatever gdb and the program wrote before that is still in the
 * pipes and the terminal; read it all, flush any unterminated last line, and only then let the session finalise.  Returns NO when
 * output may have been lost (a read error, or output still arriving when the mechanical bound ended the drain). */
- (BOOL)drainDescriptorsAfterExit
{
    BOOL complete = YES;
    [_condition lock];
    BOOL stdoutEOF=(_gdbOutputFD<0);
    int reservedSlave=_inferiorSlaveFD;
    int fds[3]; fds[0]=_gdbOutputFD; fds[1]=_gdbErrorFD; fds[2]=_inferiorFD;
    [_condition unlock];
    BOOL reservationOpen=(reservedSlave>=0);
    NSDate *bound=[NSDate dateWithTimeIntervalSinceNow:2.0];
    for (int i=0;i<3;i++) if (fds[i]>=FD_SETSIZE) { complete=NO; fds[i]=-1; }
    while (fds[0]>=0 || fds[1]>=0 || fds[2]>=0) {
        NSTimeInterval remaining=[bound timeIntervalSinceNow];
        if (remaining<=0.0) { complete=NO; break; }
        fd_set reads; FD_ZERO(&reads); int maxFD=-1;
        for (int i=0;i<3;i++) if (fds[i]>=0) { FD_SET(fds[i],&reads); if (fds[i]>maxFD) maxFD=fds[i]; }
        struct timeval wait; NSTimeInterval slice=(reservationOpen ? 0.0 : MIN(remaining,0.1));
        wait.tv_sec=(long)slice; wait.tv_usec=(int)((slice-wait.tv_sec)*1000000.0);
        int ready=select(maxFD+1,&reads,NULL,NULL,&wait);
        if (ready<0 && errno==EINTR) continue;
        if (ready<0) { complete=NO; break; }
        /* Read buffered PTY bytes before releasing our last slave descriptor;
         * Darwin can purge those bytes when that reservation closes. */
        if (reservationOpen && (ready==0 || fds[2]<0 || !FD_ISSET(fds[2],&reads))) {
            [_condition lock];
            if (_inferiorSlaveFD==reservedSlave) PCDebuggerCloseFD(&_inferiorSlaveFD);
            [_condition unlock]; reservationOpen=NO;
        }
        if (ready==0) continue;
        for (int slot=0;slot<3;slot++) {
            int fd=fds[slot]; if (fd<0 || !FD_ISSET(fd,&reads)) continue;
            unsigned char bytes[4096]; ssize_t count=read(fd,bytes,sizeof(bytes));
            if (count>0) {
                if (slot==0) [self consumeBytes:bytes length:(NSUInteger)count stdoutStream:YES];
                else if (slot==1) [self consumeBytes:bytes length:(NSUInteger)count stdoutStream:NO];
                else [self consumeInferiorBytes:bytes length:(NSUInteger)count];
            } else if (count==0) {
                if (slot==0) stdoutEOF=YES;
                fds[slot]=-1;
            } else if (errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) {
                if (!(slot==2 && errno==EIO)) complete=NO;
                fds[slot]=-1;
            }
        }
    }
    if (reservationOpen) {
        [_condition lock]; if (_inferiorSlaveFD==reservedSlave) PCDebuggerCloseFD(&_inferiorSlaveFD); [_condition unlock];
    }
    /* An open stdout pipe has not established that its final bytes arrived. */
    if (!stdoutEOF) complete=NO;
    /* An unterminated last line is still output: flush it as a line. */
    if ([_stdoutBuffer length] > 0) {
        NSString *rest = [[[NSString alloc] initWithData:_stdoutBuffer encoding:NSUTF8StringEncoding] autorelease];
        if (rest == nil) rest = [[[NSString alloc] initWithData:_stdoutBuffer encoding:NSISOLatin1StringEncoding] autorelease];
        [_stdoutBuffer setLength:0];
        if (rest != nil && stdoutEOF) {
            NSDictionary *record=[PCDebuggerMIParser recordFromLine:rest];
            if ([[record objectForKey:@"type"] isEqualToString:@"UNCLASSIFIED_DEBUGGER_OUTPUT"]) complete=NO;
            [self consumeCompleteLine:rest stdoutStream:YES];
        } else if (rest!=nil) {
            complete=NO;
            [self appendTranscriptLine:rest prefix:@"[stdout] "];
            [self handleMIRecord:[NSDictionary dictionaryWithObjectsAndKeys:
                @"UNCLASSIFIED_DEBUGGER_OUTPUT",@"type",rest,@"raw",nil]];
        } else complete=NO;
    }
    if ([_stderrBuffer length] > 0) {
        NSString *rest = [[[NSString alloc] initWithData:_stderrBuffer encoding:NSUTF8StringEncoding] autorelease];
        if (rest == nil) rest = [[[NSString alloc] initWithData:_stderrBuffer encoding:NSISOLatin1StringEncoding] autorelease];
        [_stderrBuffer setLength:0];
        if (rest != nil) [self consumeCompleteLine:rest stdoutStream:NO];
    }
    if ([_inferiorBuffer length] > 0) {
        NSString *rest = [[[NSString alloc] initWithData:_inferiorBuffer encoding:NSUTF8StringEncoding] autorelease];
        if (rest == nil) rest = [[[NSString alloc] initWithData:_inferiorBuffer encoding:NSISOLatin1StringEncoding] autorelease];
        [_inferiorBuffer setLength:0];
        if (rest != nil) [self appendTranscriptLine:rest prefix:@"[inferior] "];
    }
    if (!complete) {
        [_condition lock];
        _transcriptCaptureComplete = NO;
        if (_activeRecord != nil) {
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"transcript_capture_complete"];
            [_activeRecord setObject:@"Debugger output could not be fully read after gdb exited; final output may be missing from the transcript."
                              forKey:@"transcript_capture_error"];
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
        }
        [_condition unlock];
    }
    return complete;
}

- (void)consumeCompleteLine:(NSString *)line stdoutStream:(BOOL)stdoutStream
{
    NSString *trimmed = line;
    while ([trimmed hasSuffix:@"\n"] || [trimmed hasSuffix:@"\r"])
        trimmed = [trimmed substringToIndex:[trimmed length] - 1];
    [self appendTranscriptLine:trimmed prefix:(stdoutStream ? @"[stdout] " : @"[stderr] ")];

    if (!stdoutStream) {
        [_condition lock];
        if ([_unclassifiedRecords count] >= PCDebuggerMaximumUnclassifiedRecords)
            [_unclassifiedRecords removeObjectAtIndex:0];
        [_unclassifiedRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            @"UNCLASSIFIED_DEBUGGER_OUTPUT", @"type",
            @"stderr", @"stream",
            trimmed, @"raw", nil]];
        [_condition unlock];
        return;
    }

    NSDictionary *record = [PCDebuggerMIParser recordFromLine:trimmed];
    [self handleMIRecord:record];
}

- (void)handleMIRecord:(NSDictionary *)record
{
    NSString *type = [record objectForKey:@"type"];
    NSDictionary *fatalSnapshotContext = nil;
    [_condition lock];

    if ([type isEqualToString:@"result"]) {
        NSNumber *token = [record objectForKey:@"token"];
        /* Rev5 D-01 (defence in depth behind the inferior terminal): a result is correlated only with a token this session issued
         * and has not already answered; anything else is unsolicited and is kept as unclassified output, never as a command result. */
        if (token != nil && [_commandResults objectForKey:[token stringValue]] == [NSNull null]) {
            [_commandResults setObject:record forKey:[token stringValue]];
            _correlationFailures = 0U;
        }
        else if (token != nil) {
            if ([_unclassifiedRecords count] >= PCDebuggerMaximumUnclassifiedRecords)
                [_unclassifiedRecords removeObjectAtIndex:0];
            [_unclassifiedRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                @"UNCLASSIFIED_DEBUGGER_OUTPUT", @"type", @"UNSOLICITED_RESULT_TOKEN", @"reason",
                [record objectForKey:@"raw"] != nil ? [record objectForKey:@"raw"] : @"", @"raw", nil]];
        }
        else {
            _correlationFailures++;
        }
    }
    else if ([type isEqualToString:@"exec"]) {
        NSString *className = [record objectForKey:@"class"];
        if ([className isEqualToString:@"stopped"]) {
            _stopGeneration++;
            [_lastStopRecord release];
            _lastStopRecord = [record copy];
            NSDictionary *payload = [_lastStopRecord objectForKey:@"payload"];
            NSString *reason = [payload objectForKey:@"reason"];
            BOOL inferiorExited = ([reason isEqualToString:@"exited-normally"] ||
                [reason isEqualToString:@"exited"]);
            [self setStateLocked:(inferiorExited ? @"CONNECTED" : @"STOPPED")];
            if (_activeRecord != nil) {
                id priorSnapshot=[_activeRecord objectForKey:@"machine_state_snapshot"];
                if ([priorSnapshot isKindOfClass:[NSDictionary class]] && [priorSnapshot objectForKey:@"stop_generation"]!=nil) {
                    [_activeRecord removeObjectForKey:@"machine_state_snapshot"];
                    [_activeRecord removeObjectForKey:@"crash_evidence_identifier"];
                    [_activeRecord removeObjectForKey:@"crash_evidence_persisted"];
                    [_activeRecord removeObjectForKey:@"crash_evidence_persistence_error"];
                }
                [_activeRecord setObject:_lastStopRecord forKey:@"last_stop_record"];
                if ([reason length] > 0)
                    [_activeRecord setObject:reason forKey:@"stop_reason"];
                if (inferiorExited)
                    [_activeRecord setObject:@"EXITED" forKey:@"inferior_state"];
                [_activeRecord setObject:[NSDate date] forKey:@"last_stopped_at"];
                NSString *signalName = [payload objectForKey:@"signal-name"];
                if ([reason isEqualToString:@"signal-received"] &&
                    PCDebuggerIsFatalSignalName(signalName) &&
                    ![[_activeRecord objectForKey:@"mode"] isEqualToString:@"core"]) {
                    BOOL workerActive=[[_activeRecord objectForKey:@"fatal_snapshot_pending"] boolValue];
                    [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"fatal_snapshot_pending"];
                    [_activeRecord setObject:[NSNumber numberWithUnsignedLongLong:_stopGeneration] forKey:@"fatal_snapshot_generation"];
                    if (!workerActive) fatalSnapshotContext = [[NSDictionary alloc] initWithObjectsAndKeys:
                        ([_activeRecord objectForKey:@"debugger_identifier"] != nil
                            ? [_activeRecord objectForKey:@"debugger_identifier"] : @""), @"debugger_identifier",
                        [NSNumber numberWithUnsignedLongLong:_stopGeneration], @"stop_generation", _lastStopRecord, @"last_stop_record", nil];
                }
                [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
            }
        }
        else if ([className isEqualToString:@"running"]) {
            [self setStateLocked:@"RUNNING"];
            if (_activeRecord != nil) {
                [_activeRecord setObject:@"RUNNING" forKey:@"state"];
                [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
            }
        }
    }
    else if ([type isEqualToString:@"UNCLASSIFIED_DEBUGGER_OUTPUT"]) {
        if ([_unclassifiedRecords count] >= PCDebuggerMaximumUnclassifiedRecords)
            [_unclassifiedRecords removeObjectAtIndex:0];
        [_unclassifiedRecords addObject:record];
        /* Classification failure alone never mutates execution state. */
    }

    if (_correlationFailures >= 2U && ![_state isEqualToString:@"DESYNCHRONIZED"]) {
        [self setStateLocked:@"DESYNCHRONIZED"];
        if (_activeRecord != nil) {
            [_activeRecord setObject:@"DESYNCHRONIZED" forKey:@"state"];
            [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
    }

    [_condition broadcast];
    [_condition unlock];
    if (fatalSnapshotContext != nil) {
        [NSThread detachNewThreadSelector:@selector(captureFatalStopSnapshotThread:)
                                 toTarget:self
                               withObject:fatalSnapshotContext];
        [fatalSnapshotContext release];
    }
    [self publishUpdate];
}

- (BOOL)stopContextIsCurrent:(NSDictionary *)context
{
    if (context==nil) return YES;
    BOOL current;
    [_condition lock];
    @try { current=(_activeRecord!=nil && [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:[context objectForKey:@"debugger_identifier"]] &&
        _stopGeneration==[[context objectForKey:@"stop_generation"] unsignedLongLongValue] && [_state isEqual:@"STOPPED"]);
    } @finally { [_condition unlock]; }
    return current;
}

- (NSDictionary *)snapshotCommand:(NSString *)command context:(NSDictionary *)context changed:(BOOL *)changed
{
    if (*changed || ![self stopContextIsCurrent:context]) { *changed=YES; return nil; }
    NSDictionary *result=[self sendMICommand:command waitForStop:NO timeout:10.0
                              expectedSession:[context objectForKey:@"debugger_identifier"] requireStopped:YES];
    if (![self stopContextIsCurrent:context]) { *changed=YES; return nil; }
    return result;
}

- (NSDictionary *)captureMachineStateSnapshot
{
    return [self captureMachineStateSnapshotForStopContext:nil];
}

- (NSDictionary *)captureMachineStateSnapshotForStopContext:(NSDictionary *)context
{
    BOOL changed=NO, addressAvailable=NO;
    if (context==nil) {
        [_condition lock];
        id identifier=[_activeRecord objectForKey:@"debugger_identifier"];
        if ([identifier isKindOfClass:[NSString class]] && [identifier length]>0U && [_state isEqual:@"STOPPED"])
            context=[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"debugger_identifier",
                [NSNumber numberWithUnsignedLongLong:_stopGeneration],@"stop_generation",nil];
        else changed=YES;
        [_condition unlock];
    }
    NSMutableDictionary *snapshot=[NSMutableDictionary dictionary];
    NSMutableArray *missing=[NSMutableArray array];
    NSDictionary *frameResult=[self snapshotCommand:@"-stack-info-frame" context:context changed:&changed];
    id frame=([[frameResult objectForKey:@"ok"] boolValue] ? [[[frameResult objectForKey:@"mi_result"] objectForKey:@"payload"] objectForKey:@"frame"] : nil);
    if ([frame isKindOfClass:[NSDictionary class]]) [snapshot setObject:frame forKey:@"current_frame"];
    else [missing addObject:@"current_frame"];
    id address=([frame isKindOfClass:[NSDictionary class]] ? [frame objectForKey:@"addr"] : nil);
    if ([address isKindOfClass:[NSString class]] && [address length]>0U) {
        const char *text=[address UTF8String]; char *end=NULL; unsigned long start=0UL;
        if (text!=NULL) { errno=0; start=strtoul(text,&end,0); }
        if (text!=NULL && strlen(text)==[address lengthOfBytesUsingEncoding:NSUTF8StringEncoding] &&
            end!=text && end!=NULL && *end=='\0' && errno!=ERANGE && start>0UL && start<=0xfffffff0UL) {
            addressAvailable=YES;
            NSString *command=[NSString stringWithFormat:@"-data-disassemble -s 0x%08lx -e 0x%08lx -- 0",start,start+16UL];
            NSDictionary *disassemblyResult=[self snapshotCommand:command context:context changed:&changed];
            id disassembly=([[disassemblyResult objectForKey:@"ok"] boolValue] ? [[[disassemblyResult objectForKey:@"mi_result"] objectForKey:@"payload"] objectForKey:@"asm_insns"] : nil);
            if ([disassembly isKindOfClass:[NSArray class]]) [snapshot setObject:disassembly forKey:@"fault_window_disassembly"];
        }
    }
    if (!addressAvailable) [missing addObject:@"fault_window_address"];
    if ([snapshot objectForKey:@"fault_window_disassembly"]==nil) [missing addObject:@"fault_window_disassembly"];
    NSDictionary *stackResult=[self snapshotCommand:@"-stack-list-frames 0 31" context:context changed:&changed];
    id stack=([[stackResult objectForKey:@"ok"] boolValue] ? [[[stackResult objectForKey:@"mi_result"] objectForKey:@"payload"] objectForKey:@"stack"] : nil);
    if ([stack isKindOfClass:[NSArray class]]) [snapshot setObject:stack forKey:@"stack_frames"]; else [missing addObject:@"stack_frames"];
    NSDictionary *registerResult=[self snapshotCommand:@"-data-list-register-values x" context:context changed:&changed];
    id values=([[registerResult objectForKey:@"ok"] boolValue] ? [[[registerResult objectForKey:@"mi_result"] objectForKey:@"payload"] objectForKey:@"register-values"] : nil);
    if ([values isKindOfClass:[NSArray class]]) [snapshot setObject:values forKey:@"register_values"]; else [missing addObject:@"register_values"];
    NSDictionary *libraryResult=[self snapshotCommand:@"-file-list-shared-libraries" context:context changed:&changed];
    id libraryPayload=([[libraryResult objectForKey:@"ok"] boolValue] ? [[libraryResult objectForKey:@"mi_result"] objectForKey:@"payload"] : nil);
    if ([libraryPayload isKindOfClass:[NSDictionary class]] && [[libraryPayload objectForKey:@"shared-libraries"] isKindOfClass:[NSArray class]])
        [snapshot setObject:libraryPayload forKey:@"shared_libraries"];
    else [missing addObject:@"shared_libraries"];
    if (context!=nil) {
        [snapshot setObject:[context objectForKey:@"debugger_identifier"] forKey:@"debugger_identifier"];
        [snapshot setObject:[context objectForKey:@"stop_generation"] forKey:@"stop_generation"];
        if (![self stopContextIsCurrent:context]) changed=YES;
    }
    if (changed) [snapshot setObject:@"Stop generation changed or was unavailable during capture." forKey:@"capture_diagnostic"];
    [snapshot setObject:missing forKey:@"missing_evidence"];
    [snapshot setObject:([missing count]==0U && !changed ? @"COMPLETE_FOR_CAPTURED_CHANNELS" : @"PARTIAL") forKey:@"completeness"];
    return snapshot;
}

- (void)captureFatalStopSnapshotThread:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSString *expectedIdentifier = [context objectForKey:@"debugger_identifier"];
    unsigned long long expectedGeneration = [[context objectForKey:@"stop_generation"] unsignedLongLongValue];
    NSDictionary *active = nil;
    NSDictionary *stopRecord = nil;
    @try {
    [_condition lock];
    @try { if (_activeRecord != nil &&
        [[_activeRecord objectForKey:@"debugger_identifier"] isEqualToString:expectedIdentifier] &&
        _stopGeneration == expectedGeneration && [_state isEqual:@"STOPPED"]) {
        active = [[NSDictionary alloc] initWithDictionary:_activeRecord];
        stopRecord = [[context objectForKey:@"last_stop_record"] retain];
    } } @finally { [_condition unlock]; }
    if (active == nil || stopRecord == nil) {
        return;
    }

    NSMutableDictionary *snapshot=[NSMutableDictionary dictionaryWithDictionary:[self captureMachineStateSnapshotForStopContext:context]];
    if (![self stopContextIsCurrent:context]) return;
    NSString *crashIdentifier = PCIdentityMintAtRoot(@"CRASH",[PCCrashEvidenceStore crashEvidenceRoot]);
    if (crashIdentifier == nil) {
        [_condition lock];
        @try { if (_activeRecord != nil &&
            [[_activeRecord objectForKey:@"debugger_identifier"] isEqualToString:expectedIdentifier] &&
            _stopGeneration==expectedGeneration && [_state isEqual:@"STOPPED"]) {
            [_activeRecord setObject:snapshot forKey:@"machine_state_snapshot"];
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"crash_evidence_persisted"];
            [_activeRecord removeObjectForKey:@"crash_evidence_identifier"];
            [_activeRecord setObject:@"CRASH_IDENTITY_RESERVATION_FAILED"
                              forKey:@"crash_evidence_persistence_error"];
            [self persistActiveRecordLocked];
        } } @finally { [_condition unlock]; }
        [self publishUpdate];
        return;
    }
    if (![self stopContextIsCurrent:context]) return;
    NSMutableDictionary *evidence = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        crashIdentifier, @"crash_evidence_identifier",
        [NSDate date], @"created_at",
        @"LIVE_GDB_STOP", @"source_kind",
        _workspaceRoot, @"workspace_root",
        stopRecord, @"last_stop_record", [context objectForKey:@"stop_generation"], @"stop_generation",
        snapshot, @"machine_state_snapshot",
        ([snapshot objectForKey:@"completeness"] != nil ? [snapshot objectForKey:@"completeness"] : @"PARTIAL"), @"completeness",
        ([snapshot objectForKey:@"missing_evidence"] != nil ? [snapshot objectForKey:@"missing_evidence"] : [NSArray array]), @"missing_evidence", nil];
    NSArray *recordKeys = [NSArray arrayWithObjects:@"task_identifier", @"debugger_identifier", @"inferior_pid", @"executable_path", nil];
    NSEnumerator *enumerator = [recordKeys objectEnumerator];
    NSString *key = nil;
    while ((key = [enumerator nextObject]) != nil) {
        id value = [active objectForKey:key];
        if (value != nil) [evidence setObject:value forKey:key];
    }
    NSDictionary *stopPayload = [stopRecord objectForKey:@"payload"];
    NSArray *stopKeys = [NSArray arrayWithObjects:@"reason", @"signal-name", @"signal-meaning", nil];
    enumerator = [stopKeys objectEnumerator];
    while ((key = [enumerator nextObject]) != nil) {
        id value = [stopPayload objectForKey:key];
        if (value != nil) [evidence setObject:value forKey:key];
    }
    NSDictionary *provenance = [active objectForKey:@"provenance"];
    if ([provenance isKindOfClass:[NSDictionary class]]) {
        id executableHash = [provenance objectForKey:@"executable_sha256"];
        if (executableHash != nil) [evidence setObject:executableHash forKey:@"executable_sha256"];
        NSDictionary *buildRecord = [provenance objectForKey:@"build_record"];
        id buildIdentifier = [buildRecord objectForKey:@"build_identifier"];
        if (buildIdentifier != nil) [evidence setObject:buildIdentifier forKey:@"build_identifier"];
    }
    NSError *crashPersistenceError=nil;
    @synchronized([PCCrashEvidenceStore class]) {
    NSDictionary *publicationReceipt=nil;
    BOOL crashPersisted=[PCCrashEvidenceStore persistCrashEvidence:evidence publicationReceipt:&publicationReceipt error:&crashPersistenceError];

    [_condition lock];
    @try { if (_activeRecord != nil &&
        [[_activeRecord objectForKey:@"debugger_identifier"] isEqualToString:expectedIdentifier] &&
        _stopGeneration==expectedGeneration && [_state isEqual:@"STOPPED"]) {
        /* Retain the exact published envelope association before a later stop
         * clears the current display pointer. Only the confirmed disk parent,
         * never this in-memory row, authorises a historical scientific read. */
        if (crashPersisted) {
            id retained=[_activeRecord objectForKey:@"retained_crash_evidence"];
            BOOL valid=([publicationReceipt isKindOfClass:[NSDictionary class]] &&
                [[publicationReceipt objectForKey:@"crash_evidence_identifier"] isEqual:crashIdentifier] &&
                [[publicationReceipt objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] &&
                [[publicationReceipt objectForKey:@"stop_generation"] isEqual:[context objectForKey:@"stop_generation"]] &&
                (retained==nil || [retained isKindOfClass:[NSArray class]]));
            BOOL alreadyRetained=NO;
            NSMutableSet *identifiers=[NSMutableSet set];
            if (valid) for (id association in retained) {
                id identifier=([association isKindOfClass:[NSDictionary class]] ? [association objectForKey:@"crash_evidence_identifier"] : nil);
                if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U || [identifiers containsObject:identifier]) { valid=NO; break; }
                [identifiers addObject:identifier];
                if ([identifier isEqual:crashIdentifier]) {
                    if (![association isEqual:publicationReceipt]) { valid=NO; break; }
                    alreadyRetained=YES;
                }
            }
            if (valid && !alreadyRetained) {
                NSMutableArray *associations=(retained!=nil ? [NSMutableArray arrayWithArray:retained] : [NSMutableArray array]);
                [associations addObject:[NSDictionary dictionaryWithDictionary:publicationReceipt]];
                [_activeRecord setObject:[NSArray arrayWithArray:associations] forKey:@"retained_crash_evidence"];
            }
            if (!valid) {
                crashPersisted=NO;
                crashPersistenceError=[NSError errorWithDomain:@"PantheonCode.CrashEvidence" code:5
                    userInfo:[NSDictionary dictionaryWithObject:@"The published crash could not be associated with its debugger parent." forKey:NSLocalizedDescriptionKey]];
            }
        }
        [_activeRecord setObject:snapshot forKey:@"machine_state_snapshot"];
        [_activeRecord setObject:[NSNumber numberWithBool:crashPersisted] forKey:@"crash_evidence_persisted"];
        if (crashPersisted) {
            [_activeRecord setObject:crashIdentifier forKey:@"crash_evidence_identifier"];
            [_activeRecord removeObjectForKey:@"crash_evidence_persistence_error"];
        }
        else {
            [_activeRecord removeObjectForKey:@"crash_evidence_identifier"];
            [_activeRecord setObject:([crashPersistenceError localizedDescription]!=nil
                ? [crashPersistenceError localizedDescription]
                : @"Fatal-stop crash evidence persistence failed.")
                              forKey:@"crash_evidence_persistence_error"];
        }
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    } } @finally { [_condition unlock]; }
    }
    [self publishUpdate];
    } @finally {
        NSDictionary *nextContext=nil;
        [_condition lock];
        @try {
            if (_activeRecord!=nil && [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:expectedIdentifier]) {
                unsigned long long newest=[[_activeRecord objectForKey:@"fatal_snapshot_generation"] unsignedLongLongValue];
                NSDictionary *payload=[_lastStopRecord objectForKey:@"payload"];
                if ([[_activeRecord objectForKey:@"fatal_snapshot_pending"] boolValue] && newest>expectedGeneration &&
                    newest==_stopGeneration && [_state isEqual:@"STOPPED"] &&
                    [[payload objectForKey:@"reason"] isEqual:@"signal-received"] && PCDebuggerIsFatalSignalName([payload objectForKey:@"signal-name"])) {
                    nextContext=[[NSDictionary alloc] initWithObjectsAndKeys:expectedIdentifier,@"debugger_identifier",
                        [NSNumber numberWithUnsignedLongLong:newest],@"stop_generation",_lastStopRecord,@"last_stop_record",nil];
                } else {
                    [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"fatal_snapshot_pending"];
                    [_activeRecord removeObjectForKey:@"fatal_snapshot_generation"];
                    [self persistActiveRecordLocked];
                }
            }
        } @finally { [_condition unlock]; }
        if (nextContext!=nil) {
            [NSThread detachNewThreadSelector:@selector(captureFatalStopSnapshotThread:) toTarget:self withObject:nextContext];
            [nextContext release];
        }
        [active release]; [stopRecord release]; [pool drain];
    }
}

- (void)readerThread:(id)unused
{
    NSAutoreleasePool *outerPool = [[NSAutoreleasePool alloc] init];
    int waitStatus = 0;
    BOOL childExited = NO;
    /* WAIT_STATUS_TRUTH (P12 family): waitStatus is meaningful only
     * when waitpid() returned gdb's pid.  A status that cannot be collected
     * (ECHILD: SIGCHLD ignored or reaped elsewhere) ends the wait with an
     * unknown outcome instead of polling forever. */
    BOOL waitStatusLost = NO;
    int waitErrno = 0;

    while (YES) {
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        [_condition lock];
        BOOL shouldStop = _readerShouldStop;
        int outFD = _gdbOutputFD;
        int errFD = _gdbErrorFD;
        int infFD = _inferiorFD;
        int pid = _gdbPID;
        [_condition unlock];
        if (shouldStop || pid <= 0) {
            [pool drain];
            break;
        }

        fd_set readSet;
        FD_ZERO(&readSet);
        int maxFD = -1;
        if (outFD >= 0) { FD_SET(outFD, &readSet); if (outFD > maxFD) maxFD = outFD; }
        if (errFD >= 0) { FD_SET(errFD, &readSet); if (errFD > maxFD) maxFD = errFD; }
        if (infFD >= 0) { FD_SET(infFD, &readSet); if (infFD > maxFD) maxFD = infFD; }
        struct timeval timeout;
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000;
        int ready = 0;
        if (maxFD >= 0)
            ready = select(maxFD + 1, &readSet, NULL, NULL, &timeout);
        else
            usleep(100000);  /* both streams closed: poll the exit, never busy-wait */
        if (ready > 0) {
            unsigned char bytes[4096];
            if (outFD >= 0 && FD_ISSET(outFD, &readSet)) {
                ssize_t count = read(outFD, bytes, sizeof(bytes));
                if (count > 0) [self consumeBytes:bytes length:(NSUInteger)count stdoutStream:YES];
                else if (count == 0) {
                    [_condition lock];
                    PCDebuggerCloseFD(&_gdbOutputFD);
                    [_condition unlock];
                }
            }
            if (errFD >= 0 && FD_ISSET(errFD, &readSet)) {
                ssize_t count = read(errFD, bytes, sizeof(bytes));
                if (count > 0) [self consumeBytes:bytes length:(NSUInteger)count stdoutStream:NO];
                else if (count == 0) {
                    [_condition lock];
                    PCDebuggerCloseFD(&_gdbErrorFD);
                    [_condition unlock];
                }
            }
            if (infFD >= 0 && FD_ISSET(infFD, &readSet)) {
                ssize_t count = read(infFD, bytes, sizeof(bytes));
                if (count > 0) [self consumeInferiorBytes:bytes length:(NSUInteger)count];
                else if (count == 0 || errno != EINTR) {
                    [_condition lock];
                    PCDebuggerCloseFD(&_inferiorFD);
                    [_condition unlock];
                }
            }
        }
        else if (ready < 0 && errno != EINTR) {
            [_condition lock];
            _structuralFailures++;
            [_condition unlock];
        }

        pid_t waited = waitpid((pid_t)pid, &waitStatus, WNOHANG);
        if (waited == (pid_t)pid) {
            childExited = YES;
            [pool drain];
            break;
        }
        if (waited < 0 && errno != EINTR) {
            waitStatusLost = YES;
            waitErrno = errno;
            [pool drain];
            break;
        }
        [pool drain];
    }

    if (!childExited && !waitStatusLost) {
        [_condition lock];
        int pid = _gdbPID;
        [_condition unlock];
        if (pid > 0) {
            pid_t waited = waitpid((pid_t)pid, &waitStatus, WNOHANG);
            childExited = (waited == (pid_t)pid);
            if (waited < 0 && errno != EINTR) { waitStatusLost = YES; waitErrno = errno; }
        }
    }
    /* Rev5 D-07: read what is still buffered before the descriptors are closed; the capture flag then states what was really read. */
    [self drainDescriptorsAfterExit];
    [self finalizeDebuggerExitStatus:waitStatus observed:childExited waitErrno:waitErrno];
    [outerPool drain];
}

- (void)setStateLocked:(NSString *)state
{
    if ([state length] == 0 || [_state isEqualToString:state]) return;
    /* FINALISED_SESSION_IS_TERMINAL: with no live gdb only terminal
     * states may be published; late CONNECTED/RUNNING/STOPPED/DESYNCHRONIZED
     * transitions from in-flight operations are ignored. */
    if (_gdbPID <= 0 &&
        ![state isEqualToString:@"LOST"] &&
        ![state isEqualToString:@"DISCONNECTED"] &&
        ![state isEqualToString:@"DEBUGGER FAILED"])
        return;
    [_state release];
    _state = [state copy];
    if (_activeRecord != nil)
        [_activeRecord setObject:_state forKey:@"state"];
}

- (BOOL)persistActiveRecordLocked
{
    if (_activeRecord == nil) return YES;
    /* A running transcript may still receive bytes; only final confirmation
     * supports a complete retained transcript. */
    BOOL finalCapture=(_transcriptCaptureComplete && _gdbPID<=0 && !_readerRunning);
    [_activeRecord setObject:[NSNumber numberWithBool:finalCapture] forKey:@"transcript_capture_complete"];
    [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
    [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"debugger_history_persisted"];
    [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"runtime_scenario_persisted"];
    BOOL scenarioPersisted=[self persistRuntimeScenarioLocked];
    [_activeRecord setObject:[NSNumber numberWithBool:scenarioPersisted] forKey:@"runtime_scenario_persisted"];
    [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"debugger_history_persisted"];
    [_activeRecord setObject:[NSNumber numberWithBool:(scenarioPersisted && finalCapture)] forKey:@"evidence_retention_complete"];
    NSError *historyError=nil;
    BOOL historyPersisted=[PCDebuggerHistoryStore persistDebuggerRecord:_activeRecord error:&historyError];
    if (!historyPersisted) {
        [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"debugger_history_persisted"];
        [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
        [_activeRecord setObject:([historyError localizedDescription] ?: @"Debugger history persistence failed.") forKey:@"debugger_history_persistence_error"];
    } else [_activeRecord removeObjectForKey:@"debugger_history_persistence_error"];
    /* Refresh a final scenario only after the history write is actually
     * confirmed; a failed refresh leaves its previous conservative facts. */
    if (_gdbPID<=0 && !_readerRunning && scenarioPersisted && historyPersisted) {
        if (![self persistRuntimeScenarioLocked]) {
            scenarioPersisted=NO;
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"runtime_scenario_persisted"];
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
            (void)[PCDebuggerHistoryStore persistDebuggerRecord:_activeRecord error:NULL];
        }
    }
    return (historyPersisted && scenarioPersisted);
}

- (BOOL)persistRuntimeScenarioLocked
{
    if (_activeRecord == nil) return YES;
    id identifierObject=[_activeRecord objectForKey:@"scenario_identifier"];
    if (![identifierObject isKindOfClass:[NSString class]] || [(NSString *)identifierObject length]==0U) {
        [_activeRecord setObject:@"Debugger scenario identifier is missing or malformed."
                          forKey:@"runtime_scenario_persistence_error"];
        return NO;
    }
    NSString *identifier=(NSString *)identifierObject;

    NSString *mode=[_activeRecord objectForKey:@"mode"];
    NSString *state=[_activeRecord objectForKey:@"state"];
    NSString *terminalOutcome=[_activeRecord objectForKey:@"terminal_outcome"];
    NSString *result=@"INCONCLUSIVE";
    if ([terminalOutcome isEqual:@"ATTACH_DENIED"]) result=@"BLOCKED";
    else if ([terminalOutcome isEqual:@"ATTACH_FAILED"] || [terminalOutcome isEqual:@"DEBUGGER_LAUNCH_FAILED"]) result=@"INCONCLUSIVE";
    else if ([[_activeRecord objectForKey:@"termination_requested"] boolValue] &&
             [[_activeRecord objectForKey:@"termination_failed"] boolValue]) result=@"INCONCLUSIVE";
    else if ([state isEqualToString:@"STOPPED"]) result=@"OBSERVED";
    else if ([state isEqualToString:@"RUNNING"]) result=@"RUNNING";
    else if ([state isEqualToString:@"ATTACH_DENIED"]) result=@"BLOCKED";
    else if ([state isEqualToString:@"DESYNCHRONIZED"] ||
             [state isEqualToString:@"LOST"] ||
             [state isEqualToString:@"DEBUGGER FAILED"]) result=@"INCONCLUSIVE";
    else if ([state isEqualToString:@"CONNECTED"]) result=@"PENDING";
    else if ([state isEqualToString:@"DISCONNECTED"])
        result=([_activeRecord objectForKey:@"finished_at"]!=nil && [[_activeRecord objectForKey:@"shutdown_complete"] boolValue] ? @"COMPLETED" : @"INCONCLUSIVE");

    NSMutableDictionary *captured=[NSMutableDictionary dictionary];
    NSArray *captureKeys=[NSArray arrayWithObjects:
        @"debugger_identifier",@"transcript_path",@"inferior_pid",
        @"last_stop_record",@"stop_reason",@"terminal_outcome",
        @"breakpoint_application_failures",@"transcript_capture_complete",@"transcript_capture_error",
        @"state",@"inferior_state",@"gdb_wait_status_lost",@"gdb_wait_status_error",@"gdb_exit_status",@"gdb_signal",
        @"process_tree_complete",@"shutdown_complete",@"termination_requested",@"termination_failed",@"evidence_retention_complete",
        @"debugger_history_persisted",@"runtime_scenario_persisted",nil];
    NSEnumerator *captureEnumerator=[captureKeys objectEnumerator];
    NSString *captureKey=nil;
    while ((captureKey=[captureEnumerator nextObject])!=nil) {
        id value=[_activeRecord objectForKey:captureKey];
        if (value!=nil) [captured setObject:value forKey:captureKey];
    }

    NSMutableDictionary *scenario=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        identifier,@"scenario_identifier",
        _workspaceRoot,@"workspace_root",
        ([mode isEqualToString:@"core"] ? @"Core inspection" : ([mode isEqualToString:@"attach"] ? @"Debugger Attach" : @"Debugger Launch")),@"title",
        [NSArray arrayWithObject:([mode isEqualToString:@"core"] ? @"The requested core dump and executable are available for Apple GDB/MI2 inspection." : @"A built or running target is available and the qualified Apple GDB/MI2 capability is present.")],@"preconditions",
        [NSArray arrayWithObject:([mode isEqualToString:@"core"] ? @"Load the selected core dump and executable for inspection." : ([mode isEqualToString:@"attach"] ? @"Attach the debugger to the exact requested process." : @"Launch the built application identified by this session's successful-build record under debugger control and stop at main."))],@"actions",
        [NSArray arrayWithObject:@"Wait for a protocol-correlated debugger state transition rather than a fixed sleep."],@"settling_conditions",
        [NSNumber numberWithDouble:30.0],@"timeout_seconds",
        [NSArray arrayWithObject:@"Debugger evidence reaches a classified STOPPED, BLOCKED, COMPLETED or INCONCLUSIVE state."],@"expected_observations",
        [NSArray arrayWithObject:@"Retain debugger state, transcript and provenance; detach/termination is recorded separately."],@"postconditions",
        captured,@"captured_evidence",
        result,@"result",
        [NSNumber numberWithBool:NO],@"replayable",
        ([_activeRecord objectForKey:@"started_at"]!=nil ? [_activeRecord objectForKey:@"started_at"] : [NSDate date]),@"created_at",
        [NSDate date],@"updated_at",nil];

    id provenance=[_activeRecord objectForKey:@"provenance"];
    if (provenance!=nil) [scenario setObject:provenance forKey:@"build_runtime_identity"];
    id taskIdentifier=[_activeRecord objectForKey:@"task_identifier"];
    if (taskIdentifier!=nil) [scenario setObject:taskIdentifier forKey:@"task_identifier"];

    NSError *scenarioError=nil;
    BOOL persisted=[PCRuntimeScenarioStore persistScenarioRecord:scenario error:&scenarioError];
    if (!persisted) {
        [_activeRecord setObject:([scenarioError localizedDescription]!=nil
            ? [scenarioError localizedDescription]
            : @"Debugger runtime-scenario persistence failed.")
                          forKey:@"runtime_scenario_persistence_error"];
    }
    else {
        [_activeRecord removeObjectForKey:@"runtime_scenario_persistence_error"];
    }
    return persisted;
}

- (NSDictionary *)evidenceRetentionStatusLocked
{
    NSMutableDictionary *status=[NSMutableDictionary dictionary];
    if (_activeRecord != nil) {
        NSArray *keys=[NSArray arrayWithObjects:
            @"debugger_history_persisted",
            @"runtime_scenario_persisted",
            @"transcript_capture_complete",
            @"evidence_retention_complete",
            @"debugger_history_persistence_error",
            @"runtime_scenario_persistence_error",
            @"transcript_capture_error",
            @"crash_evidence_persisted",
            @"crash_evidence_persistence_error", nil];
        NSEnumerator *enumerator=[keys objectEnumerator];
        NSString *key=nil;
        while ((key=[enumerator nextObject])!=nil) {
            id value=[_activeRecord objectForKey:key];
            if (value!=nil) [status setObject:value forKey:key];
        }
        id retained=[_activeRecord objectForKey:@"evidence_retention_complete"];
        if ([retained isKindOfClass:[NSNumber class]])
            [status setObject:retained forKey:@"evidence_retained"];
    }
    return status;
}

- (NSDictionary *)evidenceRetentionStatus
{
    [_condition lock];
    NSDictionary *status=[self evidenceRetentionStatusLocked];
    [_condition unlock];
    return status;
}

- (void)addEvidenceRetentionStatusToDictionary:(NSMutableDictionary *)dictionary
{
    NSDictionary *status;
    if (dictionary==nil) return;
    status=[self evidenceRetentionStatus];
    [dictionary addEntriesFromDictionary:status];
    /* G5C16 F37-09: every debug_* result carries evidence_retention_status (the latched transcript persistence facts). */
    [dictionary setObject:status forKey:@"evidence_retention_status"];
}

- (void)finalizeDebuggerExitStatus:(int)waitStatus observed:(BOOL)observed waitErrno:(int)waitErrno
{
    @synchronized(self) { _supervisionFinishing=YES; }
    @try {
    BOOL inferiorSettled, preRunMismatch, mismatchOwner;
    [_descriptorLock lock]; [_condition lock];
    int detachedInputFD=_gdbInputFD, detachedTranscriptFD=_transcriptFD;
    NSString *path=[[[_activeRecord objectForKey:@"transcript_path"] retain] autorelease];
    _gdbInputFD=-1; _transcriptFD=-1;
    [_condition unlock];
    BOOL transcriptConfirmed=PCDebuggerConfirmTranscript(detachedTranscriptFD,path);
    if (detachedTranscriptFD>=0 && close(detachedTranscriptFD)!=0) transcriptConfirmed=NO;
    [_condition lock];
    BOOL expected=_expectedShutdown;
    BOOL waitKnown=(observed && (WIFEXITED(waitStatus) || WIFSIGNALED(waitStatus)));
    BOOL groupGone=NO, groupPresent=NO;
    if (_gdbProcessGroup>1) {
        errno=0; int groupStatus=kill((pid_t)-_gdbProcessGroup,0);
        groupGone=(groupStatus<0 && errno==ESRCH);
        groupPresent=(groupStatus==0 || (groupStatus<0 && errno==EPERM));
    }
    BOOL detached=[[_activeRecord objectForKey:@"detached"] boolValue];
    /* Only this live launch mismatch exits before the sole -exec-run. */
    mismatchOwner=(expected && _activeRecord!=nil && [[_activeRecord objectForKey:@"mode"] isEqual:@"launch"] &&
        [[_activeRecord objectForKey:@"provenance"] isKindOfClass:[NSDictionary class]] &&
        [[[_activeRecord objectForKey:@"provenance"] objectForKey:@"binary_build_correspondence"] isEqual:@"BUILD_OUTPUT_HASH_MISMATCH"]);
    preRunMismatch=(mismatchOwner && [_state isEqual:@"CONNECTED"] && _lastStopRecord==nil &&
        [_activeRecord objectForKey:@"inferior_pid"]==nil && [_activeRecord objectForKey:@"inferior_state"]==nil);
    inferiorSettled=(![[_activeRecord objectForKey:@"mode"] isEqual:@"launch"] ||
        [[_activeRecord objectForKey:@"inferior_state"] isEqual:@"EXITED"] || detached || preRunMismatch);
    BOOL treeComplete=(waitKnown && (detached || (groupGone && inferiorSettled)));
    _transcriptCaptureComplete=(_transcriptCaptureComplete && transcriptConfirmed);
    if (_activeRecord!=nil) {
        [_activeRecord setObject:[NSDate date] forKey:@"finished_at"];
        [_activeRecord setObject:[NSNumber numberWithBool:!waitKnown] forKey:@"gdb_wait_status_lost"];
        [_activeRecord setObject:[NSNumber numberWithBool:treeComplete] forKey:@"process_tree_complete"];
        [_activeRecord setObject:[NSNumber numberWithBool:treeComplete] forKey:@"shutdown_complete"];
        [_activeRecord setObject:[NSNumber numberWithBool:(expected && waitKnown && !detached && groupPresent)] forKey:@"termination_failed"];
        [_activeRecord setObject:[NSNumber numberWithBool:_transcriptCaptureComplete] forKey:@"transcript_capture_complete"];
        if (!_transcriptCaptureComplete) {
            [_activeRecord setObject:@"Debugger transcript or its final durability could not be confirmed." forKey:@"transcript_capture_error"];
            [_activeRecord setObject:[NSNumber numberWithBool:NO] forKey:@"evidence_retention_complete"];
        }
        if (waitKnown) {
            [_activeRecord removeObjectForKey:@"gdb_wait_status_error"];
            if (WIFEXITED(waitStatus)) [_activeRecord setObject:[NSNumber numberWithInt:WEXITSTATUS(waitStatus)] forKey:@"gdb_exit_status"];
            else [_activeRecord setObject:[NSNumber numberWithInt:WTERMSIG(waitStatus)] forKey:@"gdb_signal"];
        } else {
            [_activeRecord removeObjectForKey:@"gdb_exit_status"]; [_activeRecord removeObjectForKey:@"gdb_signal"];
            [_activeRecord setObject:[NSString stringWithFormat:@"GDB's termination status was not observed (%s); its exit status is unknown.",
                (waitErrno!=0 ? strerror(waitErrno) : "reader stopped before gdb was reaped")] forKey:@"gdb_wait_status_error"];
        }
    }
    [self setStateLocked:(expected && waitKnown ? @"DISCONNECTED" : @"LOST")];
    if (_activeRecord!=nil && _state!=nil) [_activeRecord setObject:_state forKey:@"state"];
    _gdbPID=-1;
    /* Audit RP-02: keep custody of a process group still seen alive, so Stop can still escalate and a workspace switch stays
     * refused until it is gone (hasUnsettledOperation retires it once kill(-group,0) reports ESRCH).  A detached target was
     * deliberately left running, so its group is released, never kept for a later kill. */
    if (detached || groupGone || !groupPresent) _gdbProcessGroup=-1;
    _readerRunning=NO; _readerShouldStop=YES;
    [self persistActiveRecordLocked];
    PCDebuggerCloseFD(&_gdbOutputFD); PCDebuggerCloseFD(&_gdbErrorFD);
    PCDebuggerCloseFD(&_inferiorFD); PCDebuggerCloseFD(&_inferiorSlaveFD);
    NSArray *pendingKeys=[[_commandResults allKeys] copy];
    for (NSString *key in pendingKeys) if ([_commandResults objectForKey:key]==[NSNull null]) [_commandResults removeObjectForKey:key];
    [pendingKeys release]; [_condition broadcast]; [_condition unlock];
    PCDebuggerCloseFD(&detachedInputFD); [_descriptorLock unlock];
    [self publishUpdate];
    } @finally { @synchronized(self) { _supervisionFinishing=NO; } }
}

- (NSDictionary *)sendMICommand:(NSString *)command waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout
{ return [self sendMICommand:command waitForStop:waitForStop timeout:timeout expectedSession:nil requireStopped:NO]; }

- (NSDictionary *)sendMICommand:(NSString *)command waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout expectedSession:(NSString *)expectedSession requireStopped:(BOOL)requireStopped
{
    if ([command length]==0)
        return [self hostFault:@"DEBUGGER_INVALID_COMMAND" invariant:@"DEBUGGER_MI_COMMAND_SUPPLIED"
                         facts:[NSDictionary dictionaryWithObject:@"SEND_MI_COMMAND" forKey:@"stage"] message:@"No MI command was supplied."];
    [_condition lock];
    if ((requireStopped && expectedSession==nil) || (expectedSession!=nil && ![[_activeRecord objectForKey:@"debugger_identifier"] isEqual:expectedSession])) {
        [_condition unlock];
        return PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
            @"The debugger session changed before the command was admitted.",nil);
    }
    if (requireStopped && ![_state isEqualToString:@"STOPPED"]) {
        NSString *state=[[_state copy] autorelease]; [_condition unlock];
        return [self notStoppedRefusalForOperation:@"Debugger command" state:state session:expectedSession];
    }
    if ([_state isEqualToString:@"LOST"] || [_state isEqualToString:@"DESYNCHRONIZED"] ||
        [_state isEqualToString:@"DEBUGGER FAILED"]) {
        NSString *state=[[_state copy] autorelease];
        NSString *priorSession=[[[_activeRecord objectForKey:@"debugger_identifier"] copy] autorelease];
        NSString *priorScenario=[[[_activeRecord objectForKey:@"scenario_identifier"] copy] autorelease];
        NSDictionary *retention=[self evidenceRetentionStatusLocked];
        [_condition unlock];
        BOOL teardownAttempted=NO;
        NSDictionary *teardown=([state isEqualToString:@"DESYNCHRONIZED"] && [priorSession length]>0U
            ? [self terminateDebuggerForSession:priorSession attempted:&teardownAttempted] : nil);
        NSDictionary *refusal=([state isEqualToString:@"DEBUGGER FAILED"]
            ? PCRefusalHost(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_EVIDENCE_PERSISTED",
                [NSDictionary dictionaryWithObject:state forKey:@"prior_state"],@"The debugger session's initial evidence could not be persisted.")
            : PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
                @"The debugger session is unavailable. Launch or attach again.",nil));
        if (teardown!=nil && teardownAttempted) {
            NSMutableArray *known=[NSMutableArray array];
            if ([[teardown objectForKey:@"debugger_history_persisted"] boolValue]) [known addObject:priorSession];
            if ([[teardown objectForKey:@"runtime_scenario_persisted"] boolValue] && [priorScenario length]>0U) [known addObject:priorScenario];
            BOOL uncertain=(teardownAttempted && (![[teardown objectForKey:@"debugger_history_persisted"] boolValue] ||
                ![[teardown objectForKey:@"runtime_scenario_persisted"] boolValue]));
            refusal=PCRefusalAddingKnownEffects(refusal,known,uncertain);
            retention=([teardown objectForKey:@"evidence_retention_status"] ?: retention);
        }
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:retention];
        [extras setObject:retention forKey:@"evidence_retention_status"];
        [extras setObject:state forKey:@"state"];
        return PCRefusalWithExtras(refusal,extras);
    }
    if (_gdbPID<=0 || !_readerRunning || _gdbInputFD<0) {
        NSDictionary *retention=[self evidenceRetentionStatusLocked];
        NSString *state=[[_state copy] autorelease]; [_condition unlock];
        NSDictionary *refusal=PCRefusalModel(@"DEBUGGER",@"DEBUGGER_NOT_CONNECTED",PC_PROV_MODEL_CHOICE,
            PC_DISP_MODEL_OBLIGATION,@"No debugger session is connected.");
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:retention];
        [extras setObject:retention forKey:@"evidence_retention_status"];
        [extras setObject:(state ?: @"DISCONNECTED") forKey:@"state"];
        return PCRefusalWithExtras(refusal,extras);
    }
    NSString *session=[_activeRecord objectForKey:@"debugger_identifier"];
    if (![session isKindOfClass:[NSString class]] || [session length]==0U) {
        NSDictionary *retention=[self evidenceRetentionStatusLocked];
        NSString *state=[[_state copy] autorelease]; [_condition unlock];
        NSDictionary *refusal=PCRefusalHost(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_MI_COMMAND_WRITTEN",nil,@"The debugger session identity is unavailable.");
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:retention];
        [extras setObject:retention forKey:@"evidence_retention_status"];
        [extras setObject:(state ?: @"DISCONNECTED") forKey:@"state"];
        return PCRefusalWithExtras(refusal,extras);
    }
    unsigned long long token=_nextToken++, baselineStop=_stopGeneration;
    NSString *tokenKey=[NSString stringWithFormat:@"%llu",token];
    NSMutableArray *records=[NSMutableArray arrayWithObject:session];
    id scenario=[_activeRecord objectForKey:@"scenario_identifier"];
    if ([scenario isKindOfClass:[NSString class]] && [scenario length]>0U) [records addObject:scenario];
    NSMutableDictionary *context=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        session,@"session",[NSNumber numberWithInt:_gdbInputFD],@"input_fd",
        [NSNumber numberWithInt:_transcriptFD],@"transcript_fd",records,@"records",
        [self evidenceRetentionStatusLocked],@"retention",(_state ?: @"DISCONNECTED"),@"state",nil];
    [_commandResults setObject:[NSNull null] forKey:tokenKey];
    [_condition unlock];
    NSString *wire=[NSString stringWithFormat:@"%llu%@\n",token,command];
    int transcriptOutcome=0;
    NSDictionary *composed=nil;
    @try {
        [self appendTranscriptLine:[wire stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]]
                           prefix:@">>> " outcome:&transcriptOutcome session:session descriptor:[[context objectForKey:@"transcript_fd"] intValue]];
        if (transcriptOutcome<0) {
            composed=PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
                @"The debugger session changed before the command was delivered.",nil);
        } else {
            [_condition lock];
            if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session])
                [context setObject:[self evidenceRetentionStatusLocked] forKey:@"retention"];
            [_condition unlock];
            composed=[self sendMICommandWire:wire token:token baselineStop:baselineStop context:context waitForStop:waitForStop timeout:timeout];
            if (transcriptOutcome!=0)
                composed=[self refusal:composed afterTranscriptKind:(transcriptOutcome==1 ? 1 : 2)
                                records:[NSArray arrayWithObject:session]];
        }
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:[context objectForKey:@"retention"]];
        [extras setObject:[context objectForKey:@"retention"] forKey:@"evidence_retention_status"];
        if ([composed objectForKey:@"state"]==nil) [extras setObject:[context objectForKey:@"state"] forKey:@"state"];
        composed=PCRefusalWithExtras(composed,extras);
    } @finally {
        [_condition lock];
        if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]) [_commandResults removeObjectForKey:tokenKey];
        [_condition unlock];
    }
    return composed;
}

- (NSDictionary *)sendMICommandWire:(NSString *)wire token:(unsigned long long)token baselineStop:(unsigned long long)baselineStop
                            context:(NSDictionary *)context waitForStop:(BOOL)waitForStop timeout:(NSTimeInterval)timeout
{
    NSString *session=[context objectForKey:@"session"];
    int inputFD=[[context objectForKey:@"input_fd"] intValue];
    NSData *data=[wire dataUsingEncoding:NSUTF8StringEncoding];
    BOOL written=NO; int writeError=0;
    [_descriptorLock lock]; [_condition lock];
    BOOL current=(inputFD>=0 && _gdbInputFD==inputFD && _readerRunning &&
                  [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]);
    [_condition unlock];
    if (current && data!=nil) { written=PCDebuggerWriteAll(inputFD,[data bytes],[data length]); if (!written) writeError=errno; }
    [_descriptorLock unlock];
    if (!current)
        return PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,@"The debugger session changed before the command was delivered.",nil);
    if (!written)
        return PCRefusalHostWithMutation(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_MI_COMMAND_WRITTEN",
            [NSDictionary dictionaryWithObjectsAndKeys:@"SEND_MI_COMMAND",@"stage",[NSNumber numberWithInt:writeError],@"errno",nil],
            PC_MUT_UNKNOWN,nil,@"Could not write the MI command to GDB; delivery is uncertain.");
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:(timeout>0.0 ? timeout : 10.0)];
    NSString *tokenKey=[NSString stringWithFormat:@"%llu",token];
    NSDictionary *resultRecord=nil, *stopRecord=nil;
    NSString *stateAtReturn=nil; BOOL timedOut=NO, lost=NO, deadlineReached=NO;
    NSArray *desynchronizedRecords=nil;
    [_condition lock];
    while (YES) {
        if (![[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]) { lost=YES; break; }
        id candidate=[_commandResults objectForKey:tokenKey];
        resultRecord=([candidate isKindOfClass:[NSDictionary class]] ? candidate : nil);
        BOOL available=(_readerRunning && _gdbInputFD==inputFD && ![_state isEqual:@"DISCONNECTED"] && ![_state isEqual:@"LOST"]);
        if (resultRecord!=nil && (!waitForStop || _stopGeneration>baselineStop || !available)) break;
        if (!available) { lost=YES; break; }
        if (deadlineReached) { timedOut=YES; break; }
        if (![_condition waitUntilDate:deadline]) deadlineReached=YES;
    }
    BOOL same=[[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session];
    if (same) {
        if (resultRecord!=nil) resultRecord=[[resultRecord retain] autorelease];
        [_commandResults removeObjectForKey:tokenKey];
        if (_stopGeneration>baselineStop && _lastStopRecord!=nil) stopRecord=[[_lastStopRecord retain] autorelease];
        if (timedOut && resultRecord==nil) {
            _correlationFailures++;
            if (_correlationFailures>=2U) {
                [self setStateLocked:@"DESYNCHRONIZED"];
                [self persistActiveRecordLocked];
                NSMutableArray *confirmed=[NSMutableArray array];
                if ([[_activeRecord objectForKey:@"debugger_history_persisted"] boolValue]) [confirmed addObject:session];
                id scenario=[_activeRecord objectForKey:@"scenario_identifier"];
                if ([[_activeRecord objectForKey:@"runtime_scenario_persisted"] boolValue] &&
                    [scenario isKindOfClass:[NSString class]] && [scenario length]>0U) [confirmed addObject:scenario];
                desynchronizedRecords=confirmed;
            }
        }
        stateAtReturn=[[_state retain] autorelease];
        [(NSMutableDictionary *)context setObject:[self evidenceRetentionStatusLocked] forKey:@"retention"];
    } else { resultRecord=nil; stateAtReturn=@"LOST"; }
    [_condition unlock];
    if (resultRecord==nil && (timedOut || lost)) {
        NSString *message=(lost ? @"The debugger session was lost after the command was delivered; its effect is unknown." :
            @"GDB did not return the token-correlated MI result before the command deadline. The command was delivered to GDB and may have taken effect.");
        NSDictionary *refusal=(lost
            ? PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message)
            : PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_MI_TIMEOUT",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message));
        if ([desynchronizedRecords count]>0U) refusal=PCRefusalAddingKnownEffects(refusal,desynchronizedRecords,NO);
        return PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"command_delivered",stateAtReturn,@"state",nil]);
    }
    NSString *resultClass=[resultRecord objectForKey:@"class"];
    if ([resultClass isEqualToString:@"error"]) {
        NSString *message=[[resultRecord objectForKey:@"payload"] objectForKey:@"msg"];
        return PCRefusalWithExtras(PCRefusalModel(@"DEBUGGER",@"DEBUGGER_MI_ERROR",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,
            (message!=nil ? message : @"GDB rejected the MI command.")),
            [NSDictionary dictionaryWithObjectsAndKeys:stateAtReturn,@"state",resultRecord,@"mi_result",nil]);
    }
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",stateAtReturn,@"state",resultRecord,@"mi_result",nil];
    if (stopRecord!=nil) [result setObject:stopRecord forKey:@"stop_record"];
    if (timedOut && waitForStop && [resultClass isEqualToString:@"running"]) [result setObject:[NSNumber numberWithBool:YES] forKey:@"stop_pending"];
    return result;
}

- (NSString *)sha256ForFilePath:(NSString *)path
{
    struct stat before;
    struct stat opened;
    struct stat after;
    int descriptor;
    CC_SHA256_CTX context;
    unsigned char buffer[64U * 1024U];
    unsigned long long totalRead = 0ULL;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex;
    unsigned int i;

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 ||
        !S_ISREG(before.st_mode)) return nil;

    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 ||
        !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev ||
        before.st_ino != opened.st_ino ||
        opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }

    CC_SHA256_Init(&context);
    while (YES) {
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count > 0) {
            CC_SHA256_Update(&context, buffer, (CC_LONG)count);
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0 ||
        !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev ||
        opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size ||
        totalRead != (unsigned long long)opened.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);

    CC_SHA256_Final(digest, &context);
    hex = [NSMutableString stringWithCapacity:(CC_SHA256_DIGEST_LENGTH * 2U)];
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

- (NSDictionary *)sourceStateEvidence
{
    NSMutableArray *directories = [NSMutableArray arrayWithObject:@""];
    NSMutableArray *eligiblePaths = [NSMutableArray array];
    NSString *relative = nil, *failurePath = nil, *failureReason = nil;
    BOOL truncated = NO, incomplete = NO;
    NSUInteger directoryCount = 1U;

    /* Traverse only the owned, selected tree. A failed enumeration or inquiry
       is an unavailable part of the inventory, not evidence of absence. */
    while ([directories count]>0U && !truncated) {
        NSString *directory=[[[directories lastObject] retain] autorelease];
        NSString *fullDirectory=([directory length]>0U ? [_workspaceRoot stringByAppendingPathComponent:directory] : _workspaceRoot);
        NSArray *names;
        NSError *listError=nil;
        struct stat directoryStat, directoryAfter;
        [directories removeLastObject];
        if (lstat([fullDirectory fileSystemRepresentation],&directoryStat)!=0 || !S_ISDIR(directoryStat.st_mode)) {
            incomplete=YES; if (failurePath==nil) { failurePath=([directory length]>0U ? directory : @"."); failureReason=@"DIRECTORY_UNAVAILABLE"; } continue;
        }
        names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:fullDirectory error:&listError];
        if (names==nil) { incomplete=YES; if (failurePath==nil) { failurePath=([directory length]>0U ? directory : @"."); failureReason=@"DIRECTORY_UNAVAILABLE"; } continue; }
        if (lstat([fullDirectory fileSystemRepresentation],&directoryAfter)!=0 || !S_ISDIR(directoryAfter.st_mode) ||
            directoryStat.st_dev!=directoryAfter.st_dev || directoryStat.st_ino!=directoryAfter.st_ino ||
            directoryStat.st_mtime!=directoryAfter.st_mtime || directoryStat.st_ctime!=directoryAfter.st_ctime) {
            incomplete=YES; if (failurePath==nil) { failurePath=([directory length]>0U ? directory : @"."); failureReason=@"DIRECTORY_CHANGED"; } continue;
        }
        for (NSString *name in [names sortedArrayUsingSelector:@selector(compare:)]) {
            struct stat st;
            NSString *child=([directory length]>0U ? [directory stringByAppendingPathComponent:name] : name);
            NSString *full;
            if (!PCDebuggerFingerprintPathIncluded(child)) continue;
            full=[_workspaceRoot stringByAppendingPathComponent:child];
            if (lstat([full fileSystemRepresentation],&st)!=0) {
                incomplete=YES; if (failurePath==nil) { failurePath=child; failureReason=@"ENTRY_UNAVAILABLE"; } continue;
            }
            if (S_ISDIR(st.st_mode)) {
                if (directoryCount>=PCDebuggerSourceFingerprintMaximumFiles) { truncated=YES; break; }
                directoryCount++; [directories addObject:child];
            } else if (PCDebuggerShouldFingerprintPath(child)) {
                if (!S_ISREG(st.st_mode)) { incomplete=YES; if (failurePath==nil) { failurePath=child; failureReason=@"ENTRY_NOT_REGULAR"; } continue; }
                if ([eligiblePaths count]>=PCDebuggerSourceFingerprintMaximumFiles) { truncated=YES; break; }
                [eligiblePaths addObject:child];
            }
        }
    }

    NSArray *sortedPaths = [eligiblePaths sortedArrayUsingSelector:@selector(compare:)];
    unsigned int files = 0U;
    unsigned long long bytes = 0ULL;
    NSDate *latestModificationDate = nil;
    CC_SHA256_CTX context;
    CC_SHA256_Init(&context);

    NSEnumerator *pathEnumerator = [sortedPaths objectEnumerator];
    while ((relative = [pathEnumerator nextObject]) != nil) {
        NSString *full = [_workspaceRoot stringByAppendingPathComponent:relative];
        struct stat before;
        struct stat opened;
        struct stat after;
        int descriptor;
        unsigned char buffer[64U * 1024U];
        unsigned long long fileRead = 0ULL;

        if (lstat([full fileSystemRepresentation], &before) != 0 ||
            !S_ISREG(before.st_mode)) {
            incomplete=YES; truncated=YES; if (failurePath==nil) { failurePath=relative; failureReason=@"ENTRY_UNAVAILABLE"; }
            break;
        }
        descriptor = open([full fileSystemRepresentation], O_RDONLY);
        if (descriptor < 0) {
            incomplete=YES; truncated=YES; if (failurePath==nil) { failurePath=relative; failureReason=@"READ_UNAVAILABLE"; }
            break;
        }
        if (fstat(descriptor, &opened) != 0 ||
            !S_ISREG(opened.st_mode) ||
            before.st_dev != opened.st_dev ||
            before.st_ino != opened.st_ino ||
            opened.st_size < 0) {
            (void)close(descriptor);
            incomplete=YES; truncated=YES; if (failurePath==nil) { failurePath=relative; failureReason=@"ENTRY_CHANGED"; }
            break;
        }

        unsigned long long fileBytes = (unsigned long long)opened.st_size;
        if (bytes + fileBytes > PCDebuggerSourceFingerprintMaximumBytes) {
            (void)close(descriptor);
            truncated = YES;
            break;
        }

        const char *pathBytes = [relative UTF8String];
        if (pathBytes != NULL) {
            CC_SHA256_Update(&context, pathBytes, (CC_LONG)strlen(pathBytes));
            const unsigned char separator = 0;
            CC_SHA256_Update(&context, &separator, 1);
        }

        BOOL readFailed = NO;
        while (YES) {
            ssize_t count = read(descriptor, buffer, sizeof(buffer));
            if (count > 0) {
                CC_SHA256_Update(&context, buffer, (CC_LONG)count);
                fileRead += (unsigned long long)count;
                continue;
            }
            if (count == 0) break;
            if (errno == EINTR) continue;
            readFailed = YES;
            break;
        }
        if (readFailed || fstat(descriptor, &after) != 0 ||
            !S_ISREG(after.st_mode) ||
            opened.st_dev != after.st_dev ||
            opened.st_ino != after.st_ino ||
            opened.st_size != after.st_size ||
            fileRead != fileBytes) {
            (void)close(descriptor);
            incomplete=YES; truncated=YES; if (failurePath==nil) { failurePath=relative; failureReason=@"READ_UNAVAILABLE"; }
            break;
        }
        (void)close(descriptor);

        NSDate *modified = [NSDate dateWithTimeIntervalSince1970:
            ((NSTimeInterval)after.st_mtimespec.tv_sec +
             ((NSTimeInterval)after.st_mtimespec.tv_nsec / 1000000000.0))];
        if (modified != nil && (latestModificationDate == nil ||
            [modified compare:latestModificationDate] == NSOrderedDescending))
            latestModificationDate = modified;
        files++;
        bytes += fileBytes;
    }

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &context);
    NSMutableString *hex = [NSMutableString stringWithCapacity:(CC_SHA256_DIGEST_LENGTH * 2U)];
    unsigned int i;
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        [hex appendFormat:@"%02x", digest[i]];

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        ((truncated || incomplete) ? @"INCONCLUSIVE" : @"COMPLETE"), @"state",
        hex, @"sha256",
        [NSNumber numberWithUnsignedInt:files], @"files_hashed",
        [NSNumber numberWithUnsignedLongLong:bytes], @"bytes_hashed",
        [NSNumber numberWithBool:truncated], @"bounded_limit_reached",
        [NSNumber numberWithBool:(!truncated && !incomplete)], @"inventory_complete",
        nil];
    if (failurePath!=nil) { [result setObject:failurePath forKey:@"inventory_failure_path"]; [result setObject:failureReason forKey:@"inventory_failure_reason"]; }
    if (latestModificationDate != nil)
        [result setObject:latestModificationDate forKey:@"latest_modification_date"];
    return result;
}

- (NSString *)debugSymbolsPathForApplicationPath:(NSString *)applicationPath executablePath:(NSString *)executablePath
{
    NSString *dSYM = [applicationPath stringByAppendingString:@".dSYM"];
    NSString *dwarf = [[[dSYM stringByAppendingPathComponent:@"Contents/Resources/DWARF"]
        stringByAppendingPathComponent:[executablePath lastPathComponent]] stringByStandardizingPath];
    return [PCBuildHistoryStore qualifiedBuildRegularFilePath:dwarf
                                                 workspaceRoot:_workspaceRoot
                                                         error:NULL];
}

- (NSDictionary *)provenanceForApplicationPath:(NSString *)applicationPath executablePath:(NSString *)executablePath buildResult:(NSDictionary *)buildResult
{
    NSMutableDictionary *provenance = [NSMutableDictionary dictionary];
    NSDictionary *sourceEvidence = [self sourceStateEvidence];
    [provenance setObject:sourceEvidence forKey:@"source_state"];
    [provenance setObject:executablePath forKey:@"executable_path"];
    NSString *binaryHash = [self sha256ForFilePath:executablePath];
    if (binaryHash != nil) [provenance setObject:binaryHash forKey:@"executable_sha256"];
    [provenance setObject:PCDebuggerHostArchitecture() forKey:@"host_architecture"];

    NSString *symbolsPath = [self debugSymbolsPathForApplicationPath:applicationPath executablePath:executablePath];
    [provenance setObject:@"NOT_PROVEN_PRELAUNCH" forKey:@"debug_symbols_state"];
    if (symbolsPath != nil) {
        [provenance setObject:@"EXTERNAL_DSYM" forKey:@"debug_symbols_storage"];
        [provenance setObject:symbolsPath forKey:@"debug_symbols_path"];
        NSString *symbolsHash = [self sha256ForFilePath:symbolsPath];
        if (symbolsHash != nil) [provenance setObject:symbolsHash forKey:@"debug_symbols_sha256"];
    }
    else {
        [provenance setObject:@"NOT_EXTERNALLY_IDENTIFIED" forKey:@"debug_symbols_storage"];
    }

    if ([buildResult isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *build = [NSMutableDictionary dictionary];
        NSArray *keys = [NSArray arrayWithObjects:@"project", @"target", @"resolved_target",
            @"built_targets", @"configuration", @"architectures", @"recorded_at",
            @"log_path", @"build_succeeded", @"status", @"output_artifact_state",
            @"output_artifact_proof", @"output_product_reference_name", @"output_target_identity",
            @"output_application_path", @"output_executable_path", @"output_executable_sha256",
            @"build_identifier", nil];
        NSEnumerator *enumerator = [keys objectEnumerator];
        NSString *key = nil;
        while ((key = [enumerator nextObject]) != nil) {
            id value = [buildResult objectForKey:key];
            if (value != nil) [build setObject:value forKey:key];
        }
        PCBuildHistoryStore *historyStore = [[[PCBuildHistoryStore alloc]
            initWithWorkspaceRoot:_workspaceRoot] autorelease];
        NSString *logPath = [historyStore ownedLogPathForBuildRecord:buildResult];
        NSString *logHash = ([logPath length] > 0U ? [self sha256ForFilePath:logPath] : nil);
        if (logHash != nil) [build setObject:logHash forKey:@"build_log_sha256"];
        [provenance setObject:build forKey:@"build_record"];

        NSString *correspondence = @"INCONCLUSIVE_BUILD_EVIDENCE";
        BOOL buildSucceeded = [[buildResult objectForKey:@"build_succeeded"] boolValue];
        NSDate *buildDate = [buildResult objectForKey:@"recorded_at"];
        NSDate *sourceDate = [sourceEvidence objectForKey:@"latest_modification_date"];
        NSString *buildWorkspace = [buildResult objectForKey:@"workspace_root"];
        NSString *canonicalBuildWorkspace = [[[buildWorkspace stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if ([buildWorkspace length] > 0 && ![canonicalBuildWorkspace isEqualToString:_workspaceRoot]) {
            correspondence = @"BUILD_WORKSPACE_MISMATCH";
        }
        else if (!buildSucceeded) {
            correspondence = @"NO_SUCCESSFUL_BUILD_RECORD";
        }
        else if ([buildDate isKindOfClass:[NSDate class]] && [sourceDate isKindOfClass:[NSDate class]]) {
            if ([sourceDate compare:buildDate] == NSOrderedDescending) correspondence = @"STALE_SOURCE_AFTER_BUILD";
            else if ([[sourceEvidence objectForKey:@"inventory_complete"] boolValue]) correspondence = @"CONSISTENT_BY_MTIME_ONLY";
        }
        [provenance setObject:correspondence forKey:@"source_build_correspondence"];
        NSString *buildExecutable = [buildResult objectForKey:@"output_executable_path"];
        NSString *buildHash = [buildResult objectForKey:@"output_executable_sha256"];
        NSString *artifactState = [buildResult objectForKey:@"output_artifact_state"];
        NSString *binaryCorrespondence = @"INCONCLUSIVE_OUTPUT_ARTIFACT_NOT_PROVEN";
        if ([artifactState isEqualToString:@"IDENTIFIED"] &&
            [buildExecutable isEqualToString:executablePath] &&
            [buildHash length] > 0 && [binaryHash length] > 0) {
            binaryCorrespondence = ([buildHash isEqualToString:binaryHash]
                ? @"MATCHED_BUILD_OUTPUT_BY_PATH_AND_SHA256"
                : @"BUILD_OUTPUT_HASH_MISMATCH");
        }
        else if ([artifactState isEqualToString:@"MULTIPLE_CANDIDATES"])
            binaryCorrespondence = @"INCONCLUSIVE_MULTIPLE_BUILD_OUTPUTS";
        [provenance setObject:binaryCorrespondence forKey:@"binary_build_correspondence"];
    }
    else {
        [provenance setObject:@"INCONCLUSIVE_NO_BUILD_RECORD"
                       forKey:@"source_build_correspondence"];
        [provenance setObject:@"INCONCLUSIVE_NO_BUILD_RECORD"
                       forKey:@"binary_build_correspondence"];
    }
    return provenance;
}


- (void)confirmActiveDebugSymbolEvidenceFromBreakpointResult:(NSDictionary *)breakResult session:(NSString *)session
{
    /*
     * Symbol provenance is observational only and must never gate launch.
     * Prefer the structured MI parser, but retain a raw-record fallback for
     * older Apple GDB result shapes.  A successful symbolic main breakpoint
     * with a source file and line is sufficient evidence that source-level
     * debug symbols are usable, regardless of whether an external .dSYM is
     * present.
     */
    if (![breakResult isKindOfClass:[NSDictionary class]])
        return;

    id miResultObject = [breakResult objectForKey:@"mi_result"];
    if (![miResultObject isKindOfClass:[NSDictionary class]])
        return;
    NSDictionary *miResult = (NSDictionary *)miResultObject;

    NSDictionary *breakpoint = nil;
    id payloadObject = [miResult objectForKey:@"payload"];
    if ([payloadObject isKindOfClass:[NSDictionary class]]) {
        id breakpointObject = [(NSDictionary *)payloadObject objectForKey:@"bkpt"];
        if ([breakpointObject isKindOfClass:[NSDictionary class]])
            breakpoint = (NSDictionary *)breakpointObject;
    }

    NSString *sourcePath = nil;
    NSString *lineString = nil;
    NSString *function = nil;
    NSString *address = nil;
    id breakpointNumber = nil;

    if (breakpoint != nil) {
        id value = [breakpoint objectForKey:@"fullname"];
        if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0)
            value = [breakpoint objectForKey:@"file"];
        if ([value isKindOfClass:[NSString class]]) sourcePath = (NSString *)value;

        value = [breakpoint objectForKey:@"line"];
        if ([value isKindOfClass:[NSString class]]) lineString = (NSString *)value;
        else if ([value isKindOfClass:[NSNumber class]]) lineString = [(NSNumber *)value stringValue];

        value = [breakpoint objectForKey:@"func"];
        if ([value isKindOfClass:[NSString class]]) function = (NSString *)value;
        value = [breakpoint objectForKey:@"addr"];
        if ([value isKindOfClass:[NSString class]]) address = (NSString *)value;
        value = [breakpoint objectForKey:@"number"];
        if ([value isKindOfClass:[NSString class]] || [value isKindOfClass:[NSNumber class]])
            breakpointNumber = value;
    }

    NSString *raw = [miResult objectForKey:@"raw"];
    if ([sourcePath length] == 0) {
        sourcePath = PCDebuggerMIQuotedField(raw, @"fullname");
        if ([sourcePath length] == 0)
            sourcePath = PCDebuggerMIQuotedField(raw, @"file");
    }
    if ([lineString length] == 0)
        lineString = PCDebuggerMIQuotedField(raw, @"line");
    if ([function length] == 0)
        function = PCDebuggerMIQuotedField(raw, @"func");
    if ([address length] == 0)
        address = PCDebuggerMIQuotedField(raw, @"addr");
    if (breakpointNumber == nil) {
        NSString *number = PCDebuggerMIQuotedField(raw, @"number");
        if ([number length] > 0) breakpointNumber = number;
    }

    [_condition lock];
    int transcriptFD = ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session] ? _transcriptFD : -1);
    [_condition unlock];
    if (transcriptFD < 0) return;
    unsigned int line = [lineString intValue];
    if ([sourcePath length] == 0 || line == 0) {
        [self appendTranscriptLine:@"debug_symbol_evidence_not_confirmed: symbolic breakpoint result lacked a source file/line"
                          prefix:@"[internal] " outcome:NULL session:session descriptor:transcriptFD];
        return;
    }

    NSException *classificationException = nil;
    BOOL conditionLocked = NO;
    @try {
        [_condition lock];
        conditionLocked = YES;
        if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]) {
            id existingObject = [_activeRecord objectForKey:@"provenance"];
            NSMutableDictionary *provenance =
                ([existingObject isKindOfClass:[NSDictionary class]]
                    ? [NSMutableDictionary dictionaryWithDictionary:(NSDictionary *)existingObject]
                    : [NSMutableDictionary dictionary]);
            [provenance setObject:@"GDB_SOURCE_SYMBOLS_CONFIRMED" forKey:@"debug_symbols_state"];
            [provenance setObject:@"GDB_SYMBOLIC_BREAKPOINT_RESOLUTION"
                           forKey:@"debug_symbols_basis"];

            NSMutableDictionary *evidence = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                sourcePath, @"source_path",
                [NSNumber numberWithUnsignedInt:line], @"line", nil];
            if ([function length] > 0) [evidence setObject:function forKey:@"function"];
            if ([address length] > 0) [evidence setObject:address forKey:@"address"];
            if (breakpointNumber != nil) [evidence setObject:breakpointNumber forKey:@"breakpoint_number"];
            [provenance setObject:evidence forKey:@"debug_symbols_evidence"];
            [_activeRecord setObject:provenance forKey:@"provenance"];
            [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
    }
    @catch (NSException *exception) {
        classificationException = [exception retain];
    }
    @finally {
        if (conditionLocked)
            [_condition unlock];
    }

    if (classificationException != nil) {
        [self appendTranscriptLine:[NSString stringWithFormat:
            @"Debug-symbol evidence classification skipped after %@: %@",
            [classificationException name], [classificationException reason]]
                          prefix:@"[internal] " outcome:NULL session:session descriptor:transcriptFD];
        [classificationException release];
    }
}


- (NSDictionary *)debugLaunchLatestBuiltProductWithTaskIdentifier:(NSString *)taskIdentifier buildResult:(NSDictionary *)buildResult
{
    if ([self isSessionActive])
        return [self modelRefusal:@"DEBUGGER_ALREADY_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"A debugger session is already active for this workspace."];
    PCBuildHistoryStore *buildHistory = [[[PCBuildHistoryStore alloc]
        initWithWorkspaceRoot:_workspaceRoot] autorelease];
    NSError *buildAuthorityError = nil;
    NSDictionary *authoritativeBuild = nil;
    if ([buildResult isKindOfClass:[NSDictionary class]]) {
        id buildIdentifier = [buildResult objectForKey:@"build_identifier"];
        if (![buildIdentifier isKindOfClass:[NSString class]] || [(NSString *)buildIdentifier length] == 0U)
            return [self modelRefusal:@"DEBUGGER_BUILD_AUTHORITY_MISSING" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"The supplied build result has no durable build identifier. Rebuild before debugging."];
        authoritativeBuild = [buildHistory authoritativeSuccessfulBuildRecordWithIdentifier:
            (NSString *)buildIdentifier error:&buildAuthorityError];
    }
    else if (buildResult == nil) {
        authoritativeBuild = [buildHistory latestAuthoritativeSuccessfulBuildRecordWithError:&buildAuthorityError];
    }
    else {
        return [self modelRefusal:@"DEBUGGER_BUILD_AUTHORITY_INVALID" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"The supplied build result is not a valid durable build reference. Rebuild before debugging."];
    }
    if (authoritativeBuild == nil)
        return [self buildAuthorityRefusalForError:buildAuthorityError defaultCode:@"DEBUGGER_BUILD_AUTHORITY_INVALID" defaultMessage:@"Pantheon Code could not revalidate a durable successful build for debugging."];

    NSDictionary *launchArtifact = [PCBuildHistoryStore revalidatedLaunchArtifactForBuildRecord:
        authoritativeBuild workspaceRoot:_workspaceRoot error:&buildAuthorityError];
    if (launchArtifact == nil)
        return [self buildAuthorityRefusalForError:buildAuthorityError defaultCode:@"DEBUGGER_BUILD_PRODUCT_STALE" defaultMessage:@"The durable build artifact can no longer be proven unchanged. Rebuild before debugging."];
    NSString *applicationPath = [launchArtifact objectForKey:@"application_path"];
    NSString *executablePath = [launchArtifact objectForKey:@"executable_path"];

    NSDictionary *startPreflight = [self startPreflightRefusal];
    if (startPreflight != nil) return startPreflight;
    NSString *startStage = nil;
    BOOL startHostFault = NO;
    NSArray *sessionRecords = nil;
    NSDictionary *startResult = nil;
    if (![self startDebuggerWithTaskIdentifier:taskIdentifier mode:@"launch"
                                  failureStage:&startStage hostFault:&startHostFault records:&sessionRecords failureResult:&startResult]) {
        if (startResult != nil) return PCRefusalWithExtras([self refusal:startResult declaringSessionRecords:sessionRecords],
            [NSDictionary dictionaryWithObjectsAndKeys:(startStage != nil ? startStage : @""), @"stage", @"launch", @"action", nil]);
        return [self startFailureResultForStage:startStage hostFault:startHostFault records:sessionRecords];
    }

    NSString *launchSession=([sessionRecords count]>0U ? [sessionRecords objectAtIndex:0] : nil);
    if (![launchSession isKindOfClass:[NSString class]] || [launchSession length]==0U)
        return PCRefusalHostWithMutation(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_MI_COMMAND_WRITTEN",nil,PC_MUT_UNKNOWN,nil,
            @"The debugger session identity for launch is unavailable.");
    NSDictionary *fileResult = [self sendMICommand:[NSString stringWithFormat:@"-file-exec-and-symbols %@",
        [self quotedMIArgument:executablePath]] waitForStop:NO timeout:10.0 expectedSession:launchSession requireStopped:NO];
    if (![[fileResult objectForKey:@"ok"] boolValue]) {
        [self terminateDebuggerForSession:launchSession attempted:NULL];
        return [self refusal:PCDebuggerHostSetupFailure(fileResult,@"LAUNCH_EXECUTABLE_LOAD",NO,sessionRecords) declaringSessionRecords:sessionRecords];
    }

    NSDictionary *breakResult = [self sendMICommand:@"-break-insert -t main" waitForStop:NO timeout:10.0 expectedSession:launchSession requireStopped:NO];
    if (![[breakResult objectForKey:@"ok"] boolValue]) {
        breakResult = [[breakResult retain] autorelease];
        [self terminateDebuggerForSession:launchSession attempted:NULL];
        return PCRefusalWithExtras([self refusal:PCDebuggerHostSetupFailure(breakResult,@"TEMPORARY_MAIN_BREAKPOINT",YES,sessionRecords) declaringSessionRecords:sessionRecords],
            [NSDictionary dictionaryWithObjectsAndKeys:@"TEMPORARY_MAIN_BREAKPOINT", @"stage", @"launch", @"action", nil]);
    }

    if (![self applyStoredBreakpointsToSession:launchSession]) {
        NSString *observedSession=nil;
        [self stateCapturingSession:&observedSession];
        if (![observedSession isEqual:launchSession])
            return [self refusal:PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
                @"The debugger session changed before the launch could continue.",nil) declaringSessionRecords:sessionRecords];
        [self terminateDebuggerForSession:launchSession attempted:NULL];
        return [self refusal:[self hostFaultUnknown:@"DEBUGGER_WRITE_FAILED" invariant:@"DEBUGGER_EVIDENCE_PERSISTED"
            facts:[NSDictionary dictionaryWithObject:@"BREAKPOINT_LIST" forKey:@"stage"]
            message:@"The retained breakpoint list is unavailable; launch was not run."] declaringSessionRecords:sessionRecords];
    }

    NSDictionary *launchProvenance = [self provenanceForApplicationPath:applicationPath
                                                           executablePath:executablePath
                                                              buildResult:authoritativeBuild];
    [_condition lock];
    if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:launchSession]) {
        [_activeRecord setObject:applicationPath forKey:@"application_path"];
        [_activeRecord setObject:executablePath forKey:@"executable_path"];
        [_activeRecord setObject:launchProvenance forKey:@"provenance"];
        if ([[launchProvenance objectForKey:@"binary_build_correspondence"] isEqual:@"BUILD_OUTPUT_HASH_MISMATCH"])
            [_activeRecord setObject:@"DEBUGGER_LAUNCH_FAILED" forKey:@"terminal_outcome"];
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    }
    [_condition unlock];

    if ([[launchProvenance objectForKey:@"binary_build_correspondence"] isEqual:@"BUILD_OUTPUT_HASH_MISMATCH"]) {
        BOOL attempted=NO;
        NSDictionary *cleanup=[self terminateDebuggerForSession:launchSession attempted:&attempted];
        NSDictionary *refusal=[self modelRefusal:@"DEBUGGER_BUILD_PRODUCT_STALE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
            message:@"The Build executable changed after debugger load; rebuild before debugging. No run was requested."];
        NSMutableArray *known=[NSMutableArray array];
        NSString *scenario=([sessionRecords count]>1U ? [sessionRecords objectAtIndex:1] : nil);
        if ([[cleanup objectForKey:@"debugger_history_persisted"] boolValue]) [known addObject:launchSession];
        if ([[cleanup objectForKey:@"runtime_scenario_persisted"] boolValue] && [scenario length]>0U) [known addObject:scenario];
        refusal=PCRefusalAddingKnownEffects(refusal,known,(!attempted || ![[cleanup objectForKey:@"shutdown_complete"] boolValue] ||
            ![[cleanup objectForKey:@"debugger_history_persisted"] boolValue] || ![[cleanup objectForKey:@"runtime_scenario_persisted"] boolValue]));
        return PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:
            (cleanup != nil ? cleanup : [NSDictionary dictionary]),@"cleanup",@"launch",@"action",nil]);
    }
    [self confirmActiveDebugSymbolEvidenceFromBreakpointResult:breakResult session:launchSession];

    NSDictionary *runResult = [self sendMICommand:@"-exec-run" waitForStop:YES timeout:30.0 expectedSession:launchSession requireStopped:NO];
    if (![[runResult objectForKey:@"ok"] boolValue]) {
        [_condition lock];
        if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:launchSession]) {
            [_activeRecord setObject:@"DEBUGGER_LAUNCH_FAILED" forKey:@"terminal_outcome"];
            id launchError = [runResult objectForKey:@"error"];
            if (launchError != nil) [_activeRecord setObject:launchError forKey:@"launch_error"];
            [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
        [_condition unlock];
        NSMutableDictionary *failure = [NSMutableDictionary dictionaryWithDictionary:
            [self refusal:PCDebuggerHostSetupFailure(runResult,@"LAUNCH_EXEC_RUN",NO,sessionRecords) declaringSessionRecords:sessionRecords]];
        [failure setObject:@"debug_launch" forKey:@"action"];
        [failure setObject:@"DEBUGGER_LAUNCH_FAILED" forKey:@"terminal_outcome"];
        [self terminateDebuggerForSession:launchSession attempted:NULL];
        return failure;
    }

    [self confirmActiveDebugSymbolEvidenceFromBreakpointResult:breakResult session:launchSession];

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:runResult];
    [result setObject:@"debug_launch" forKey:@"action"];
    NSDictionary *launchStatus = [self debuggerStatus];
    if ([[[launchStatus objectForKey:@"record"] objectForKey:@"debugger_identifier"] isEqual:launchSession])
        [result setObject:launchStatus forKey:@"debugger"];
    return result;
}

- (NSDictionary *)debugAttachToProcessIdentifier:(int)processIdentifier taskIdentifier:(NSString *)taskIdentifier
{
    if (processIdentifier <= 1)
        return [self modelRefusal:@"DEBUGGER_INVALID_PID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_attach requires a process identifier of 2 or more (pid 1, launchd, is never a target)."];
    /* D18-07: the attach target is admitted by code, not by prompt prose.
     * Pantheon Code and its parent are never targets (attaching would stop the
     * host itself); otherwise only the product Pantheon Code launched and still
     * manages for this workspace is admitted. */
    {
        BOOL admitted = NO;
        if (processIdentifier != (int)getpid() && processIdentifier != (int)getppid()) {
            PCRuntimeManager *runtime = [PCRuntimeManager sharedManagerForWorkspaceRoot:_workspaceRoot];
            NSDictionary *runtimeRecord = ([runtime isRunning] ? [runtime currentRuntimeRecord] : nil);
            id managedPID = [runtimeRecord objectForKey:@"pid"];
            admitted = ([managedPID isKindOfClass:[NSNumber class]] &&
                        [(NSNumber *)managedPID intValue] == processIdentifier);
        }
        if (!admitted)
            return [self modelRefusal:@"DEBUGGER_ATTACH_TARGET_NOT_ADMITTED" provenance:PC_PROV_MODEL_INPUT
                          disposition:PC_DISP_CAPABILITY_ADMISSIBILITY
                              message:@"debug_attach admits only the product Pantheon Code launched for this workspace; Pantheon Code itself and its parent are never debugger targets."];
    }
    if ([self isSessionActive])
        return [self modelRefusal:@"DEBUGGER_ALREADY_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"A debugger session is already active for this workspace."];
    NSDictionary *startPreflight = [self startPreflightRefusal];
    if (startPreflight != nil) return startPreflight;
    NSString *startStage = nil;
    BOOL startHostFault = NO;
    NSArray *sessionRecords = nil;
    NSDictionary *startResult = nil;
    if (![self startDebuggerWithTaskIdentifier:taskIdentifier mode:@"attach"
                                  failureStage:&startStage hostFault:&startHostFault records:&sessionRecords failureResult:&startResult]) {
        if (startResult != nil) return PCRefusalWithExtras([self refusal:startResult declaringSessionRecords:sessionRecords],
            [NSDictionary dictionaryWithObjectsAndKeys:(startStage != nil ? startStage : @""), @"stage", @"attach", @"action", nil]);
        return [self startFailureResultForStage:startStage hostFault:startHostFault records:sessionRecords];
    }

    NSString *attachSession=([sessionRecords count]>0U ? [sessionRecords objectAtIndex:0] : nil);
    [_condition lock];
    BOOL sameSession=(attachSession!=nil && [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:attachSession]);
    unsigned long long attachGeneration=_stopGeneration;
    [_condition unlock];
    if (!sameSession) {
        NSDictionary *refusal=PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_DISP_SCIENTIFIC,
            @"The debugger session changed before attach was admitted.",nil);
        return PCRefusalAddingKnownEffects(refusal,sessionRecords,NO);
    }
    NSDictionary *attachResult = [self sendMICommand:[NSString stringWithFormat:@"-target-attach %d", processIdentifier]
                                          waitForStop:NO timeout:15.0 expectedSession:attachSession requireStopped:NO];
    if (![[attachResult objectForKey:@"ok"] boolValue]) {
        NSString *error = [attachResult objectForKey:@"error"];
        /* G5C16: the declared MI error text is "DEBUGGER_MI_ERROR: <gdb message>"; the denial evidence is gdb's message. */
        if ([error isKindOfClass:[NSString class]] && [error hasPrefix:@"DEBUGGER_MI_ERROR: "])
            error = [error substringFromIndex:[@"DEBUGGER_MI_ERROR: " length]];
        NSString *lower = [error lowercaseString];
        BOOL denied = ([lower rangeOfString:@"permission"].location != NSNotFound ||
            [lower rangeOfString:@"not permitted"].location != NSNotFound ||
            [lower rangeOfString:@"operation not permitted"].location != NSNotFound ||
            [lower rangeOfString:@"task for process"].location != NSNotFound ||
            [lower rangeOfString:@"task_for_pid"].location != NSNotFound);
        if (denied) {
            [_condition lock];
            if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:attachSession]) {
                [self setStateLocked:@"ATTACH_DENIED"];
                [_activeRecord setObject:@"ATTACH_DENIED" forKey:@"state"];
                [_activeRecord setObject:@"ATTACH_DENIED" forKey:@"terminal_outcome"];
                [_activeRecord setObject:[NSNumber numberWithInt:processIdentifier] forKey:@"requested_pid"];
                [_activeRecord setObject:(error != nil ? error : @"") forKey:@"attach_denial_evidence"];
                [_activeRecord setObject:[NSDate date] forKey:@"attach_denied_at"];
                [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
            }
            [_condition unlock];
            /* The OS denied task_for_pid (ENVIRONMENT, 3); the denial evidence was written first (A.3: DECLARED). */
            NSMutableDictionary *denial = [NSMutableDictionary dictionaryWithDictionary:attachResult];
            NSDictionary *refusal = PCRefusalDeclared(@"DEBUGGER",@"DEBUGGER_ATTACH_DENIED",PC_PROV_ENVIRONMENT,
                PC_DISP_SCIENTIFIC,sessionRecords,(error != nil ? error : @"The operating system denied the debugger attach."));
            [denial setObject:@"ATTACH_DENIED" forKey:@"state"];
            [denial setObject:@"ATTACH_DENIED" forKey:@"terminal_outcome"];
            [denial removeObjectForKey:@"error"];
            [self terminateDebuggerForSession:attachSession attempted:NULL];
            return PCRefusalWithExtras(refusal, denial);
        }

        [_condition lock];
        if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:attachSession]) {
            [_activeRecord setObject:@"ATTACH_FAILED" forKey:@"terminal_outcome"];
            [_activeRecord setObject:[NSNumber numberWithInt:processIdentifier] forKey:@"requested_pid"];
            if (error != nil) [_activeRecord setObject:error forKey:@"attach_error"];
            [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
        }
        [_condition unlock];
        NSMutableDictionary *failure = [NSMutableDictionary dictionaryWithDictionary:
            [self refusal:attachResult declaringSessionRecords:sessionRecords]];
        [failure setObject:@"debug_attach" forKey:@"action"];
        [failure setObject:@"ATTACH_FAILED" forKey:@"terminal_outcome"];
        [self terminateDebuggerForSession:attachSession attempted:NULL];
        return failure;
    }

    NSDictionary *workspaceSourceEvidence = [self sourceStateEvidence];
    [_condition lock];
    /* FINALISED_SESSION_IS_TERMINAL: gdb may have exited (and the
     * reader finalised the session as LOST) after it answered -target-attach.
     * A finalised session is never republished as a STOPPED inferior. */
    if (_gdbPID <= 0 || !_readerRunning || ![[_activeRecord objectForKey:@"debugger_identifier"] isEqual:attachSession]) {
        NSString *lostState = ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:attachSession] ? [[_state copy] autorelease] : @"LOST");
        [_condition unlock];
        /* PD-2 / master §10: a lost debugger session emits the ledger's DEBUGGER_SESSION_LOST (ENVIRONMENT, 3), DECLARED with the
         * session records this call wrote. */
        return PCRefusalWithExtras(
            PCRefusalDeclared(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,sessionRecords,
                          @"GDB exited before the attach could be established; the debugger session is not available."),
            [NSDictionary dictionaryWithObjectsAndKeys:@"debug_attach", @"action",
                (lostState != nil ? lostState : @"LOST"), @"state",
                [NSDictionary dictionaryWithObject:(lostState != nil ? lostState : @"LOST") forKey:@"prior_state"],
                    @"environment_facts", nil]);
    }
    BOOL inferiorExited=[[_activeRecord objectForKey:@"inferior_state"] isEqual:@"EXITED"];
    BOOL attachStateUnchanged=(_stopGeneration==attachGeneration && !inferiorExited);
    if (attachStateUnchanged) [self setStateLocked:@"STOPPED"];
    if (_activeRecord != nil) {
        NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"INCONCLUSIVE", @"state",
            @"ATTACH_TARGET_BINARY_IDENTITY_UNAVAILABLE", @"reason",
            [NSNumber numberWithInt:processIdentifier], @"process_id",
            PCDebuggerHostArchitecture(), @"host_architecture",
            workspaceSourceEvidence, @"workspace_source_state",
            nil];
        [_activeRecord setObject:provenance forKey:@"provenance"];
        [_activeRecord setObject:[NSNumber numberWithInt:processIdentifier] forKey:@"inferior_pid"];
        if (attachStateUnchanged) [_activeRecord setObject:@"STOPPED" forKey:@"state"];
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    }
    NSMutableDictionary *status=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES],@"ok",_state,@"state",[self capabilities],@"capabilities",
        [NSNumber numberWithInt:_gdbPID],@"gdb_pid",[NSNumber numberWithBool:(_gdbPID>0 && _readerRunning)],@"session_active",nil];
    if (_activeRecord!=nil) [status setObject:[NSDictionary dictionaryWithDictionary:_activeRecord] forKey:@"record"];
    if (_lastStopRecord!=nil) [status setObject:_lastStopRecord forKey:@"last_stop_record"];
    if ([_unclassifiedRecords count]>0U) [status setObject:[NSArray arrayWithArray:_unclassifiedRecords] forKey:@"unclassified_debugger_output"];
    NSDictionary *retention=[self evidenceRetentionStatusLocked];
    [_condition unlock];
    NSMutableDictionary *attached=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES],@"ok",@"debug_attach",@"action",
        [NSNumber numberWithInt:processIdentifier],@"pid",status,@"debugger",nil];
    [attached addEntriesFromDictionary:retention]; [attached setObject:retention forKey:@"evidence_retention_status"];
    return attached;
}

/* G5C16 S5/S6: the refusal for an operation that needs a stopped inferior, built from the state the caller observed.  Split from the old
 * predicate -requiresStoppedTargetForOperation:errorResult: (which built the refusal as a side effect of the check) so the check itself
 * writes nothing: a LOST / DESYNCHRONIZED session's teardown (which persists the scenario transcript record) now runs only inside the
 * `return` statement that ends the call, and every argument refusal after the check is reached only for a STOPPED session. */
- (NSDictionary *)notStoppedRefusalForOperation:(NSString *)operation state:(NSString *)current session:(NSString *)session
{
    /* O-28: a lost or desynchronised session is not a model ordering mistake (it has no satisfier). */
    if ([current isEqualToString:@"LOST"] || [current isEqualToString:@"DESYNCHRONIZED"] ||
        [current isEqualToString:@"DEBUGGER FAILED"])
        return [self sessionLostRefusalForState:current session:session];
    [_condition lock];
    BOOL same=(session!=nil && [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]);
    NSDictionary *retention=(same ? [self evidenceRetentionStatusLocked] : [NSDictionary dictionary]);
    [_condition unlock];
    NSDictionary *refusal=PCRefusalEnvironment(@"DEBUGGER",@"DEBUGGER_NOT_STOPPED",PC_DISP_SCIENTIFIC,
        [NSString stringWithFormat:@"%@ requires a stopped inferior; current debugger state is %@. Wait for a natural stop; Pause is unsupported.",operation,current],nil);
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:retention];
    [extras setObject:retention forKey:@"evidence_retention_status"];
    [extras setObject:(current ?: @"DISCONNECTED") forKey:@"state"];
    return PCRefusalWithExtras(refusal,extras);
}

- (NSString *)breakpointKeyForPath:(NSString *)relativePath line:(unsigned int)line
{
    return [NSString stringWithFormat:@"%@:%u", (relativePath != nil ? relativePath : @""), line];
}

- (NSArray *)storedBreakpoints
{
    return [PCDebuggerHistoryStore breakpointsForWorkspaceRoot:_workspaceRoot];
}

- (NSDictionary *)insertActiveBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line
{ return [self insertActiveBreakpointAtWorkspaceRelativePath:relativePath line:line expectedSession:nil requireStopped:NO]; }

- (NSDictionary *)insertActiveBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line expectedSession:(NSString *)session requireStopped:(BOOL)requireStopped
{
    NSString *full = [[_workspaceRoot stringByAppendingPathComponent:relativePath] stringByStandardizingPath];
    NSString *canonical = [[full stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *root = [[_workspaceRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![canonical isEqualToString:root] && ![canonical hasPrefix:[root stringByAppendingString:@"/"]])
        return [self modelRefusal:@"DEBUGGER_WORKSPACE_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Breakpoint path escapes the active workspace."];
    if (![[NSFileManager defaultManager] fileExistsAtPath:canonical])
        return [self modelRefusal:@"DEBUGGER_BREAKPOINT_PATH_MISSING" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Breakpoint source path does not exist."];
    NSString *location = [NSString stringWithFormat:@"%@:%u", canonical, line];
    NSDictionary *result = [self sendMICommand:[NSString stringWithFormat:@"-break-insert %@", [self quotedMIArgument:location]]
                                      waitForStop:NO timeout:10.0 expectedSession:session requireStopped:requireStopped];
    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:result];
    [payload setObject:@"debug_set_breakpoint" forKey:@"action"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        [payload setObject:relativePath forKey:@"path"];
        [payload setObject:[NSNumber numberWithUnsignedInt:line] forKey:@"line"];
        NSDictionary *miPayload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        NSDictionary *bkpt = [miPayload objectForKey:@"bkpt"];
        NSString *number = ([bkpt isKindOfClass:[NSDictionary class]] ? [bkpt objectForKey:@"number"] : nil);
        if ([number length] > 0) {
            [_condition lock];
            if (!requireStopped || [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session])
                [_breakpointNumbersByKey setObject:number forKey:[self breakpointKeyForPath:relativePath line:line]];
            [_condition unlock];
        }
    }
    return payload;
}

- (NSDictionary *)inspectCoreDumpAtPath:(NSString *)corePath
                              executablePath:(NSString *)executablePath
                              taskIdentifier:(NSString *)taskIdentifier
{
    NSString *debuggerIdentifier, *transcriptPath, *diagnostic, *bindingNote;
    NSDictionary *coreStopContext, *cleanup;
    NSMutableDictionary *snapshot, *result;
    NSMutableArray *missing;
    if ([self isSessionActive])
        return [self modelRefusal:@"DEBUGGER_ALREADY_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"A debugger session is already active for this workspace."];

    BOOL coreDirectory = NO;
    BOOL executableDirectory = NO;
    /* Rev5 D-05: the arguments arrive from model JSON.  A missing or non-string path is refused with its own message (A1 input
     * validity) before any string message is sent to it; messaging a NSNumber raised, and nil fell into the control-character refusal. */
    if (![corePath isKindOfClass:[NSString class]] || [corePath length] == 0)
        return [self modelRefusal:@"DEBUGGER_CORE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Core inspection requires core_path: a non-empty string naming a readable regular core file."];
    if (![executablePath isKindOfClass:[NSString class]] || [executablePath length] == 0)
        return [self modelRefusal:@"DEBUGGER_CORE_EXECUTABLE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Core inspection requires executable_path: a non-empty string naming the exact readable executable that produced the dump."];
    /* Rev5 D-04: gdb runs with the workspace root as its working directory, so a relative path means the same file to gdb only if it is
     * resolved against that root.  Resolve both once, here, and use the one absolute path for the existence check, the hash, the gdb
     * command and the retained request; the digest describes the requested file, not an independently verified GDB load. */
    if (![corePath isAbsolutePath])
        corePath = [_workspaceRoot stringByAppendingPathComponent:corePath];
    if (![executablePath isAbsolutePath])
        executablePath = [_workspaceRoot stringByAppendingPathComponent:executablePath];
    /* Rev5 (Haiku F8-019): the core path is re-quoted into a gdb CONSOLE command nested in MI.  Whether gdb splits that command at
     * an embedded line break once MI has decoded it is not something to rely on either way: a path carrying a control character
     * is refused here (A1 input validity), so no second command can ever be formed from it. */
    if ([corePath rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location != NSNotFound ||
        [executablePath rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location != NSNotFound)
        return [self modelRefusal:@"DEBUGGER_CORE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Core inspection paths must not contain line breaks or other control characters."];
    if ([corePath length] == 0 ||
        ![[NSFileManager defaultManager] fileExistsAtPath:corePath isDirectory:&coreDirectory] ||
        coreDirectory)
        return [self modelRefusal:@"DEBUGGER_CORE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Core inspection requires a readable regular core file."];
    if ([executablePath length] == 0 ||
        ![[NSFileManager defaultManager] fileExistsAtPath:executablePath isDirectory:&executableDirectory] ||
        executableDirectory)
        return [self modelRefusal:@"DEBUGGER_CORE_EXECUTABLE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Core inspection requires the exact readable executable that produced the dump."];

    NSString *coreHash = [self sha256ForFilePath:corePath];
    NSString *executableHash = [self sha256ForFilePath:executablePath];
    if ([coreHash length] == 0 || [executableHash length] == 0)
        return [self hostFault:@"DEBUGGER_CORE_HASH_FAILED" invariant:@"DEBUGGER_CORE_HASHABLE"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:corePath, @"core_path", executablePath, @"executable_path",
                                   [NSNumber numberWithBool:([coreHash length] > 0U)], @"core_hashed",
                                   [NSNumber numberWithBool:([executableHash length] > 0U)], @"executable_hashed", nil]
                       message:@"Pantheon Code could not hash the core/executable pair before inspection."];

    /* Rev5 closure S5 (F8-020): GDB's core-file takes the rest of the console line as the file name (tilde-expanded, never
     * unquoted), so the former quoted form named a file with literal quote characters.  The absolute path is passed as is;
     * a path GDB cannot address that way (trailing blank) is refused before any session starts (A1). */
    NSString *consoleCommand = PCDebuggerCoreFileConsoleCommand(corePath);
    if (consoleCommand == nil)
        return [self modelRefusal:@"DEBUGGER_CORE_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"The core path cannot be given to GDB's core-file command (it must not end in a space or tab)."];

    NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:corePath error:NULL];
    NSNumber *coreSize = [attributes objectForKey:NSFileSize];
    NSDictionary *startPreflight = [self startPreflightRefusal];
    if (startPreflight != nil) return startPreflight;
    NSString *startStage = nil;
    BOOL startHostFault = NO;
    NSArray *sessionRecords = nil;
    NSDictionary *startResult = nil;
    /* PD-2: DEBUGGER_FAILED at this site (parent :1986) is ENVIRONMENT, 3 like the others; a storage failure is HOST. */
    if (![self startDebuggerWithTaskIdentifier:taskIdentifier mode:@"core"
                                  failureStage:&startStage hostFault:&startHostFault records:&sessionRecords failureResult:&startResult]) {
        if (startResult != nil) return PCRefusalWithExtras([self refusal:startResult declaringSessionRecords:sessionRecords],
            [NSDictionary dictionaryWithObjectsAndKeys:(startStage != nil ? startStage : @""), @"stage", @"core", @"action", nil]);
        return [self startFailureResultForStage:startStage hostFault:startHostFault records:sessionRecords];
    }

    NSString *coreSession=([sessionRecords count]>0U ? [sessionRecords objectAtIndex:0] : nil);
    if (![coreSession isKindOfClass:[NSString class]] || [coreSession length]==0U)
        return PCRefusalHostWithMutation(@"DEBUGGER",@"DEBUGGER_WRITE_FAILED",@"DEBUGGER_MI_COMMAND_WRITTEN",nil,PC_MUT_UNKNOWN,nil,
            @"The debugger session identity for core inspection is unavailable.");
    NSDictionary *fileResult = [self sendMICommand:[NSString stringWithFormat:@"-file-exec-and-symbols %@",
        [self quotedMIArgument:executablePath]] waitForStop:NO timeout:15.0 expectedSession:coreSession requireStopped:NO];
    if (![[fileResult objectForKey:@"ok"] boolValue]) {
        [self terminateDebuggerForSession:coreSession attempted:NULL];
        return [self refusal:fileResult declaringSessionRecords:sessionRecords];
    }


    NSString *miCoreCommand = [NSString stringWithFormat:@"-interpreter-exec console %@",
        [self quotedMIArgument:consoleCommand]];
    NSDictionary *coreResult = [self sendMICommand:miCoreCommand waitForStop:NO timeout:30.0 expectedSession:coreSession requireStopped:NO];
    if (![[coreResult objectForKey:@"ok"] boolValue]) {
        [self terminateDebuggerForSession:coreSession attempted:NULL];
        return [self refusal:coreResult declaringSessionRecords:sessionRecords];
    }

    [_condition lock];
    if (coreSession==nil || ![[_activeRecord objectForKey:@"debugger_identifier"] isEqual:coreSession] || _gdbPID<=0 || !_readerRunning) {
        [_condition unlock];
        NSDictionary *refusal=PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,
            @"The debugger session changed before core inspection could be retained.");
        return PCRefusalAddingKnownEffects(refusal,sessionRecords,NO);
    }
    [self setStateLocked:@"STOPPED"];
    if (_activeRecord != nil) {
        [_activeRecord setObject:corePath forKey:@"requested_core_path"];
        [_activeRecord setObject:coreHash forKey:@"requested_core_sha256"];
        if (coreSize != nil) [_activeRecord setObject:coreSize forKey:@"requested_core_size_bytes"];
        [_activeRecord setObject:executablePath forKey:@"requested_executable_path"];
        [_activeRecord setObject:executableHash forKey:@"requested_executable_sha256"];
        [_activeRecord removeObjectsForKeys:[NSArray arrayWithObjects:@"core_path",@"core_sha256",@"core_size_bytes",@"executable_path",@"executable_sha256",nil]];
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    }
    debuggerIdentifier = [[_activeRecord objectForKey:@"debugger_identifier"] retain];
    transcriptPath=[[[_activeRecord objectForKey:@"transcript_path"] retain] autorelease];
    coreStopContext=[NSDictionary dictionaryWithObjectsAndKeys:debuggerIdentifier,@"debugger_identifier",[NSNumber numberWithUnsignedLongLong:_stopGeneration],@"stop_generation",nil];
    [_condition unlock];

    snapshot = [NSMutableDictionary dictionaryWithDictionary:[self captureMachineStateSnapshotForStopContext:coreStopContext]];
    missing = [NSMutableArray arrayWithArray:([[snapshot objectForKey:@"missing_evidence"] isKindOfClass:[NSArray class]] ? [snapshot objectForKey:@"missing_evidence"] : [NSArray array])];
    diagnostic=[snapshot objectForKey:@"capture_diagnostic"];
    bindingNote=@"The debugger did not establish an exact loaded core and executable pair; the paths and hashes are requested identities only.";
    if (![missing containsObject:@"loaded_core_executable_pair"]) [missing addObject:@"loaded_core_executable_pair"];
    [snapshot setObject:missing forKey:@"missing_evidence"];
    [snapshot setObject:@"PARTIAL" forKey:@"completeness"];
    [snapshot setObject:([diagnostic isKindOfClass:[NSString class]] && [diagnostic length]>0U ? [NSString stringWithFormat:@"%@ %@",diagnostic,bindingNote] : bindingNote) forKey:@"capture_diagnostic"];
    [_condition lock];
    if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:debuggerIdentifier] &&
        _stopGeneration==[[coreStopContext objectForKey:@"stop_generation"] unsignedLongLongValue] && [_state isEqual:@"STOPPED"]) {
        [_activeRecord setObject:snapshot forKey:@"machine_state_snapshot"];
        [_activeRecord removeObjectForKey:@"crash_evidence_identifier"];
        [_activeRecord removeObjectForKey:@"crash_evidence_persisted"];
        [_activeRecord removeObjectForKey:@"crash_evidence_persistence_error"];
        [self persistActiveRecordLocked];
    }
    [_condition unlock];
    result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok", @"debug_inspect_core", @"action",
        corePath,@"requested_core_path",coreHash,@"requested_core_sha256",
        executablePath,@"requested_executable_path",executableHash,@"requested_executable_sha256",
        snapshot,@"machine_state_snapshot",@"PARTIAL",@"completeness",missing,@"missing_evidence",bindingNote,@"message",nil];
    if (coreSize != nil) [result setObject:coreSize forKey:@"requested_core_size_bytes"];
    if ([debuggerIdentifier length]>0U) [result setObject:debuggerIdentifier forKey:@"debugger_identifier"];
    if ([transcriptPath isKindOfClass:[NSString class]] && [transcriptPath length]>0U) [result setObject:transcriptPath forKey:@"transcript_path"];
    cleanup=[self terminateDebuggerForSession:debuggerIdentifier attempted:NULL];
    if (cleanup!=nil) {
        NSDictionary *retention=[cleanup objectForKey:@"evidence_retention_status"];
        if ([retention isKindOfClass:[NSDictionary class]]) { [result addEntriesFromDictionary:retention]; [result setObject:retention forKey:@"evidence_retention_status"]; }
        for (NSString *key in [NSArray arrayWithObjects:@"shutdown_complete",@"state",@"gdb_wait_status_lost",@"termination_failed",@"process_tree_complete",nil]) {
            id value=[cleanup objectForKey:key]; if (value!=nil) [result setObject:value forKey:key];
        }
    } else {
        [result setObject:[NSNumber numberWithBool:NO] forKey:@"shutdown_complete"];
        [result setObject:[bindingNote stringByAppendingString:@" Debugger cleanup could not be confirmed for the original session."] forKey:@"message"];
    }
    [debuggerIdentifier release];
    return result;
}

- (NSDictionary *)setBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line
{
    if (![PCDebuggerHistoryStore isValidBreakpointRelativePath:relativePath] || line == 0)
        return [self modelRefusal:@"DEBUGGER_INVALID_BREAKPOINT" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_set_breakpoint requires a canonical workspace-relative path without dot or parent components and a one-based line number."];
    NSString *candidate = [[_workspaceRoot stringByAppendingPathComponent:relativePath] stringByStandardizingPath];
    NSString *canonical = [[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *root = [[_workspaceRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![canonical isEqualToString:root] && ![canonical hasPrefix:[root stringByAppendingString:@"/"]])
        return [self modelRefusal:@"DEBUGGER_WORKSPACE_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Breakpoint path escapes the active workspace."];
    if (![[NSFileManager defaultManager] fileExistsAtPath:canonical])
        return [self modelRefusal:@"DEBUGGER_BREAKPOINT_PATH_MISSING" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Breakpoint source path does not exist."];

    /* G5C16 S5/S6: the state check precedes the retention write, so a refusal for a session that cannot take the breakpoint (not stopped, lost,
     * desynchronised) is never returned after the breakpoint was retained.  Behaviour change: such a call used to retain the breakpoint
     * and then refuse; it now refuses without retaining.  The pending path (no session, or the inferior RUNNING) retains first, as before. */
    NSString *currentSession=nil;
    NSString *current = [self stateCapturingSession:&currentSession];
    BOOL retainPendingOnly = (![self isSessionActive] || [current isEqualToString:@"RUNNING"]);
    if (!retainPendingOnly && ![current isEqualToString:@"STOPPED"])
        return [self notStoppedRefusalForOperation:@"debug_set_breakpoint" state:current session:currentSession];

    /* Rev5 closure S5 (W1-19-009): a breakpoint already retained at this location before the call is not this call's to undo. */
    BOOL retainedBefore = NO;
    NSDictionary *writtenRow = nil;
    NSError *storeError = nil;
    if (![PCDebuggerHistoryStore updateBreakpointForWorkspaceRoot:_workspaceRoot relativePath:relativePath line:line
        enabled:YES toggle:NO existed:&retainedBefore writtenRow:(retainPendingOnly ? NULL : &writtenRow) error:&storeError]) {
        return [self hostFaultUnknown:@"DEBUGGER_BREAKPOINT_STORE_FAILED" invariant:@"DEBUGGER_BREAKPOINT_STORE_DURABLE"
            facts:[NSDictionary dictionaryWithObjectsAndKeys:relativePath, @"path", [NSNumber numberWithUnsignedInt:line], @"line", @"SET", @"stage", nil]
            message:(storeError != nil ? [storeError localizedDescription] : @"Pantheon Code could not retain the breakpoint.")];
    }

    if (retainPendingOnly) {
        NSDictionary *pending = [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            @"debug_set_breakpoint", @"action",
            relativePath, @"path",
            [NSNumber numberWithUnsignedInt:line], @"line",
            [NSNumber numberWithBool:YES], @"pending",
            @"Breakpoint retained for the next debug launch. To apply it to this session, stop the target and set it again.", @"message", nil];
        [self publishUpdate];
        return pending;
    }

    NSDictionary *activeResult = [self insertActiveBreakpointAtWorkspaceRelativePath:relativePath line:line expectedSession:currentSession requireStopped:YES];
    if ([[activeResult objectForKey:@"ok"] boolValue]) {
        [self publishUpdate];
        return activeResult;
    }

    NSError *rollbackError = nil;
    BOOL rolledBack = (retainedBefore ? YES : [PCDebuggerHistoryStore rollbackBreakpointForWorkspaceRoot:_workspaceRoot row:writtenRow error:&rollbackError]);
    NSMutableDictionary *failure = [NSMutableDictionary dictionaryWithDictionary:activeResult];
    [failure setObject:[NSNumber numberWithBool:rolledBack] forKey:@"retention_rolled_back"];
    if (!rolledBack && rollbackError != nil)
        [failure setObject:[rollbackError localizedDescription] forKey:@"retention_rollback_error"];
    [self publishUpdate];
    /* RC584 WO-03 (FAM-3): this call retained the breakpoint (store write) and then undid it (second store write) before the refusal
     * below was returned.  The MI refusal was declared by the sender, which did not know about either write, so the call's own durable
     * store is named here, by its exact path.  The check that compares the call's journal with the declaration is unchanged. */
    {
        NSString *storePath = [PCDebuggerHistoryStore breakpointPathForWorkspaceRoot:_workspaceRoot];
        if ([storePath length] > 0U)
            return PCDBGRefusalAddingWrittenRecords(failure, [NSArray arrayWithObject:storePath]);
    }
    return failure;
}

- (NSDictionary *)removeBreakpointAtWorkspaceRelativePath:(NSString *)relativePath line:(unsigned int)line
{
    if (![PCDebuggerHistoryStore isValidBreakpointRelativePath:relativePath] || line == 0)
        return [self modelRefusal:@"DEBUGGER_INVALID_BREAKPOINT" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Removing a breakpoint requires a canonical workspace-relative path without dot or parent components and a one-based line number."];

    NSString *candidate = [[_workspaceRoot stringByAppendingPathComponent:relativePath] stringByStandardizingPath];
    NSString *canonical = [[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *root = [[_workspaceRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![canonical isEqualToString:root] && ![canonical hasPrefix:[root stringByAppendingString:@"/"]])
        return [self modelRefusal:@"DEBUGGER_WORKSPACE_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Breakpoint path escapes the active workspace."];

    NSString *key = [self breakpointKeyForPath:relativePath line:line];
    [_condition lock];
    NSString *number = [[_breakpointNumbersByKey objectForKey:key] retain];
    NSString *currentSession=[[[_activeRecord objectForKey:@"debugger_identifier"] retain] autorelease];
    NSString *current=[[_state retain] autorelease];
    BOOL currentActive=(_gdbPID>0 && _readerRunning);
    [_condition unlock];

    BOOL deletedFromActiveSession = NO;
    /* Bind the breakpoint number and state to the same observed session. */
    if ([number length] > 0 && currentActive && ![current isEqualToString:@"STOPPED"]) {
        [number release];
        return [self notStoppedRefusalForOperation:@"debug_remove_breakpoint" state:current session:currentSession];
    }
    NSArray *retainedRows = [PCDebuggerHistoryStore breakpointsForWorkspaceRoot:_workspaceRoot];
    BOOL retainedBefore;
    if (retainedRows==nil) { [number release]; return [self hostFaultUnknown:@"DEBUGGER_BREAKPOINT_STORE_FAILED" invariant:@"DEBUGGER_BREAKPOINT_STORE_DURABLE" facts:nil message:@"The retained breakpoint list is unavailable."]; }
    retainedBefore = PCDBGRetainedBreakpointExists(retainedRows, relativePath, line);
    if ([number length] > 0 && currentActive && [current isEqualToString:@"STOPPED"]) {
        NSDictionary *deleteResult = [self sendMICommand:[NSString stringWithFormat:@"-break-delete %@", number]
                                            waitForStop:NO timeout:10.0 expectedSession:currentSession requireStopped:YES];
        if (![[deleteResult objectForKey:@"ok"] boolValue]) {
            [number release];
            return deleteResult;
        }
        deletedFromActiveSession = YES;
    }
    [number release];

    NSError *storeError = nil;
    if (![PCDebuggerHistoryStore updateBreakpointForWorkspaceRoot:_workspaceRoot relativePath:relativePath line:line enabled:NO toggle:NO existed:&retainedBefore writtenRow:NULL error:&storeError]) {
        NSDictionary *restoreResult = nil;
        if (deletedFromActiveSession)
            restoreResult = [self insertActiveBreakpointAtWorkspaceRelativePath:relativePath line:line expectedSession:currentSession requireStopped:YES];
        NSMutableDictionary *failure = [NSMutableDictionary dictionaryWithDictionary:
            [self hostFaultUnknown:@"DEBUGGER_BREAKPOINT_STORE_FAILED" invariant:@"DEBUGGER_BREAKPOINT_STORE_DURABLE"
                      facts:[NSDictionary dictionaryWithObjectsAndKeys:relativePath, @"path",
                                [NSNumber numberWithUnsignedInt:line], @"line", @"REMOVE", @"stage", nil]
                    message:(storeError != nil ? [storeError localizedDescription] : @"Pantheon Code could not update the retained breakpoints.")]];
        if (restoreResult != nil)
            [failure setObject:[NSNumber numberWithBool:[[restoreResult objectForKey:@"ok"] boolValue]]
                        forKey:@"active_breakpoint_restored"];
        return failure;
    }

    [_condition lock];
    if ((currentSession==nil && [_activeRecord objectForKey:@"debugger_identifier"]==nil) ||
        [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:currentSession])
        [_breakpointNumbersByKey removeObjectForKey:key];
    [_condition unlock];
    /* Rev5 closure S5 (W1-19-007): say whether anything was actually removed. */
    BOOL removedSomething = (retainedBefore || deletedFromActiveSession);
    NSDictionary *success = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        @"debug_remove_breakpoint", @"action",
        relativePath, @"path",
        [NSNumber numberWithUnsignedInt:line], @"line",
        [NSNumber numberWithBool:removedSomething], @"removed",
        (removedSomething ? @"Breakpoint removed." :
            @"No breakpoint was set at that path and line; nothing changed."), @"message", nil];
    [self publishUpdate];
    return success;
}

- (BOOL)applyStoredBreakpointsToSession:(NSString *)session
{
    [_condition lock];
    BOOL eligible = [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session] &&
        ([_state isEqualToString:@"CONNECTED"] || [_state isEqualToString:@"STOPPED"]);
    [_condition unlock];
    if (!eligible) return YES; /* the existing exact-session command reports a rotated or lost session */
    NSArray *breakpoints = [self storedBreakpoints];
    if (breakpoints==nil) return NO;
    NSMutableArray *failures = [NSMutableArray array];
    NSEnumerator *enumerator = [breakpoints objectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        NSString *path = [record objectForKey:@"path"];
        unsigned int line = [[record objectForKey:@"line"] unsignedIntValue];
        if ([path length] == 0 || line == 0) continue;
        NSDictionary *result = [self insertActiveBreakpointAtWorkspaceRelativePath:path line:line expectedSession:session requireStopped:NO];
        if (![[result objectForKey:@"ok"] boolValue]) {
            NSMutableDictionary *failure = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                path, @"path", [NSNumber numberWithUnsignedInt:line], @"line", nil];
            if ([result objectForKey:@"code"] != nil)
                [failure setObject:[result objectForKey:@"code"] forKey:@"code"];
            if ([result objectForKey:@"error"] != nil)
                [failure setObject:[result objectForKey:@"error"] forKey:@"error"];
            [failures addObject:failure];
        }
    }
    [_condition lock];
    if ([[_activeRecord objectForKey:@"debugger_identifier"] isEqual:session]) {
        if ([failures count] > 0)
            [_activeRecord setObject:failures forKey:@"breakpoint_application_failures"];
        else
            [_activeRecord removeObjectForKey:@"breakpoint_application_failures"];
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    }
    [_condition unlock];
    return YES;
}

- (NSDictionary *)currentSourceLocation
{
    NSDictionary *stop = [[self debuggerStatus] objectForKey:@"last_stop_record"];
    NSDictionary *payload = [stop objectForKey:@"payload"];
    NSDictionary *frame = [payload objectForKey:@"frame"];
    if (![frame isKindOfClass:[NSDictionary class]]) return nil;
    NSString *path = [frame objectForKey:@"fullname"];
    if ([path length] == 0) path = [frame objectForKey:@"file"];
    unsigned int line = [[frame objectForKey:@"line"] unsignedIntValue];
    if ([path length] == 0 || line == 0) return nil;
    NSString *standardRoot = [_workspaceRoot stringByStandardizingPath];
    NSString *standardPath = [path stringByStandardizingPath];
    NSString *relative = standardPath;
    NSString *prefix = [standardRoot stringByAppendingString:@"/"];
    if ([standardPath hasPrefix:prefix]) relative = [standardPath substringFromIndex:[prefix length]];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        relative, @"path", [NSNumber numberWithUnsignedInt:line], @"line",
        ([frame objectForKey:@"func"] != nil ? [frame objectForKey:@"func"] : @""), @"function", nil];
}

- (NSDictionary *)continueExecution
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_continue" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:@"-exec-continue" waitForStop:YES timeout:30.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_continue" forKey:@"action"];
    return result;
}

- (NSDictionary *)stepExecutionWithKind:(NSString *)kind
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_step" state:observedState session:observedSession];
    if (![kind isKindOfClass:[NSString class]] || [kind length] == 0)
        return [self modelRefusal:@"DEBUGGER_INVALID_STEP_KIND" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_step requires kind 'into', 'over', or 'finish'."];
    NSString *normal = [kind lowercaseString];
    NSString *command = nil;
    if ([normal isEqualToString:@"into"] || [normal isEqualToString:@"step"]) command = @"-exec-step";
    else if ([normal isEqualToString:@"over"] || [normal isEqualToString:@"next"]) command = @"-exec-next";
    else if ([normal isEqualToString:@"finish"] || [normal isEqualToString:@"out"]) command = @"-exec-finish";
    else return [self modelRefusal:@"DEBUGGER_INVALID_STEP_KIND" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                               message:@"debug_step kind must be 'into', 'over', or 'finish'."];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:command waitForStop:YES timeout:20.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_step" forKey:@"action"];
    [result setObject:normal forKey:@"kind"];
    return result;
}


- (NSDictionary *)threads
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_threads" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:@"-thread-list-ids" waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_threads" forKey:@"action"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *payload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        id threadContainer=[payload objectForKey:@"thread-ids"];
        id countValue=[payload objectForKey:@"number-of-threads"];
        unsigned long long count=0ULL; BOOL countValid=NO;
        if ([countValue isKindOfClass:[NSString class]] && [countValue length]>0U) {
            const char *text=[countValue UTF8String], *cursor=text; char *end=NULL;
            if (text!=NULL && strlen(text)==[countValue lengthOfBytesUsingEncoding:NSUTF8StringEncoding]) {
                while (*cursor>='0' && *cursor<='9') cursor++;
                if (*cursor=='\0') { errno=0; count=strtoull(text,&end,10); countValid=(errno!=ERANGE && end==cursor); }
            }
        }
        if (countValid) [result setObject:countValue forKey:@"thread_count"];
        else PCDBGMarkObservationUnavailable(result,@"thread_count");
        id ids=([threadContainer isKindOfClass:[NSDictionary class]] ? [threadContainer objectForKey:@"thread-id"] : nil);
        NSArray *threads=nil;
        if ([ids isKindOfClass:[NSString class]] && [ids length]>0U) threads=[NSArray arrayWithObject:ids];
        else if ([ids isKindOfClass:[NSArray class]]) {
            BOOL typed=YES; for (id item in ids) if (![item isKindOfClass:[NSString class]] || [item length]==0U) { typed=NO; break; }
            if (typed) threads=ids;
        } else if (ids==nil && [threadContainer isKindOfClass:[NSDictionary class]] && countValid && count==0ULL)
            threads=[NSArray array];
        if (threads!=nil) {
            [result setObject:threads forKey:@"threads"];
            if (countValid && count!=(unsigned long long)[threads count]) PCDBGMarkObservationUnavailable(result,@"threads");
        } else PCDBGMarkObservationUnavailable(result,@"threads");
    }
    return result;
}

- (NSDictionary *)stackFrames
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_stack" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:@"-stack-list-frames" waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_stack" forKey:@"action"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *payload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        id rawFrames = [payload objectForKey:@"stack"];
        NSMutableArray *frames = [NSMutableArray array];
        if ([rawFrames isKindOfClass:[NSArray class]]) {
            NSEnumerator *enumerator = [rawFrames objectEnumerator];
            id item = nil;
            while ((item = [enumerator nextObject]) != nil) {
                id frame = ([item isKindOfClass:[NSDictionary class]]
                    ? [item objectForKey:@"frame"] : nil);
                if (frame != nil) [frames addObject:frame];
                else if (item != nil) [frames addObject:item];
            }
        }
        if ([rawFrames isKindOfClass:[NSArray class]]) [result setObject:frames forKey:@"frames"];
        else PCDBGMarkObservationUnavailable(result,@"frames");
    }
    return result;
}

- (NSDictionary *)selectFrame:(unsigned int)frame
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_select_frame" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:[NSString stringWithFormat:@"-stack-select-frame %u", frame]
                waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_select_frame" forKey:@"action"];
    [result setObject:[NSNumber numberWithUnsignedInt:frame] forKey:@"frame"];
    return result;
}

- (NSDictionary *)locals
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_read_locals" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:@"-stack-list-locals 1" waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_read_locals" forKey:@"action"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *payload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        id locals = [payload objectForKey:@"locals"];
        if ([locals isKindOfClass:[NSArray class]]) [result setObject:locals forKey:@"locals"];
        else PCDBGMarkObservationUnavailable(result,@"locals");
    }
    return result;
}

- (NSDictionary *)arguments
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_read_arguments" state:observedState session:observedSession];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:@"-stack-list-arguments 1" waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_read_arguments" forKey:@"action"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *payload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        id rawFrames = [payload objectForKey:@"stack-args"];
        NSMutableArray *arguments = [NSMutableArray array];
        if ([rawFrames isKindOfClass:[NSArray class]]) {
            NSEnumerator *enumerator = [rawFrames objectEnumerator];
            id item = nil;
            while ((item = [enumerator nextObject]) != nil) {
                id frame = ([item isKindOfClass:[NSDictionary class]]
                    ? [item objectForKey:@"frame"] : nil);
                if (frame != nil) [arguments addObject:frame];
                else if (item != nil) [arguments addObject:item];
            }
        }
        if ([rawFrames isKindOfClass:[NSArray class]]) [result setObject:arguments forKey:@"arguments"];
        else PCDBGMarkObservationUnavailable(result,@"arguments");
    }
    return result;
}

- (NSDictionary *)readMemoryAtExpression:(NSString *)expression byteCount:(unsigned int)byteCount
{
    NSString *observedSession=nil;
    NSString *observedState = [self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_read_memory" state:observedState session:observedSession];
    if ([expression length] == 0)
        return [self modelRefusal:@"DEBUGGER_INVALID_MEMORY_EXPRESSION" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_read_memory requires an address expression."];
    if (!PCDebuggerIsSafeMemoryAddressExpression(expression))
        return [self modelRefusal:@"DEBUGGER_UNSAFE_MEMORY_EXPRESSION" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_read_memory accepts only a hexadecimal address, symbol/pointer variable, &symbol, or debugger register; side-effecting GDB expressions are forbidden."];
    if (byteCount == 0 || byteCount > 256U)
        return [self modelRefusal:@"DEBUGGER_INVALID_MEMORY_LENGTH" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"debug_read_memory byte_count must be between 1 and 256."];
    NSString *command = [NSString stringWithFormat:@"-data-read-memory %@ x 1 1 %u",
        [self quotedMIArgument:expression], byteCount];
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:
        [self sendMICommand:command waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES]];
    [result setObject:@"debug_read_memory" forKey:@"action"];
    [result setObject:expression forKey:@"address_expression"];
    [result setObject:[NSNumber numberWithUnsignedInt:byteCount] forKey:@"byte_count"];
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *payload = [[result objectForKey:@"mi_result"] objectForKey:@"payload"];
        id memory = [payload objectForKey:@"memory"];
        if ([memory isKindOfClass:[NSArray class]]) [result setObject:memory forKey:@"memory"];
        else PCDBGMarkObservationUnavailable(result,@"memory");
        id address = [payload objectForKey:@"addr"];
        if ([address isKindOfClass:[NSString class]] && [address length]>0U) [result setObject:address forKey:@"resolved_address"];
        else PCDBGMarkObservationUnavailable(result,@"resolved_address");
    }
    return result;
}

- (NSDictionary *)detach
{
    NSString *observedSession=nil;
    NSString *observedState=[self stateCapturingSession:&observedSession];
    if (![observedState isEqualToString:@"STOPPED"]) return [self notStoppedRefusalForOperation:@"debug_detach" state:observedState session:observedSession];
    NSDictionary *result=[self sendMICommand:@"-target-detach" waitForStop:NO timeout:10.0 expectedSession:observedSession requireStopped:YES];
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:result];
    [payload setObject:@"debug_detach" forKey:@"action"];
    if (![[result objectForKey:@"ok"] boolValue]) return payload;
    [payload setObject:[NSNumber numberWithBool:YES] forKey:@"target_detached"];
    NSMutableArray *detachRecords=[NSMutableArray array];
    [_condition lock];
    BOOL same=[[_activeRecord objectForKey:@"debugger_identifier"] isEqual:observedSession];
    if (same) {
        [self setStateLocked:@"CONNECTED"];
        [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"detached"];
        [_activeRecord setObject:[NSDate date] forKey:@"detached_at"];
        [self persistActiveRecordLocked];
        if ([[_activeRecord objectForKey:@"debugger_history_persisted"] boolValue]) [detachRecords addObject:observedSession];
        id scenario=[_activeRecord objectForKey:@"scenario_identifier"];
        if ([[_activeRecord objectForKey:@"runtime_scenario_persisted"] boolValue] && [scenario isKindOfClass:[NSString class]] && [scenario length]>0U)
            [detachRecords addObject:scenario];
    }
    [_condition unlock];
    NSDictionary *termination=(same ? [self terminateDebuggerForSession:observedSession attempted:NULL] : nil);
    if (termination!=nil) {
        NSDictionary *retention=[termination objectForKey:@"evidence_retention_status"];
        if ([retention isKindOfClass:[NSDictionary class]]) { [payload addEntriesFromDictionary:retention]; [payload setObject:retention forKey:@"evidence_retention_status"]; }
        [payload setObject:([termination objectForKey:@"state"] ?: @"DISCONNECTED") forKey:@"state"];
        for (NSString *key in [NSArray arrayWithObjects:@"gdb_wait_status_lost",@"gdb_exit_status",@"gdb_signal",@"termination_failed",@"process_tree_complete",nil]) {
            id value=[termination objectForKey:key]; if (value!=nil) [payload setObject:value forKey:key];
        }
        if (![[termination objectForKey:@"shutdown_complete"] boolValue]) {
            [payload setObject:[NSNumber numberWithBool:NO] forKey:@"shutdown_complete"];
            [payload removeObjectForKey:@"ok"]; [payload removeObjectForKey:@"error"];
            NSString *message=@"Debugger target detached, but the GDB session did not finish shutting down within the bounded cleanup interval.";
            NSDictionary *refusal=([detachRecords count]>0U
                ? PCRefusalDeclared(@"DEBUGGER",@"DEBUGGER_DETACH_CLEANUP_TIMEOUT",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,detachRecords,message)
                : PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_DETACH_CLEANUP_TIMEOUT",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message));
            return PCRefusalWithExtras(refusal,payload);
        }
    } else {
        [payload setObject:[NSNumber numberWithBool:NO] forKey:@"shutdown_complete"];
        [payload removeObjectForKey:@"ok"]; [payload removeObjectForKey:@"error"];
        NSDictionary *refusal=PCRefusalRolledBack(@"DEBUGGER",@"DEBUGGER_SESSION_LOST",PC_PROV_ENVIRONMENT,
            PC_DISP_SCIENTIFIC,nil,nil,nil,nil,@"Target detached, but cleanup of the original debugger session could not be confirmed.");
        return PCRefusalWithExtras(PCRefusalAddingKnownEffects(refusal,detachRecords,NO),payload);
    }
    [payload setObject:[NSNumber numberWithBool:YES] forKey:@"shutdown_complete"];
    return payload;
}


- (NSDictionary *)terminateDebugger
{ return [self terminateDebuggerForSession:nil attempted:NULL]; }

- (NSDictionary *)terminateDebuggerForSession:(NSString *)expectedSession attempted:(BOOL *)attempted
{
    BOOL groupRetired=NO;
    if (attempted!=NULL) *attempted=NO;
    [_condition lock];
    if (expectedSession!=nil && ![[_activeRecord objectForKey:@"debugger_identifier"] isEqual:expectedSession]) {
        [_condition unlock]; return nil;
    }
    NSString *ownedSession=[[[_activeRecord objectForKey:@"debugger_identifier"] copy] autorelease];
    int ownedPID=_gdbPID;
    int group = _gdbProcessGroup;
    if (_gdbPID <= 0 && group <= 1) {
        NSDictionary *retention=[self evidenceRetentionStatusLocked];
        BOOL settled=([[_activeRecord objectForKey:@"shutdown_complete"] boolValue] &&
            ![[_activeRecord objectForKey:@"gdb_wait_status_lost"] boolValue] && [[_activeRecord objectForKey:@"process_tree_complete"] boolValue]);
        NSString *state=[[_state copy] autorelease];
        NSDictionary *finalRecord=[[_activeRecord copy] autorelease];
        [_condition unlock];
        NSMutableDictionary *alreadyDisconnected=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok", @"debug_terminate", @"action",
            (state ?: @"DISCONNECTED"), @"state",[NSNumber numberWithBool:settled],@"shutdown_complete",nil];
        for (NSString *key in [NSArray arrayWithObjects:@"gdb_wait_status_lost",@"gdb_exit_status",@"gdb_signal",@"termination_failed",@"process_tree_complete",nil]) {
            id value=[finalRecord objectForKey:key]; if (value!=nil) [alreadyDisconnected setObject:value forKey:key];
        }
        [alreadyDisconnected addEntriesFromDictionary:retention];
        [alreadyDisconnected setObject:retention forKey:@"evidence_retention_status"];
        return alreadyDisconnected;
    }
    _expectedShutdown = YES;
    _readerShouldStop = NO;
    /* No launched inferior PID is inferred from process names or ancestry. */
    BOOL detachedInferior = (_activeRecord != nil && [[_activeRecord objectForKey:@"detached"] boolValue]);
    int gdbPIDOnly = (detachedInferior ? _gdbPID : -1);
    if (_activeRecord != nil) {
        [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"termination_requested"];
        if (attempted!=NULL) *attempted=YES;
        [self persistActiveRecordLocked];   /* G5C16-BEST-EFFORT: F37-09 */
    }
    NSDictionary *ownedRetention=[[[self evidenceRetentionStatusLocked] copy] autorelease];
    /* Signal the admitted session while its identity is still protected. */
    int signalError=0;
    if (gdbPIDOnly>1) { if (kill((pid_t)gdbPIDOnly,SIGTERM)<0 && errno!=ESRCH) signalError=errno; }
    else if (group>1) {
        if (kill((pid_t)-group,SIGTERM)<0) {
            if (errno==ESRCH) {
                groupRetired=YES;
                if (_gdbProcessGroup==group) _gdbProcessGroup=-1;
            } else signalError=errno;
        }
    }
    [_condition unlock];
    [NSThread sleepForTimeInterval:0.20];
    [_condition lock];
    BOOL same=((ownedSession==nil && [_activeRecord objectForKey:@"debugger_identifier"]==nil) ||
               [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:ownedSession]);
    if (same && gdbPIDOnly>1 && ownedPID>0 && _gdbPID==ownedPID && kill((pid_t)gdbPIDOnly,0)==0) {
        if (kill((pid_t)gdbPIDOnly,SIGKILL)<0 && errno!=ESRCH) signalError=errno;
    } else if (same && gdbPIDOnly<=1 && group>1 && !groupRetired && _gdbProcessGroup==group) {
        if (kill((pid_t)-group,0)==0) {
            if (kill((pid_t)-group,SIGKILL)<0) {
                if (errno==ESRCH) { groupRetired=YES; if (_gdbProcessGroup==group) _gdbProcessGroup=-1; }
                else signalError=errno;
            }
        } else if (errno==ESRCH) { groupRetired=YES; _gdbProcessGroup=-1; }
    }
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:3.0];
    while (same && _gdbPID==ownedPID && (_gdbPID>0 || _readerRunning) && [deadline timeIntervalSinceNow]>0.0) {
        [_condition waitUntilDate:deadline];
        same=((ownedSession==nil && [_activeRecord objectForKey:@"debugger_identifier"]==nil) ||
              [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:ownedSession]);
    }
    /* A reaped leader may leave the exact group alive. Keep its existing
     * owner until escalation has actually removed it. */
    while (same && !groupRetired && group>1 && _gdbProcessGroup==group && !_readerRunning && [deadline timeIntervalSinceNow]>0.0) {
        errno=0;
        if (kill((pid_t)-group,0)<0 && errno==ESRCH) {
            _gdbProcessGroup=-1;
            break;
        }
        [_condition waitUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        same=((ownedSession==nil && [_activeRecord objectForKey:@"debugger_identifier"]==nil) ||
              [[_activeRecord objectForKey:@"debugger_identifier"] isEqual:ownedSession]);
    }
    BOOL shutdownComplete=(same && [[_activeRecord objectForKey:@"shutdown_complete"] boolValue] &&
        ![[_activeRecord objectForKey:@"gdb_wait_status_lost"] boolValue] && [[_activeRecord objectForKey:@"process_tree_complete"] boolValue]);
    BOOL terminationFailed=(signalError!=0 || (same && _gdbPID==ownedPID && _readerRunning && !shutdownComplete));
    if (same && terminationFailed && _activeRecord!=nil) {
        [_activeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"termination_failed"];
        [self persistActiveRecordLocked];
    }
    NSString *finalState=(same ? [[_state copy] autorelease] : @"termination_requested");
    NSDictionary *retention=(same ? [self evidenceRetentionStatusLocked] : ownedRetention);
    NSDictionary *settlement=(same ? [[_activeRecord copy] autorelease] : nil);
    [_condition unlock];
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok", @"debug_terminate", @"action",
        (shutdownComplete ? finalState : @"termination_requested"), @"state",
        [NSNumber numberWithBool:shutdownComplete], @"shutdown_complete", nil];
    [result addEntriesFromDictionary:retention];
    [result setObject:retention forKey:@"evidence_retention_status"];
    if (terminationFailed) [result setObject:[NSNumber numberWithBool:YES] forKey:@"termination_failed"];
    for (NSString *key in [NSArray arrayWithObjects:@"gdb_wait_status_lost",@"gdb_exit_status",@"gdb_signal",@"termination_failed",@"process_tree_complete",nil]) {
        id value=[settlement objectForKey:key]; if (value!=nil) [result setObject:value forKey:key];
    }
    if (same && [[settlement objectForKey:@"mode"] isEqual:@"launch"] && !shutdownComplete)
        [result setObject:@"Inferior PID settlement is unavailable without an exact owned identity." forKey:@"message"];
    return result;
}

- (void)publishUpdate
{
    if ([NSThread isMainThread]) [self publishUpdateOnMainThread:nil];
    else [self performSelectorOnMainThread:@selector(publishUpdateOnMainThread:)
                                withObject:nil waitUntilDone:NO];
}

- (void)publishUpdateOnMainThread:(id)unused
{
    [[NSNotificationCenter defaultCenter]
        postNotificationName:PCDebuggerManagerDidUpdateNotification object:self];
}

- (void)dealloc
{
    [self terminateDebugger];
    [_workspaceRoot release];
    [_condition release];
    [_descriptorLock release];
    [_state release];
    [_activeRecord release];
    [_inferiorBuffer release];
    [_commandResults release];
    [_lastStopRecord release];
    [_unclassifiedRecords release];
    [_stdoutBuffer release];
    [_stderrBuffer release];
    [_breakpointNumbersByKey release];
    [_supervisionStartTaskIdentifier release];
    [super dealloc];
}

@end
