#include "../Workspace/PCTextStreamCore.h"
#import "PCBuildManager.h"
#import "../BinaryLab/PCBoundedFileRead.h"
#import "../BinaryLab/PCBundleExecutableName.h"   /* Rev5 W1-12-001 */
#import "PCBuildOperation.h"
#import "PCBuildDiagnosticParser.h"
#import "PCBuildHistoryStore.h"
#include "../Stage16/PCIdentity.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"
#import "../Project/PCBuildSystemDiscovery.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

@interface PCProcessLauncher (PCBuildCustody)
- (int)ownedProcessGroupState;
@end


/* Rejoin only the same admitted history and BuildLogs directories. */
static NSString *PCBuildRejoinAdmittedLogs(NSString *workspace, NSString *incarnation,
    const struct stat *historyStat, const struct stat *logsStat)
{
    NSMutableArray *roots=[NSMutableArray array];
    NSString *current=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspace error:NULL], *matched=nil;
    NSString *currentID=[PCWorkspaceIdentity incarnationIdentifierForWorkspaceRoot:workspace error:NULL];
    NSError *error=nil; NSEnumerator *enumerator; NSDictionary *choice; struct stat history, logs;
    if ([current length]>0U && [currentID isEqual:incarnation]) {
        NSString *directory=PCWorkspaceIdentityResolvedDirectory(current,@"BuildLogs",NO);
        if (directory!=nil && lstat([current fileSystemRepresentation],&history)==0 && S_ISDIR(history.st_mode) &&
            history.st_dev==historyStat->st_dev && history.st_ino==historyStat->st_ino &&
            lstat([directory fileSystemRepresentation],&logs)==0 && S_ISDIR(logs.st_mode) &&
            logs.st_dev==logsStat->st_dev && logs.st_ino==logsStat->st_ino) return directory;
    }
    enumerator=[[PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:workspace error:&error] objectEnumerator];
    while ((choice=[enumerator nextObject])!=nil) {
        NSString *root=[choice objectForKey:@"historyRoot"];
        if ([root isKindOfClass:[NSString class]] && ![roots containsObject:root]) {
            NSString *manifest=PCWorkspaceIdentityRegularChild(root,@"identity.plist",NO);
            NSData *bytes=(manifest!=nil ? PCBFRReadData(manifest,0ULL,0ULL,4ULL*1024ULL*1024ULL,NO,NULL,NULL,NULL) : nil);
            id identity=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            if ([identity isKindOfClass:[NSDictionary class]] && [[identity objectForKey:@"incarnationIdentifier"] isEqual:incarnation]) [roots addObject:root];
        }
    }
    if (error!=nil) return nil;
    enumerator=[roots objectEnumerator];
    while ((current=[enumerator nextObject])!=nil) {
        NSString *directory=PCWorkspaceIdentityResolvedDirectory(current,@"BuildLogs",NO);
        if (directory==nil || lstat([current fileSystemRepresentation],&history)!=0 || !S_ISDIR(history.st_mode) ||
            history.st_dev!=historyStat->st_dev || history.st_ino!=historyStat->st_ino ||
            lstat([directory fileSystemRepresentation],&logs)!=0 || !S_ISDIR(logs.st_mode) || logs.st_dev!=logsStat->st_dev || logs.st_ino!=logsStat->st_ino) continue;
        if (matched!=nil) return nil;
        matched=directory;
    }
    return matched;
}

static BOOL PCBuildRejoinedLogLeaf(NSString *directory, NSString *leaf, unsigned long long expected)
{
    struct stat st;
    NSString *path=PCWorkspaceIdentityRegularChild(directory,leaf,NO);
    return (path!=nil && lstat([path fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode) &&
        st.st_size>=0 && (unsigned long long)st.st_size==expected);
}

/* Append a bounded, complete-line excerpt; the retained log is not truncated. */
static BOOL PCBuildAppendDiagnosticExcerpt(NSString *path, NSMutableData *output, NSUInteger maximum,
                                           unsigned long long *fileSize, BOOL *partial)
{
    unsigned long long size=0ULL, offset=0ULL;
    NSUInteger initial=[output length];
    NSData *probe=PCBFRReadData(path,0ULL,0ULL,1ULL,YES,&size,NULL,NULL);
    if (probe==nil) return NO;
    if (fileSize!=NULL) *fileSize=size;
    while (offset<size && [output length]<maximum) {
        unsigned long long count=size-offset, observed=0ULL;
        NSUInteger available=maximum-[output length];
        if (count>16ULL*1024ULL) count=16ULL*1024ULL;
        if (count>available) count=available;
        NSData *chunk=PCBFRReadData(path,offset,count,count,NO,&observed,NULL,NULL);
        if (chunk==nil || observed!=size) return NO;
        [output appendData:chunk]; offset+=count;
    }
    if (offset<size) {
        const unsigned char *bytes=[output bytes]; NSUInteger end=[output length];
        if (partial!=NULL) *partial=YES;
        while (end>initial && bytes[end-1]!='\n') end--;
        [output setLength:end];
    }
    return YES;
}

static NSData *PCBuildReadBoundRegularFile(NSString *path)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        return nil;
    }
    targetBytes = (unsigned long long)opened.st_size;
    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead += (unsigned long long)count; continue; }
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

static NSData *PCBuildReadBoundTailSnapshot(NSString *path, NSUInteger maximumBytes, BOOL *truncated)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long length, start, readStart, targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (truncated != NULL) *truncated = NO;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U || maximumBytes == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }
    length = (unsigned long long)opened.st_size;
    start = (length > (unsigned long long)maximumBytes ? length - (unsigned long long)maximumBytes : 0ULL);
    readStart=(start>3ULL ? start-3ULL : 0ULL);
    targetBytes = length - readStart;
    if (targetBytes > (unsigned long long)NSUIntegerMax || lseek(descriptor, (off_t)readStart, SEEK_SET) < 0) {
        (void)close(descriptor);
        return nil;
    }
    if (truncated != NULL) *truncated = (start > 0ULL);
    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead += (unsigned long long)count; continue; }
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
    NSUInteger cut=pc_ts_utf8_safe_tail_start([data bytes],[data length],(size_t)(start-readStart));
    return [data subdataWithRange:NSMakeRange(cut,[data length]-cut)];
}

static NSDictionary *PCBuildReadBoundDictionaryPropertyList(NSString *path)
{
    NSData *data = PCBuildReadBoundRegularFile(path);
    if (data == nil) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

NSString *PCBuildManagerDidFinishBuildNotification =
    @"PCBuildManagerDidFinishBuildNotification";

@interface PCBuildSystemDiscovery (PCBuildDefaultProduct)
+ (NSArray *)applicationTargetNamesAtXcodeProjectPath:(NSString *)projectPath;
+ (NSString *)defaultApplicationProductForTarget:(NSString *)target atXcodeProjectPath:(NSString *)projectPath;
@end

@interface PCBuildManager (Private)
- (NSString *)xcodebuildPath;
- (NSString *)retainedLogPathForProjectPath:(NSString *)projectPath
                             buildIdentifier:(NSString *)buildIdentifier;
- (NSString *)stringFromData:(NSData *)data;
- (void)setLastBuildResultInternal:(NSDictionary *)result;
- (NSArray *)builtTargetNamesFromLog:(NSString *)log;
- (NSString *)buildInvocationErrorFromLog:(NSString *)log;
- (NSArray *)architecturesFromLog:(NSString *)log;
- (NSDictionary *)outputArtifactEvidenceAtProjectPath:(NSString *)projectPath
                                      requestedTarget:(NSString *)requestedTarget
                                     builtTargetNames:(NSArray *)builtTargetNames
                                        configuration:(NSString *)configuration
                                            startedAt:(NSDate *)startedAt;
- (NSString *)sha256ForFileAtPath:(NSString *)path;
- (NSDictionary *)admittedRunBuildProjectAtPath:(NSString *)projectPath target:(NSString *)target
                                  configuration:(NSString *)configuration action:(NSString *)action testCallContext:(NSDictionary *)context workspaceRoot:(NSString *)workspaceRoot;
@end

/* Rev6 V1 (P4-08, W2-P10-4): one xcodebuild per project directory in the whole process.  The main window and every agent run own
 * separate PCBuildManager objects (each with its own launcher and Stop), so nothing stopped a UI Build and an agent build_project /
 * run_tests from running two xcodebuilds in the same project directory at once: each clobbers the other's build folder, and the
 * build record and product identity of one can describe the other's output.  The COMMAND_RUNNER_BUSY row (A3) already promises one
 * build at a time; this is its admission for builds.  The set holds the canonical project directory while a build of it runs. */
static NSMutableSet *PCBuildActiveProjectDirectories = nil;
static NSMutableDictionary *PCBuildActiveIdentifiers = nil;
@interface PCBuildManager (PCBuildCustody)
- (void)clearSettledLauncher:(PCProcessLauncher *)launcher;
@end

static NSMutableDictionary *PCBuildMaterialLaunchers = nil;
/* Actual queued operation owners; no independent operation count. */
static NSMutableArray *PCBuildQueuedOperations = nil;
/* Exact unresolved owner results, not an independent operation counter. */

/* Called under the class lock. A residual-only result can settle when the
 * exact original group is observed empty; other uncertainty stays retained. */
static void PCBuildRefreshMaterialLaunchers(void)
{
    NSArray *keys=[PCBuildMaterialLaunchers allKeys];
    for (NSString *key in keys) {
        NSDictionary *held=[[[PCBuildMaterialLaunchers objectForKey:key] retain] autorelease];
        NSDictionary *record=[held objectForKey:@"record"];
        PCProcessLauncher *launcher=[held objectForKey:@"launcher"];
        BOOL observed=[[held objectForKey:@"closure_observed"] boolValue];
        if (observed || ([[record objectForKey:@"wait_status_lost"] isKindOfClass:[NSNumber class]] &&
            [[record objectForKey:@"termination_failed"] isKindOfClass:[NSNumber class]] &&
            [[record objectForKey:@"pipes_abandoned_after_leader_exit"] isKindOfClass:[NSNumber class]] &&
            [[record objectForKey:@"build_history_persisted"] boolValue] &&
            [[record objectForKey:@"launched"] boolValue] && [[record objectForKey:@"process_group_residual"] boolValue] &&
            [[record objectForKey:@"stdout_log_complete"] boolValue] && [[record objectForKey:@"stderr_log_complete"] boolValue] &&
            [[record objectForKey:@"combined_log_complete"] boolValue] &&
            ![[record objectForKey:@"wait_status_lost"] boolValue] && ![[record objectForKey:@"termination_failed"] boolValue] &&
            ![[record objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue] && [launcher ownedProcessGroupState]==0)) {
            NSString *identifier=[record objectForKey:@"build_identifier"], *root=[record objectForKey:@"workspace_root"], *project=[record objectForKey:@"project_path"];
            id recorded=[record objectForKey:@"recorded_at"];
            NSMutableDictionary *pending, *closed;
            PCBuildHistoryStore *store;
            NSString *beforeState, *closedState;
            if (!observed) {
                pending=[NSMutableDictionary dictionaryWithDictionary:held];
                [pending setObject:[NSNumber numberWithBool:YES] forKey:@"closure_observed"];
                [PCBuildMaterialLaunchers setObject:pending forKey:key];
            }
            if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U || ![root isKindOfClass:[NSString class]] || [root length]==0U ||
                ![project isKindOfClass:[NSString class]] || [project length]==0U || ![recorded isKindOfClass:[NSDate class]]) continue;
            closed=[NSMutableDictionary dictionaryWithDictionary:record];
            [closed setObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",root,@"workspace_root",project,@"project_path",recorded,@"recorded_at",[NSNumber numberWithBool:YES],@"group_empty",nil] forKey:@"custody_closure"];
            store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:root] autorelease];
            beforeState=[store publicationStateForRecord:record]; closedState=[store publicationStateForRecord:closed];
            if (![beforeState isEqual:@"VISIBLE_MATCH_UNCONFIRMED"] && ![closedState isEqual:@"VISIBLE_MATCH_UNCONFIRMED"]) continue;
            if (![store recordBuildResult:closed error:NULL] || ![[store publicationStateForRecord:closed] isEqual:@"VISIBLE_MATCH_UNCONFIRMED"]) continue;
            [[held objectForKey:@"owner"] clearSettledLauncher:launcher];
            [PCBuildMaterialLaunchers removeObjectForKey:key];
            [PCBuildActiveProjectDirectories removeObject:key];
            [PCBuildActiveIdentifiers removeObjectForKey:key];
        }
    }
}

static NSString *PCBuildAdmissionKey(NSString *projectPath)
{
    if (![projectPath isKindOfClass:[NSString class]] || [projectPath length] == 0U) return nil;
    return [[[[projectPath stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath]
        stringByDeletingLastPathComponent];
}

@implementation PCBuildManager

- (BOOL)hasUnsettledBuildOperation
{
    BOOL found=NO;
    @synchronized([PCBuildManager class]) {
        PCBuildRefreshMaterialLaunchers();
        for (NSDictionary *held in [PCBuildMaterialLaunchers allValues])
            if ([held objectForKey:@"owner"]==self) { found=YES; break; }
        if (!found) @synchronized(self) { found=(_currentBuildIdentifier!=nil || _activeLauncher!=nil); }
    }
    return found;
}

/* The admission set is shared by toolbar and agent managers.  Match whole
 * path segments so a sibling workspace with a common prefix is excluded. */
+ (BOOL)hasAdmittedBuildInWorkspaceRoot:(NSString *)workspaceRoot
{
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length]==0U) return NO;
    NSString *root=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *childPrefix=([root isEqual:@"/"] ? root : [root stringByAppendingString:@"/"]);
    BOOL found=NO;
    @synchronized(self) {
        PCBuildRefreshMaterialLaunchers();
        for (NSString *projectDirectory in PCBuildActiveProjectDirectories)
            if ([projectDirectory isEqual:root] || [projectDirectory hasPrefix:childPrefix]) { found=YES; break; }
        if (!found) for (NSInteger i=(NSInteger)[PCBuildQueuedOperations count]-1; i>=0; --i) {
            PCBuildOperation *operation=[PCBuildQueuedOperations objectAtIndex:(NSUInteger)i];
            if ([operation isFinished]) { [PCBuildQueuedOperations removeObjectAtIndex:(NSUInteger)i]; continue; }
            NSString *projectDirectory=PCBuildAdmissionKey([operation projectPath]);
            if ([projectDirectory isEqual:root] || [projectDirectory hasPrefix:childPrefix]) { found=YES; break; }
        }
    }
    return found;
}

  + (NSArray *)admittedBuildIdentifiersInWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *root=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=([root isEqual:@"/"] ? root : [root stringByAppendingString:@"/"]);
    NSMutableArray *identifiers=[NSMutableArray array];
    @synchronized(self) {
        PCBuildRefreshMaterialLaunchers();
        for (NSString *path in PCBuildActiveIdentifiers)
            if ([path isEqual:root] || [path hasPrefix:prefix]) [identifiers addObject:[PCBuildActiveIdentifiers objectForKey:path]];
    }
    return identifiers;
}

/* Reopen interrupted records without launching them again. */
+ (NSDictionary *)reconcileUnresolvedBuildsInWorkspaceRoot:(NSString *)workspaceRoot
{
    NSMutableArray *interrupted=[NSMutableArray array], *unreadable=[NSMutableArray array], *writeFailed=[NSMutableArray array];
    @synchronized(self) {
        NSString *failure=nil;
        NSArray *records=[PCBuildHistoryStore unresolvedReceiptsUnderWorkspaceRoot:workspaceRoot failure:&failure];
        NSArray *live=[self admittedBuildIdentifiersInWorkspaceRoot:workspaceRoot];
        if (records==nil && failure!=nil) [unreadable addObject:@"history"];
        for (NSDictionary *record in records) {
            NSString *identifier=[record objectForKey:@"build_identifier"];
            if ([live containsObject:identifier]) continue;
            if ([[record objectForKey:@"unreadable"] boolValue]) { [unreadable addObject:identifier?:@"unknown"]; continue; }
            /* A published result records the execution outcome even when
             * process custody remains unproved.  Keep that history intact. */
            if ([[record objectForKey:@"build_history_persisted"] isKindOfClass:[NSNumber class]] &&
                [[record objectForKey:@"build_history_persisted"] boolValue]) {
                [unreadable addObject:identifier?:@"unknown"]; continue;
            }
            /* A receipt owned by another process or a prior admission has no
             * proved death merely because this manager does not list it. */
            [unreadable addObject:identifier?:@"unknown"];
        }
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:interrupted,@"interrupted",unreadable,@"unreadable",writeFailed,@"write_failed",nil];
}

- (id)init
{
    self = [super init];
    if (self) {
        _queue = [[NSOperationQueue alloc] init];
        [_queue setMaxConcurrentOperationCount:1];
        _lastBuildResult = nil;
        _activeLauncher = nil;
        _cancelRequested = NO;
    }
    return self;
}


- (void)buildProjectAtPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration
                  delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context
{
    [self buildProjectAtPath:projectPath workspaceRoot:nil target:target configuration:configuration delegate:delegate completionContext:context];
}

- (void)buildProjectAtPath:(NSString *)projectPath workspaceRoot:(NSString *)workspaceRoot target:(NSString *)target configuration:(NSString *)configuration delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context
{
    PCBuildOperation *operation = [[[PCBuildOperation alloc]
        initWithProjectPath:projectPath
                     target:target
              configuration:configuration
                    manager:self
                   delegate:delegate completionContext:context] autorelease];
    [operation setWorkspaceRoot:workspaceRoot];

    @synchronized([PCBuildManager class]) {
        if (PCBuildQueuedOperations==nil) PCBuildQueuedOperations=[[NSMutableArray alloc] init];
        [PCBuildQueuedOperations addObject:operation];
    }
    @try { [_queue addOperation:operation]; [operation confirmEnqueue]; }
    @catch (NSException *exception) {
        @synchronized([PCBuildManager class]) { [PCBuildQueuedOperations removeObjectIdenticalTo:operation]; }
        [operation rejectEnqueue];
        @throw;
    }
}

- (NSString *)xcodebuildPath
{
    NSFileManager *fm = [NSFileManager defaultManager];

    if ([fm isExecutableFileAtPath:@"/usr/bin/xcodebuild"])
        return @"/usr/bin/xcodebuild";

    if ([fm isExecutableFileAtPath:@"/Developer/usr/bin/xcodebuild"])
        return @"/Developer/usr/bin/xcodebuild";

    return @"/usr/bin/xcodebuild";
}

- (NSString *)retainedLogPathForProjectPath:(NSString *)projectPath
                             buildIdentifier:(NSString *)buildIdentifier
{
    NSString *workspaceRoot = [projectPath stringByStandardizingPath];

    NSError *historyError = nil;

    NSString *directory =
        [PCWorkspaceIdentity
            ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot
                                         childName:@"BuildLogs"
                                    createIfMissing:YES
                                             error:&historyError];

    /* The BUILD record owns the log identity too. The same retained BUILD
     * identifier is bound to both the build result and its three log streams.
     * No fallback to another workspace or temporary store is permissible. */
    if ([directory length] == 0U ||
        ![buildIdentifier isKindOfClass:[NSString class]] ||
        !pc_id_valid([buildIdentifier UTF8String]) ||
        ![buildIdentifier hasPrefix:@"BUILD-"])
        return nil;
    return [directory stringByAppendingPathComponent:
        [NSString stringWithFormat:@"build-%@.log",buildIdentifier]];

}

- (NSString *)stringFromData:(NSData *)data
{
    if (data == nil)
        return @"";

    NSString *text = [[[NSString alloc]
        initWithData:data
            encoding:NSUTF8StringEncoding] autorelease];

    if (text == nil) {
        text = [[[NSString alloc]
            initWithData:data
                encoding:NSISOLatin1StringEncoding] autorelease];
    }

    return (text != nil ? text : @"<non-text build log>");
}


- (NSArray *)builtTargetNamesFromLog:(NSString *)log
{
    if ([log length] == 0) return [NSArray array];
    NSMutableArray *targets = [NSMutableArray array];
    NSArray *lines = [log componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]];
    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;
    while ((line = [enumerator nextObject]) != nil) {
        NSArray *prefixes = [NSArray arrayWithObjects:
            @"=== BUILDING NATIVE TARGET ",
            @"=== BUILDING AGGREGATE TARGET ", nil];
        NSEnumerator *prefixEnumerator = [prefixes objectEnumerator];
        NSString *prefix = nil;
        while ((prefix = [prefixEnumerator nextObject]) != nil) {
            if (![line hasPrefix:prefix]) continue;
            NSRange projectRange = [line rangeOfString:@" OF PROJECT " options:0
                range:NSMakeRange([prefix length], [line length] - [prefix length])];
            if (projectRange.location == NSNotFound) continue;
            NSString *name = [line substringWithRange:NSMakeRange(
                [prefix length], projectRange.location - [prefix length])];
            name = [name stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([name length] > 0 && ![targets containsObject:name])
                [targets addObject:name];
        }
    }
    return targets;
}

- (NSString *)buildInvocationErrorFromLog:(NSString *)log
{
    if ([log length] == 0) return nil;
    NSArray *lines = [log componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]];
    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;
    NSString *fallback = nil;
    while ((line = [enumerator nextObject]) != nil) {
        if ([line hasPrefix:@"Unknown target:"]) return line;
        if ([line rangeOfString:@"no valid targets in target list"
                         options:NSCaseInsensitiveSearch].location != NSNotFound)
            fallback = line;
    }
    return fallback;
}

/* LT (Haiku W1-17-016): "-arch ppc" is a prefix of "-arch ppc64"; an architecture is named only when its token ends there
 * (end of line, blank or quote), so a ppc64-only build is never reported as having built ppc. */
static BOOL PCBuildLogLineNamesArchitecture(NSString *line, NSString *arch)
{
    NSString *needle = [@"-arch " stringByAppendingString:arch];
    NSUInteger length = [line length], from = 0U;
    while (from < length) {
        NSRange hit = [line rangeOfString:needle options:0 range:NSMakeRange(from, length - from)];
        NSUInteger end;
        unichar next;
        if (hit.location == NSNotFound) return NO;
        end = hit.location + hit.length;
        if (end >= length) return YES;
        next = [line characterAtIndex:end];
        if (next == ' ' || next == '\t' || next == '\r' || next == '\n' || next == '"' || next == '\'') return YES;
        from = hit.location + 1U;
    }
    return NO;
}

- (NSArray *)architecturesFromLog:(NSString *)log
{
    if ([log length] == 0) return [NSArray array];
    NSArray *known = [NSArray arrayWithObjects:@"ppc", @"i386", @"ppc64", @"x86_64", nil];
    NSMutableArray *found = [NSMutableArray array];
    NSEnumerator *lineEnumerator = [[log componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]] objectEnumerator];
    NSString *line = nil;
    while ((line = [lineEnumerator nextObject]) != nil) {
        NSEnumerator *archEnumerator = [known objectEnumerator];
        NSString *arch = nil;
        while ((arch = [archEnumerator nextObject]) != nil) {
            if (PCBuildLogLineNamesArchitecture(line, arch) && ![found containsObject:arch])
                [found addObject:arch];
        }
    }
    return found;
}

- (NSString *)sha256ForFileAtPath:(NSString *)path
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

/* Sample one default-layout product, without treating an unreadable path as absent. */
- (NSDictionary *)sampleDefaultProductAtProjectPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration
{
    NSArray *targets=[PCBuildSystemDiscovery applicationTargetNamesAtXcodeProjectPath:projectPath];
    NSString *chosen=([target length]>0U ? target : ([targets count]==1U ? [targets objectAtIndex:0] : nil));
    NSString *product=(chosen!=nil && [targets containsObject:chosen] ? [PCBuildSystemDiscovery defaultApplicationProductForTarget:chosen atXcodeProjectPath:projectPath] : nil);
    if ([product length]==0U || [configuration length]==0U || ![[configuration lastPathComponent] isEqual:configuration] || [configuration rangeOfString:@"$"].location!=NSNotFound) return nil;
    NSString *root=[projectPath stringByDeletingLastPathComponent];
    NSString *app=[[[root stringByAppendingPathComponent:@"build"] stringByAppendingPathComponent:configuration] stringByAppendingPathComponent:product];
    NSString *cursor=root;
    NSArray *parts=[[app substringFromIndex:[root length]+1U] pathComponents];
    for (NSString *part in parts) {
        cursor=[cursor stringByAppendingPathComponent:part]; struct stat st;
        if (lstat([cursor fileSystemRepresentation],&st)!=0) {
            if (errno==ENOENT) return [NSDictionary dictionaryWithObjectsAndKeys:@"ABSENT",@"state",app,@"application_path",product,@"product_reference_name",chosen,@"target_identity",nil];
            return nil;
        }
        if (!S_ISDIR(st.st_mode)) return nil;
    }
    NSString *infoPath=[PCBuildHistoryStore qualifiedBuildRegularFilePath:[app stringByAppendingPathComponent:@"Contents/Info.plist"] workspaceRoot:root error:NULL];
    NSDictionary *info=(infoPath!=nil ? PCBuildReadBoundDictionaryPropertyList(infoPath) : nil);
    NSString *executableName=[info objectForKey:@"CFBundleExecutable"];
    if (!PCBundleExecutableNameIsPlain(executableName)) return nil;
    NSString *exe=[[[app stringByAppendingPathComponent:@"Contents"] stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:executableName];
    cursor=app; parts=[[exe substringFromIndex:[app length]+1U] pathComponents];
    for (NSUInteger i=0;i<[parts count];i++) {
        cursor=[cursor stringByAppendingPathComponent:[parts objectAtIndex:i]]; struct stat st;
        if (lstat([cursor fileSystemRepresentation],&st)!=0) {
            if (errno==ENOENT) return [NSDictionary dictionaryWithObjectsAndKeys:@"ABSENT",@"state",app,@"application_path",exe,@"executable_path",product,@"product_reference_name",chosen,@"target_identity",nil];
            return nil;
        }
        if (i+1U<[parts count] ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) return nil;
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:exe]) return nil;
    struct stat before, after;
    if (lstat([exe fileSystemRepresentation],&before)!=0) return nil;
    NSString *hash=[self sha256ForFileAtPath:exe];
    if ([hash length]!=64U || lstat([exe fileSystemRepresentation],&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_size!=after.st_size || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:@"PRESENT",@"state",app,@"application_path",exe,@"executable_path",product,@"product_reference_name",chosen,@"target_identity",hash,@"executable_sha256",[NSNumber numberWithLongLong:after.st_mtimespec.tv_sec],@"mtime_sec",[NSNumber numberWithLong:after.st_mtimespec.tv_nsec],@"mtime_nsec",nil];
}

- (void)setLastBuildResultInternal:(NSDictionary *)result
{
    @synchronized(self) {
        [_lastBuildResult release];
        _lastBuildResult = [result copy];
    }
}

- (void)resetTestExecutionWitness
{ @synchronized(self) { [_testExecutionWitness release]; _testExecutionWitness=nil; } }
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context
{
    NSString *identifier=nil;
    @synchronized(self) {
        BOOL matches=([context isKindOfClass:[NSDictionary class]] && _testExecutionWitness!=nil);
        if (matches) for (NSString *key in [NSArray arrayWithObjects:@"call_id",@"turn",@"journal_hash",@"lineage_id",nil])
            if ([context objectForKey:key]==nil || ![[_testExecutionWitness objectForKey:key] isEqual:[context objectForKey:key]]) { matches=NO; break; }
        if (matches) identifier=[[_testExecutionWitness objectForKey:@"build_identifier"] retain];
    }
    return [identifier autorelease];
}
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration action:(NSString *)action
{ return [self runBuildProjectAtPath:projectPath target:target configuration:configuration action:action testCallContext:nil]; }
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath
                                  target:(NSString *)target
                           configuration:(NSString *)configuration
                                  action:(NSString *)action testCallContext:(NSDictionary *)context
{
    return [self runBuildProjectAtPath:projectPath workspaceRoot:nil target:target configuration:configuration action:action testCallContext:context];
}
- (NSDictionary *)runBuildProjectAtPath:(NSString *)projectPath workspaceRoot:(NSString *)workspaceRoot target:(NSString *)target configuration:(NSString *)configuration action:(NSString *)action testCallContext:(NSDictionary *)context
{
    /* Rev6 V1 (P4-08): admission and reservation are one step (as PCCommandRunner D18-06 and PCRuntimeManager P4-02); the reservation
     * is released on every return.  Nothing is reserved, recorded or launched for a refused build. */
    NSString *admissionKey = PCBuildAdmissionKey(projectPath);
    BOOL busy = NO;
    BOOL staleQueuedOperation = NO;
    if (admissionKey != nil) {
        @synchronized([PCBuildManager class]) {
            PCBuildRefreshMaterialLaunchers();
            NSString *historyFailure=nil;
            NSString *historyRoot=([workspaceRoot length]>0U ? workspaceRoot : admissionKey);
            NSArray *unresolved=[PCBuildHistoryStore unresolvedReceiptsUnderWorkspaceRoot:historyRoot failure:&historyFailure];
            if (unresolved==nil && historyFailure!=nil) busy=YES;
            for (NSDictionary *prior in unresolved) {
                NSString *priorProject=[prior objectForKey:@"project_path"];
                NSString *priorKey=PCBuildAdmissionKey(priorProject);
                if (priorKey==nil || [priorKey isEqual:admissionKey]) { busy=YES; break; }
            }
            PCBuildOperation *queued=[[[NSThread currentThread] threadDictionary] objectForKey:@"PCBuildQueuedOperation"];
            if (queued!=nil) {
                if ([PCBuildQueuedOperations indexOfObjectIdenticalTo:queued]==NSNotFound) staleQueuedOperation=YES;
                else [PCBuildQueuedOperations removeObjectIdenticalTo:queued];
            }
            if (PCBuildActiveProjectDirectories == nil) PCBuildActiveProjectDirectories = [[NSMutableSet alloc] init];
            if (!staleQueuedOperation) {
                @synchronized(self) {
                    if (busy || _currentBuildIdentifier!=nil || _activeLauncher!=nil || [PCBuildActiveProjectDirectories containsObject:admissionKey]) busy=YES;
                    else {
                        /* Reserve this manager before the identifier is minted. */
                        _currentBuildIdentifier=[@"" copy];
                        [PCBuildActiveProjectDirectories addObject:admissionKey];
                    }
                }
            }
        }
    }
    if (staleQueuedOperation)
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"build_queue_withdrawn",
            [NSNumber numberWithBool:NO], @"tool_succeeded", nil];
    if (busy)
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"tool_succeeded",
            [NSNumber numberWithBool:NO], @"build_succeeded",
            [NSNumber numberWithBool:YES], @"build_admission_busy",
            [NSNumber numberWithInt:-1], @"status",
            @"Another build owned by this manager or of this project is still unsettled; this build was not started.", @"launch_error",
            [NSArray array], @"diagnostics", nil];
    NSDictionary *outcome = nil;
    @try {
        outcome = [self admittedRunBuildProjectAtPath:projectPath target:target configuration:configuration action:action testCallContext:context workspaceRoot:workspaceRoot];
    }
    @finally {
        if (admissionKey != nil) {
            @synchronized([PCBuildManager class]) {
                PCProcessLauncher *held=nil;
                @synchronized(self) { held=[_activeLauncher retain]; }
                if (held!=nil && [outcome isKindOfClass:[NSDictionary class]] &&
                    ([[outcome objectForKey:@"launched"] boolValue] || [[outcome objectForKey:@"build_truth_state"] isEqual:@"MAY_HAVE_STARTED"] ||
                     [[outcome objectForKey:@"build_truth_state"] isEqual:@"WAIT_STATUS_LOST"]) &&
                    ![[outcome objectForKey:@"process_tree_terminated"] boolValue]) {
                    if (PCBuildMaterialLaunchers==nil) PCBuildMaterialLaunchers=[[NSMutableDictionary alloc] init];
                    [PCBuildMaterialLaunchers setObject:[NSDictionary dictionaryWithObjectsAndKeys:held,@"launcher",outcome,@"record",self,@"owner",nil] forKey:admissionKey];
                } else {
                    [PCBuildActiveProjectDirectories removeObject:admissionKey];
                    [PCBuildActiveIdentifiers removeObjectForKey:admissionKey];
                    @synchronized(self) { [_currentBuildIdentifier release]; _currentBuildIdentifier=nil; }
                }
                [held release];
            }
        }
    }
    return outcome;
}

- (NSDictionary *)admittedRunBuildProjectAtPath:(NSString *)projectPath
                                         target:(NSString *)target
                                  configuration:(NSString *)configuration
                                         action:(NSString *)action testCallContext:(NSDictionary *)context workspaceRoot:(NSString *)workspaceRoot
{
    NSString *admittedHistory=nil, *admittedIncarnation=nil, *rejoinedLogs=nil; NSDictionary *processResult=nil;
    struct stat admittedHistoryStat, admittedLogsStat;
    BOOL admittedLogOwner=NO; int admittedLogFD=-1; struct stat openedLogOwner;
    /* A completed/cancelled previous build must not poison this new run -- except the agent run's latched Stop (LT B1-006). */
    PCBuildOperation *queued=[[[NSThread currentThread] threadDictionary] objectForKey:@"PCBuildQueuedOperation"];
    BOOL ownerCancelled=NO;
    @synchronized([PCBuildManager class]) { ownerCancelled=(queued!=nil && [queued ownerCancelled]); }
    @synchronized(self) {
        _cancelRequested = (_cancelLatched || ownerCancelled || (queued!=nil && [queued isCancelled]));
    }

    if (projectPath == nil || [projectPath length] == 0) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"tool_succeeded",
            [NSNumber numberWithBool:NO], @"build_succeeded",
            [NSNumber numberWithInt:-1], @"status",
            @"BUILD_PROJECT_NOT_FOUND", @"build_truth_state",
            @"No Xcode project path was supplied.", @"launch_error",
            [NSArray array], @"diagnostics", nil];
    }

    NSString *standardProjectPath = [projectPath stringByStandardizingPath];
    NSDictionary *projectAttributes = [[NSFileManager defaultManager]
        fileAttributesAtPath:standardProjectPath traverseLink:NO];
    NSString *resolvedProjectPath = [[standardProjectPath stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
    if (![[projectAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory] ||
        ![resolvedProjectPath isEqualToString:standardProjectPath]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"tool_succeeded",
            [NSNumber numberWithBool:NO], @"build_succeeded",
            [NSNumber numberWithInt:-1], @"status",
            @"BUILD_PROJECT_NOT_OWNED", @"build_truth_state",
            [NSString stringWithFormat:@"The Xcode project is missing, symlinked, or otherwise not an owned project directory at %@.", projectPath], @"launch_error",
            [NSArray array], @"diagnostics", nil];
    }
    projectPath = standardProjectPath;

    NSString *resolvedConfiguration = ([configuration length] > 0 ? configuration : @"Debug");
    NSString *resolvedAction = ([action isEqualToString:@"clean"] ? @"clean" : @"build");
    NSString *projectDirectory = [projectPath stringByDeletingLastPathComponent];
    NSString *ownerRoot = (workspaceRoot != nil ? [workspaceRoot stringByStandardizingPath] : projectDirectory);
    NSString *resolvedOwner = [[ownerRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix = ([ownerRoot isEqual:@"/"] ? ownerRoot : [ownerRoot stringByAppendingString:@"/"]);
    if (![ownerRoot isAbsolutePath] || ![ownerRoot isEqual:resolvedOwner] ||
        !([projectPath hasPrefix:prefix]))
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"tool_succeeded", [NSNumber numberWithBool:NO],@"build_succeeded", @"BUILD_PROJECT_NOT_OWNED",@"build_truth_state", @"The project is not contained in the admitted workspace.",@"launch_error", [NSArray array],@"diagnostics", nil];
    NSString *projectArgument = [projectPath lastPathComponent];
    NSError *buildRootError = nil;
    if (![PCBuildHistoryStore preflightBuildRootForWorkspaceRoot:projectDirectory error:&buildRootError]) {
        NSString *message = (buildRootError != nil ? [buildRootError localizedDescription] :
            @"The workspace build root is not safe for build mutation.");
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"tool_succeeded",
            [NSNumber numberWithBool:NO], @"build_succeeded",
            [NSNumber numberWithInt:-1], @"status",
            @"BUILD_ROOT_NOT_OWNED", @"build_truth_state",
            @"build_output_containment", @"build_failure_class",
            message, @"launch_error",
            [NSArray array], @"diagnostics", nil];
    }

    NSMutableArray *arguments = [NSMutableArray arrayWithObjects:
        @"-project", projectArgument, @"-configuration", resolvedConfiguration, nil];
    if ([target length] > 0) { [arguments addObject:@"-target"]; [arguments addObject:target]; }
    [arguments addObject:resolvedAction];

    /* Reserve BUILD once, before any process starts. If history or retained
     * log storage cannot be proven, no build is launched without its record. */
    PCBuildHistoryStore *historyStore = [[[PCBuildHistoryStore alloc]
        initWithWorkspaceRoot:ownerRoot] autorelease];
    NSError *historyError = nil;
    NSString *buildIdentifier = [historyStore reserveBuildIdentifierWithError:&historyError];
    @synchronized(self) { [_currentBuildIdentifier release]; _currentBuildIdentifier=[buildIdentifier copy]; }
    if (buildIdentifier!=nil) @synchronized([PCBuildManager class]) {
        if (PCBuildActiveIdentifiers==nil) PCBuildActiveIdentifiers=[[NSMutableDictionary alloc] init];
        NSString *key=PCBuildAdmissionKey(projectPath);
        if (key!=nil) [PCBuildActiveIdentifiers setObject:buildIdentifier forKey:key];
    }
    NSString *logPath = (buildIdentifier != nil ?
        [self retainedLogPathForProjectPath:ownerRoot buildIdentifier:buildIdentifier] : nil);
    if ([logPath length] == 0U) {
        NSString *reason = (historyError != nil ? [historyError localizedDescription] :
            @"The retained build-log owner could not be established.");
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"tool_succeeded",
            [NSNumber numberWithBool:NO], @"build_succeeded",
            [NSNumber numberWithInt:-1], @"status",
            @"BUILD_IDENTITY_UNAVAILABLE", @"build_truth_state",
            @"build_history_persistence", @"build_failure_class",
            reason, @"launch_error", [NSArray array], @"diagnostics", nil];
    }
    NSString *stdoutPath = [logPath stringByAppendingString:@".stdout"];
    NSString *stderrPath = [logPath stringByAppendingString:@".stderr"];
    admittedHistory=[PCWorkspaceIdentity historyRootForWorkspaceRoot:ownerRoot error:NULL];
    admittedIncarnation=[PCWorkspaceIdentity incarnationIdentifierForWorkspaceRoot:ownerRoot error:NULL];
    admittedLogOwner=([admittedHistory length]>0U && [admittedIncarnation length]>0U &&
        [[logPath stringByDeletingLastPathComponent] isEqual:PCWorkspaceIdentityResolvedDirectory(admittedHistory,@"BuildLogs",NO)] &&
        lstat([admittedHistory fileSystemRepresentation],&admittedHistoryStat)==0 && S_ISDIR(admittedHistoryStat.st_mode) &&
        lstat([[logPath stringByDeletingLastPathComponent] fileSystemRepresentation],&admittedLogsStat)==0 && S_ISDIR(admittedLogsStat.st_mode));
    if (!admittedLogOwner) return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"launched",[NSNumber numberWithBool:NO],@"build_succeeded",@"BUILD_IDENTITY_UNAVAILABLE",@"build_truth_state",@"The admitted Build log owner could not be bound.",@"launch_error",nil];

    NSDate *buildStartedDate = [NSDate date];
    NSString *buildExecutable=[self xcodebuildPath];
    NSMutableDictionary *prelaunch=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        buildIdentifier,@"build_identifier", ownerRoot,@"workspace_root", projectPath,@"project_path",
        (target!=nil ? target : @""),@"target", resolvedConfiguration,@"configuration", resolvedAction,@"action",
        (buildExecutable!=nil ? buildExecutable : @""),@"executable", arguments,@"arguments", buildStartedDate,@"recorded_at",
        @"MAY_HAVE_STARTED",@"build_truth_state", [NSNumber numberWithInt:1],@"owner_receipt_version", [NSNumber numberWithBool:NO],@"launch_attempted",
        logPath,@"log_path", stdoutPath,@"stdout_log_path", stderrPath,@"stderr_log_path", nil];
    if ([context isKindOfClass:[NSDictionary class]]) {
        NSArray *sourceKeys=[NSArray arrayWithObjects:@"call_id",@"turn",@"journal_hash",@"lineage_id",nil];
        NSArray *storedKeys=[NSArray arrayWithObjects:@"test_origin_call_id",@"test_origin_turn",@"test_origin_arguments_sha256",@"test_origin_lineage_id",nil];
        for (NSUInteger i=0U; i<[sourceKeys count]; i++) {
            id value=[context objectForKey:[sourceKeys objectAtIndex:i]];
            if (value!=nil) [prelaunch setObject:value forKey:[storedKeys objectAtIndex:i]];
        }
        if ([[context objectForKey:@"test_requested_target"] isKindOfClass:[NSString class]]) {
            [prelaunch setObject:(target!=nil ? target : @"") forKey:@"test_requested_target"];
            [prelaunch setObject:[[[projectPath stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath] forKey:@"test_project_path"];
        }
    }
    if (![historyStore recordBuildResult:prelaunch error:&historyError]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO],@"tool_succeeded", [NSNumber numberWithBool:NO],@"build_succeeded",
            [NSNumber numberWithBool:NO],@"launched", [NSNumber numberWithBool:NO],@"build_history_persisted",
            buildIdentifier,@"build_identifier", @"BUILD_PRELAUNCH_AUDIT_UNCONFIRMED",@"build_truth_state",
            [historyStore publicationStateForRecord:prelaunch],@"build_history_publication_state",
            @"build_history_persistence",@"build_failure_class", [NSArray array],@"diagnostics", nil];
    }

    {
        NSString *builds=PCWorkspaceIdentityResolvedDirectory(admittedHistory,@"Builds",NO);
        NSString *receipt=(builds!=nil ? PCWorkspaceIdentityRegularChild(builds,[buildIdentifier stringByAppendingPathExtension:@"plist"],NO) : nil);
        NSData *bytes=(receipt!=nil ? PCBFRReadData(receipt,0ULL,0ULL,16ULL*1024ULL*1024ULL,NO,NULL,NULL,NULL) : nil);
        id actual=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
        NSData *encoded=[NSPropertyListSerialization dataFromPropertyList:prelaunch format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        id expected=(encoded!=nil ? [NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
        if (expected==nil || ![actual isEqual:expected])
            return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"launched",[NSNumber numberWithBool:NO],@"build_succeeded",buildIdentifier,@"build_identifier",@"BUILD_PRELAUNCH_AUDIT_UNCONFIRMED",@"build_truth_state",@"The prelaunch receipt could not be joined to the admitted history owner.",@"launch_error",nil];
    }

    PCProcessLauncher *launcher = [[[PCProcessLauncher alloc] init] autorelease];
    BOOL cancelBeforeLaunch = NO;
    @synchronized(self) {
        [_activeLauncher release];
        _activeLauncher = [launcher retain];
        cancelBeforeLaunch = _cancelRequested;
    }
    if (cancelBeforeLaunch) [launcher cancel];

    NSDictionary *productBefore = ([resolvedAction isEqual:@"build"] ? [self sampleDefaultProductAtProjectPath:projectPath target:target configuration:resolvedConfiguration] : nil);
    admittedLogFD=open([[logPath stringByDeletingLastPathComponent] fileSystemRepresentation],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (admittedLogFD<0 || fcntl(admittedLogFD,F_SETFD,FD_CLOEXEC)<0 || fstat(admittedLogFD,&openedLogOwner)!=0 || !S_ISDIR(openedLogOwner.st_mode) ||
        openedLogOwner.st_dev!=admittedLogsStat.st_dev || openedLogOwner.st_ino!=admittedLogsStat.st_ino) {
        if(admittedLogFD>=0)close(admittedLogFD);
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"launched",[NSNumber numberWithBool:NO],@"build_succeeded",buildIdentifier,@"build_identifier",@"BUILD_PRELAUNCH_AUDIT_UNCONFIRMED",@"build_truth_state",@"The admitted Build log directory changed before launch.",@"launch_error",nil];
    }
    NSTimeInterval started = [NSDate timeIntervalSinceReferenceDate];
    @try {
        processResult = [launcher runExecutable:buildExecutable arguments:arguments currentDirectory:projectDirectory
            stdoutLogPath:stdoutPath stderrLogPath:stderrPath combinedLogPath:logPath
            options:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"terminate_residual_group",[NSNumber numberWithInt:admittedLogFD],@"build_log_parent_fd",nil]];
    } @finally { close(admittedLogFD); }
    NSTimeInterval elapsed = [NSDate timeIntervalSinceReferenceDate] - started;
    rejoinedLogs=PCBuildRejoinAdmittedLogs(ownerRoot,admittedIncarnation,&admittedHistoryStat,&admittedLogsStat);
    if (rejoinedLogs!=nil) {
        logPath=[rejoinedLogs stringByAppendingPathComponent:[logPath lastPathComponent]];
        stdoutPath=[logPath stringByAppendingString:@".stdout"];
        stderrPath=[logPath stringByAppendingString:@".stderr"];
    }

    BOOL cancelled = [[processResult objectForKey:@"cancelled"] boolValue];
    BOOL processMaterial=([[processResult objectForKey:@"launched"] boolValue] ||
        ([[processResult objectForKey:@"pid"] intValue]>1 && ![[processResult objectForKey:@"exec_failed"] boolValue]));
    int status = [[processResult objectForKey:@"exit_status"] intValue];
    NSString *launchError = [processResult objectForKey:@"launch_error"];
    /* WAIT_STATUS_TRUTH: an uncollectable wait status is an unknown
     * outcome.  The launcher already reports exit_status -1; carry the fact
     * explicitly so it can never be mistaken for an ordinary failure code and
     * cannot establish a successful Build outcome. */
    BOOL waitStatusLost = [[processResult objectForKey:@"wait_status_lost"] boolValue];
    if (waitStatusLost && status == 0)
        status = -1;

    @synchronized(self) {
        if (_activeLauncher == launcher && (!processMaterial || [[processResult objectForKey:@"process_tree_terminated"] boolValue])) { [_activeLauncher release]; _activeLauncher = nil; }
        _cancelRequested = NO;
    }

    id stdoutCompleteValue = [processResult objectForKey:@"stdout_log_complete"];
    id stderrCompleteValue = [processResult objectForKey:@"stderr_log_complete"];
    id combinedCompleteValue = [processResult objectForKey:@"combined_log_complete"];
    BOOL stdoutLogComplete = ([stdoutCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)stdoutCompleteValue boolValue]);
    BOOL stderrLogComplete = ([stderrCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)stderrCompleteValue boolValue]);
    BOOL combinedLogComplete = ([combinedCompleteValue isKindOfClass:[NSNumber class]] &&
        [(NSNumber *)combinedCompleteValue boolValue]);
    if (rejoinedLogs==nil) { stdoutLogComplete=NO; stderrLogComplete=NO; combinedLogComplete=NO; }
    else {
        id stdoutCount=[processResult objectForKey:@"stdout_bytes"], stderrCount=[processResult objectForKey:@"stderr_bytes"];
        BOOL typed=([stdoutCount isKindOfClass:[NSNumber class]] && [stderrCount isKindOfClass:[NSNumber class]] &&
            CFGetTypeID((CFTypeRef)stdoutCount)!=CFBooleanGetTypeID() && CFGetTypeID((CFTypeRef)stderrCount)!=CFBooleanGetTypeID() &&
            !CFNumberIsFloatType((CFNumberRef)stdoutCount) && !CFNumberIsFloatType((CFNumberRef)stderrCount) && [stdoutCount longLongValue]>=0 && [stderrCount longLongValue]>=0);
        unsigned long long a=(typed ? [stdoutCount unsignedLongLongValue] : 0ULL), b=(typed ? [stderrCount unsignedLongLongValue] : 0ULL);
        stdoutLogComplete=(stdoutLogComplete && typed && PCBuildRejoinedLogLeaf(rejoinedLogs,[stdoutPath lastPathComponent],a));
        stderrLogComplete=(stderrLogComplete && typed && PCBuildRejoinedLogLeaf(rejoinedLogs,[stderrPath lastPathComponent],b));
        combinedLogComplete=(combinedLogComplete && typed && a<=ULLONG_MAX-b && PCBuildRejoinedLogLeaf(rejoinedLogs,[logPath lastPathComponent],a+b));
    }
    BOOL separateStreamsComplete = (stdoutLogComplete && stderrLogComplete);

    const NSUInteger diagnosticLimit=1024U*1024U;
    NSMutableData *logData=[NSMutableData data];
    NSString *diagnosticSource=@"none";
    BOOL diagnosticPartial=NO, diagnosticReadable=NO;
    unsigned long long retainedLogBytes=0ULL;
    if (combinedLogComplete) {
        diagnosticReadable=PCBuildAppendDiagnosticExcerpt(logPath,logData,diagnosticLimit,&retainedLogBytes,&diagnosticPartial);
        if (diagnosticReadable) diagnosticSource=@"combined";
        else [logData setLength:0U];
    }
    if (!diagnosticReadable && separateStreamsComplete) {
        unsigned long long stdoutSize=0ULL,stderrSize=0ULL;
        diagnosticPartial=NO;
        diagnosticReadable=PCBuildAppendDiagnosticExcerpt(stdoutPath,logData,diagnosticLimit,&stdoutSize,&diagnosticPartial);
        if (diagnosticReadable) {
            NSData *stderrProbe=PCBFRReadData(stderrPath,0ULL,0ULL,1ULL,YES,&stderrSize,NULL,NULL);
            if (stderrProbe==nil) diagnosticReadable=NO;
            else {
                if (!diagnosticPartial && stderrSize>0ULL && [logData length]>0U && [logData length]<diagnosticLimit) {
                    static const unsigned char separator='\n'; [logData appendBytes:&separator length:1U];
                }
                diagnosticReadable=PCBuildAppendDiagnosticExcerpt(stderrPath,logData,
                    (diagnosticPartial ? [logData length] : diagnosticLimit),&stderrSize,&diagnosticPartial);
            }
        }
        if (diagnosticReadable) {
            retainedLogBytes=stdoutSize+stderrSize;
            diagnosticSource=@"separate_streams";
        } else [logData setLength:0U];
    }
    /* Capture describes the retained logs; the bounded parser preview is a
     * separate presentation limit, not loss of the process output. */
    BOOL diagnosticCaptureComplete=diagnosticReadable;
    NSString *rawLog = [self stringFromData:logData];
    NSArray *builtTargets = [self builtTargetNamesFromLog:rawLog];
    NSArray *architectures = [self architecturesFromLog:rawLog];
    NSString *invocationError = [self buildInvocationErrorFromLog:rawLog];
    NSString *diagnosticWorkspaceRoot = ownerRoot;
    NSMutableArray *diagnostics = [NSMutableArray arrayWithArray:
        [PCBuildDiagnosticParser diagnosticsFromBuildLog:rawLog workspaceRoot:diagnosticWorkspaceRoot invocationDirectory:projectDirectory]];

    if (!cancelled && (status != 0 || launchError != nil) && [diagnostics count] == 0) {
        NSString *message = nil;
        if (launchError != nil)
            message = [NSString stringWithFormat:@"xcodebuild could not launch: %@", launchError];
        else if (waitStatusLost)
            message = @"xcodebuild's exit status could not be collected (wait status lost); the build outcome is unknown and is not treated as success.";
        else if ([invocationError length] > 0)
            message = invocationError;
        else
            message = [NSString stringWithFormat:@"xcodebuild exited with status %d. Inspect the retained raw log for details.", status];
        [diagnostics addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            @"error", @"severity", @"xcodebuild", @"tool", message, @"message", [NSArray array], @"detail_lines", nil]];
    }

    NSDictionary *summary = [PCBuildDiagnosticParser summaryForDiagnostics:diagnostics];
    BOOL processExitSucceeded = (!cancelled && !waitStatusLost && status == 0 && launchError == nil);
    unsigned int diagnosticErrorCount =
        (unsigned int)[[summary objectForKey:@"error_count"] unsignedIntValue];
    BOOL buildTruthConflict =
        (processExitSucceeded && diagnosticCaptureComplete && diagnosticErrorCount > 0U);
    BOOL incompleteDiagnosticCapture =
        (processExitSucceeded && !diagnosticCaptureComplete);
    /* Rev5 closure S5 (W1-17-017, K2): members of xcodebuild's process group still alive after it exited may still be writing the
     * products, so the run is not a proven success (and its record is never launch authority); the fact is the launcher's. */
    BOOL processGroupResidual = [[processResult objectForKey:@"process_group_residual"] boolValue];
    BOOL processTreeSettled=([[processResult objectForKey:@"process_tree_terminated"] boolValue] && ![[processResult objectForKey:@"termination_failed"] boolValue]);
    BOOL buildSucceeded =
        (processExitSucceeded && diagnosticCaptureComplete && !buildTruthConflict && processTreeSettled);
    NSString *buildTruthState =
        (waitStatusLost ? @"WAIT_STATUS_LOST" :
        (!processTreeSettled && processMaterial && ![[processResult objectForKey:@"launched"] boolValue] ? @"MAY_HAVE_STARTED" :
        (!processTreeSettled && processMaterial ? @"PROCESS_GROUP_RESIDUAL" :
        (incompleteDiagnosticCapture ? @"INCOMPLETE_DIAGNOSTIC_CAPTURE" :
            (buildTruthConflict ? @"AMBIGUOUS_DIAGNOSTIC_CONFLICT" :
                ((processExitSucceeded && processGroupResidual) ? @"PROCESS_GROUP_RESIDUAL" :
                    (buildSucceeded ? @"SUCCEEDED" : @"FAILED")))))));

    NSDictionary *artifactEvidence = nil;
    if (buildSucceeded && [resolvedAction isEqualToString:@"build"] && productBefore!=nil) {
        NSDictionary *after=[self sampleDefaultProductAtProjectPath:projectPath target:target configuration:resolvedConfiguration];
        NSString *beforeExe=[productBefore objectForKey:@"executable_path"];
        BOOL sameCandidate=[[productBefore objectForKey:@"application_path"] isEqual:[after objectForKey:@"application_path"]] &&
            [[productBefore objectForKey:@"target_identity"] isEqual:[after objectForKey:@"target_identity"]] &&
            (beforeExe==nil || [beforeExe isEqual:[after objectForKey:@"executable_path"]]);
        if ([target length]==0U && [[PCBuildSystemDiscovery xcodeTargetNamesAtXcodeProjectPath:projectPath] count]>1U &&
            ([after objectForKey:@"target_identity"]==nil || ![builtTargets containsObject:[after objectForKey:@"target_identity"]])) sameCandidate=NO;
        BOOL changed=([[productBefore objectForKey:@"state"] isEqual:@"ABSENT"] ||
            ![[productBefore objectForKey:@"executable_sha256"] isEqual:[after objectForKey:@"executable_sha256"]] ||
            ![[productBefore objectForKey:@"mtime_sec"] isEqual:[after objectForKey:@"mtime_sec"]] ||
            ![[productBefore objectForKey:@"mtime_nsec"] isEqual:[after objectForKey:@"mtime_nsec"]]);
        if (sameCandidate && [[after objectForKey:@"state"] isEqual:@"PRESENT"] && changed) {
            NSMutableDictionary *qualified=[NSMutableDictionary dictionaryWithDictionary:after];
            [qualified setObject:@"IDENTIFIED" forKey:@"state"];
            [qualified setObject:@"OBSERVED_PRODUCT_CREATE_OR_UPDATE" forKey:@"proof"];
            artifactEvidence=qualified;
        }
    }
    if (artifactEvidence==nil) artifactEvidence=[NSDictionary dictionaryWithObject:@"NOT_IDENTIFIED" forKey:@"state"];

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"build_process_attempted",
        [NSNumber numberWithBool:(launchError == nil)], @"tool_succeeded",
        [NSNumber numberWithBool:buildSucceeded], @"build_succeeded",
        [NSNumber numberWithBool:processExitSucceeded], @"process_exit_succeeded",
        [NSNumber numberWithBool:buildTruthConflict], @"build_truth_conflict",
        [NSNumber numberWithBool:diagnosticCaptureComplete], @"diagnostic_capture_complete",
        [NSNumber numberWithBool:diagnosticPartial], @"diagnostics_truncated",
        [NSNumber numberWithBool:stdoutLogComplete], @"stdout_log_complete",
        [NSNumber numberWithBool:stderrLogComplete], @"stderr_log_complete",
        [NSNumber numberWithBool:combinedLogComplete], @"combined_log_complete",
        buildTruthState, @"build_truth_state",
        diagnosticSource, @"diagnostic_capture_source",
        [NSNumber numberWithBool:cancelled], @"cancelled",
        [NSNumber numberWithInt:status], @"status",
        resolvedAction, @"action", [projectPath lastPathComponent], @"project",
        resolvedConfiguration, @"configuration",
        [NSNumber numberWithDouble:elapsed], @"duration_seconds",
        diagnostics, @"diagnostics", logPath, @"log_path",
        stdoutPath, @"stdout_log_path", stderrPath, @"stderr_log_path",
        [NSNumber numberWithBool:combinedLogComplete], @"raw_log_retained",
        [NSNumber numberWithBool:separateStreamsComplete], @"separate_stream_logs_retained",
        [NSNumber numberWithBool:waitStatusLost], @"wait_status_lost",
        [NSNumber numberWithBool:processGroupResidual], @"process_group_residual", nil];
    if (diagnosticReadable) [result setObject:[NSNumber numberWithUnsignedLongLong:retainedLogBytes] forKey:@"log_bytes"];
    if ([architectures count] > 0)
        [result setObject:architectures forKey:@"architectures"];
    if (artifactEvidence != nil) {
        [result setObject:[artifactEvidence objectForKey:@"state"] forKey:@"output_artifact_state"];
        if ([artifactEvidence objectForKey:@"proof"] != nil)
            [result setObject:[artifactEvidence objectForKey:@"proof"] forKey:@"output_artifact_proof"];
        if ([artifactEvidence objectForKey:@"product_reference_name"] != nil)
            [result setObject:[artifactEvidence objectForKey:@"product_reference_name"] forKey:@"output_product_reference_name"];
        if ([artifactEvidence objectForKey:@"target_identity"] != nil)
            [result setObject:[artifactEvidence objectForKey:@"target_identity"] forKey:@"output_target_identity"];

        if ([[artifactEvidence objectForKey:@"state"] isEqualToString:@"IDENTIFIED"]) {
            NSArray *artifactKeys = [NSArray arrayWithObjects:@"application_path", @"executable_path", @"executable_sha256", @"modified_at", nil];
            NSEnumerator *artifactEnumerator = [artifactKeys objectEnumerator];
            NSString *artifactKey = nil;
            while ((artifactKey = [artifactEnumerator nextObject]) != nil) {
                id value = [artifactEvidence objectForKey:artifactKey];
                if (value != nil) [result setObject:value forKey:[@"output_" stringByAppendingString:artifactKey]];
            }
        }
        else if ([artifactEvidence objectForKey:@"candidates"] != nil) {
            [result setObject:[artifactEvidence objectForKey:@"candidates"] forKey:@"output_artifact_candidates"];
        }
    }
    if ([builtTargets count] > 0) {
        [result setObject:builtTargets forKey:@"built_targets"];
        if ([builtTargets count] == 1) {
            NSString *actualTarget = [builtTargets objectAtIndex:0];
            [result setObject:actualTarget forKey:@"resolved_target"];
            [result setObject:actualTarget forKey:@"target"];
        }
    }
    else if ([target length] > 0) {
        [result setObject:target forKey:@"target"];
    }
    if (launchError!=nil && !cancelled) {
        [result setObject:@"launch" forKey:@"build_failure_class"];
    }
    else if (waitStatusLost && !cancelled) {
        [result setObject:@"wait_status_lost" forKey:@"build_failure_class"];
        [result setObject:
            @"xcodebuild's wait status could not be collected; the Build outcome is unknown."
            forKey:@"build_truth_conflict_reason"];
    }
    else if (incompleteDiagnosticCapture) {
        [result setObject:@"diagnostic_capture_incomplete" forKey:@"build_failure_class"];
        [result setObject:
            @"xcodebuild exited successfully, but sufficient complete diagnostic evidence was not retained to establish a successful Build outcome."
            forKey:@"build_truth_conflict_reason"];
    }
    else if (buildTruthConflict) {
        [result setObject:@"diagnostic_conflict" forKey:@"build_failure_class"];
        [result setObject:
            @"xcodebuild exited successfully, but retained error diagnostics conflict with a successful Build outcome."
            forKey:@"build_truth_conflict_reason"];
    }
    else if ([invocationError length] > 0 && !buildSucceeded) {
        [result setObject:@"invocation" forKey:@"build_failure_class"];
        [result setObject:invocationError forKey:@"invocation_error"];
    }
    else if (!buildSucceeded && !cancelled) {
        [result setObject:@"build" forKey:@"build_failure_class"];
    }
    for (NSString *processKey in [NSArray arrayWithObjects:@"launched",@"exec_failed",@"exec_errno",@"exec_failure_stage",@"wait_status_lost",@"wait_status_error",@"process_tree_terminated",@"pipes_abandoned_after_leader_exit",@"signal",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",nil]) {
        id processValue=[processResult objectForKey:processKey];
        if (processValue!=nil) [result setObject:processValue forKey:processKey];
    }
    if (launchError != nil) [result setObject:launchError forKey:@"launch_error"];
    [result addEntriesFromDictionary:summary];
    [result setObject:[NSDate date] forKey:@"recorded_at"];
    [result setObject:ownerRoot forKey:@"workspace_root"];
    [result setObject:projectPath forKey:@"project_path"];
    [result setObject:buildIdentifier forKey:@"build_identifier"];
    if ([context isKindOfClass:[NSDictionary class]] && [[context objectForKey:@"call_id"] isKindOfClass:[NSString class]] &&
        [[context objectForKey:@"turn"] isKindOfClass:[NSNumber class]] && [[context objectForKey:@"journal_hash"] isKindOfClass:[NSString class]] &&
        [[context objectForKey:@"journal_hash"] length]==64U && [[context objectForKey:@"lineage_id"] isKindOfClass:[NSString class]] && [[context objectForKey:@"lineage_id"] length]>0U) {
        [result setObject:[context objectForKey:@"call_id"] forKey:@"test_origin_call_id"];
        [result setObject:[context objectForKey:@"turn"] forKey:@"test_origin_turn"];
        [result setObject:[context objectForKey:@"journal_hash"] forKey:@"test_origin_arguments_sha256"];
        [result setObject:[context objectForKey:@"lineage_id"] forKey:@"test_origin_lineage_id"];
        if ([[context objectForKey:@"test_requested_target"] isKindOfClass:[NSString class]]) {
            [result setObject:(target!=nil ? target : @"") forKey:@"test_requested_target"];
            [result setObject:[[[projectPath stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath] forKey:@"test_project_path"];
        }
    }
    [result setObject:[NSNumber numberWithInt:1] forKey:@"owner_receipt_version"];
    [result setObject:[NSNumber numberWithBool:YES] forKey:@"build_history_persisted"];
    if (![historyStore recordBuildResult:result error:&historyError]) {
        [result setObject:[historyStore publicationStateForRecord:result] forKey:@"build_history_publication_state"];
        [result setObject:[NSNumber numberWithBool:NO] forKey:@"build_history_persisted"];
        if (historyError != nil && [historyError localizedDescription] != nil)
            [result setObject:[historyError localizedDescription] forKey:@"build_history_persistence_error"];

        if (buildSucceeded) {
            buildSucceeded = NO;
            [result setObject:[NSNumber numberWithBool:NO] forKey:@"build_succeeded"];
            [result setObject:@"BUILD_HISTORY_PERSISTENCE_FAILED" forKey:@"build_truth_state"];
            [result setObject:@"build_history_persistence" forKey:@"build_failure_class"];
            [result removeObjectForKey:@"output_artifact_proof"];
            [result removeObjectForKey:@"output_application_path"];
            [result removeObjectForKey:@"output_executable_path"];
            [result removeObjectForKey:@"output_executable_sha256"];
            [result removeObjectForKey:@"output_modified_at"];
        }
    }

    if ([[result objectForKey:@"build_history_persisted"] boolValue] && rejoinedLogs!=nil) {
        NSString *current=[PCWorkspaceIdentity historyRootForWorkspaceRoot:ownerRoot error:NULL]; struct stat currentStat;
        if (current!=nil && lstat([current fileSystemRepresentation],&currentStat)==0 && S_ISDIR(currentStat.st_mode) &&
            (currentStat.st_dev!=admittedHistoryStat.st_dev || currentStat.st_ino!=admittedHistoryStat.st_ino))
            [result setObject:[NSNumber numberWithBool:YES] forKey:@"build_history_historical"];
    }
    if ([[result objectForKey:@"build_history_persisted"] boolValue] && [result objectForKey:@"test_origin_lineage_id"]!=nil &&
        [[context objectForKey:@"test_requested_target"] isKindOfClass:[NSString class]]) {
        NSDictionary *witness=[NSDictionary dictionaryWithObjectsAndKeys:buildIdentifier,@"build_identifier",
            [result objectForKey:@"test_origin_call_id"],@"call_id",[result objectForKey:@"test_origin_turn"],@"turn",
            [result objectForKey:@"test_origin_arguments_sha256"],@"journal_hash",[result objectForKey:@"test_origin_lineage_id"],@"lineage_id",nil];
        @synchronized(self) { [_testExecutionWitness release]; _testExecutionWitness=[witness copy]; }
    }
    [self setLastBuildResultInternal:result];
    [[NSNotificationCenter defaultCenter] postNotificationName:PCBuildManagerDidFinishBuildNotification object:self userInfo:result];
    return result;
}

- (NSDictionary *)lastBuildResult
{
    NSDictionary *result = nil;

    @synchronized(self) {
        result = [_lastBuildResult retain];
    }

    return [result autorelease];
}

- (NSString *)lastBuildLogPath
{
    NSDictionary *result = [self lastBuildResult];
    return [result objectForKey:@"log_path"];
}

- (NSString *)lastBuildLogWithMaxBytes:(unsigned int)maxBytes
                              truncated:(BOOL *)truncated
{
    return [self buildLogForResult:[self lastBuildResult] maxBytes:maxBytes truncated:truncated];
}

- (NSString *)buildLogForResult:(NSDictionary *)result maxBytes:(unsigned int)maxBytes truncated:(BOOL *)truncated
{
    if (truncated != NULL)
        *truncated = NO;

    NSString *path = ([result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"log_path"] : nil);
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U)
        return nil;

    if (maxBytes == 0)
        maxBytes = 65536;

    NSData *selected = PCBuildReadBoundTailSnapshot(path, (NSUInteger)maxBytes, truncated);
    if (selected == nil)
        return nil;

    return [self stringFromData:selected];
}

- (void)cancelAllBuildsIncludingPending
{
    @synchronized(self) { _cancelLatched = YES; }
    [self cancelAllBuilds];
}

- (void)clearSettledLauncher:(PCProcessLauncher *)launcher
{
    @synchronized(self) {
        if (_activeLauncher==launcher) {
            [_activeLauncher release]; _activeLauncher=nil;
            [_currentBuildIdentifier release]; _currentBuildIdentifier=nil;
        }
    }
}

- (void)resetStopAfterSettlement
{
    @synchronized([PCBuildManager class]) { PCBuildRefreshMaterialLaunchers(); }
    @synchronized(self) { if (_activeLauncher == nil) { _cancelLatched = NO; _cancelRequested = NO; } }
}

- (void)cancelAllBuilds
{
    PCProcessLauncher *launcher = nil;
    @synchronized([PCBuildManager class]) {
        for (PCBuildOperation *operation in PCBuildQueuedOperations)
            if ([operation manager]==self) [operation markOwnerCancelled];
    }
    [_queue cancelAllOperations];
    @synchronized(self) {
        _cancelRequested = YES;
        launcher = [_activeLauncher retain];
    }
    [launcher cancel];
    [launcher release];
}

- (void)dealloc
{
    [self cancelAllBuilds];

    @synchronized(self) {
        [_activeLauncher release];
        _activeLauncher = nil;
    }

    [_queue release];
    [_lastBuildResult release];
    [_testExecutionWitness release];
    [_currentBuildIdentifier release];
    [super dealloc];
}

@end
