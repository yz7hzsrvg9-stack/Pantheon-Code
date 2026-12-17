#import "PCRuntimeHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"

/* A different or missing incarnation does not establish whether its producer is alive. */
static void PCRuntimeHistoryMarkInterrupted(NSMutableDictionary *record)
{
    NSString *state = [record objectForKey:@"state"];
    if (![state isKindOfClass:[NSString class]]) return;
    if (!([state isEqualToString:@"LAUNCHING"] || [state hasPrefix:@"RUNNING"] || [state isEqualToString:@"STOPPING"])) return;
    if ([[record objectForKey:@"owner_process_incarnation"] isEqual:PCProcessIncarnationToken()]) return;
    [record setObject:state forKey:@"recorded_state"];
    {
        id prior=[record objectForKey:@"message"];
        id owner=[record objectForKey:@"owner_process_incarnation"];
        NSString *note=([owner isKindOfClass:[NSString class]] && [owner length]>0U ? @"Recorded active in another instance; current state unavailable." : @"Recorded active; owning instance and current state unavailable.");
        [record setObject:([prior isKindOfClass:[NSString class]] && [prior length]>0U ? [NSString stringWithFormat:@"%@ %@",prior,note] : note) forKey:@"message"];
    }
    [record setObject:[NSNumber numberWithBool:YES] forKey:@"outcome_unknown"];
}
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */

static NSString *PCRuntimeHistoryErrorDomain =
    @"PantheonCode.RuntimeHistory";


static NSData *PCRuntimeHistoryReadBoundTail(NSString *path, unsigned long long maxBytes)
{
    struct stat before, opened, after, named; int descriptor; unsigned long long length,start,target,totalRead=0ULL; NSMutableData *data; unsigned char buffer[65536];
    if (![path isKindOfClass:[NSString class]] || [path length]==0U || maxBytes==0ULL) return nil;
    if (lstat([path fileSystemRepresentation], &before)!=0 || !S_ISREG(before.st_mode)) return nil;
    descriptor=open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK); if (descriptor<0) return nil;
    if (fstat(descriptor, &opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size<0) { (void)close(descriptor); return nil; }
    length=(unsigned long long)opened.st_size; start=(length>maxBytes ? length-maxBytes : 0ULL); target=length-start;
    if (target>(unsigned long long)NSUIntegerMax || lseek(descriptor, (off_t)start, SEEK_SET)<0) { (void)close(descriptor); return nil; }
    data=[NSMutableData dataWithCapacity:(NSUInteger)target]; while (totalRead<target) { size_t wanted=sizeof(buffer); unsigned long long remaining=target-totalRead; if (remaining<(unsigned long long)wanted) wanted=(size_t)remaining; ssize_t count=read(descriptor,buffer,wanted); if (count>0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead+=(unsigned long long)count; continue; } if (count==0) break; if (errno==EINTR) continue; (void)close(descriptor); return nil; }
    if (fstat(descriptor, &after)!=0 || !S_ISREG(after.st_mode) || opened.st_dev != after.st_dev || opened.st_ino != after.st_ino || opened.st_size != after.st_size || totalRead != target || lstat([path fileSystemRepresentation], &named)!=0 || !S_ISREG(named.st_mode) || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino || opened.st_size!=named.st_size) { (void)close(descriptor); return nil; }
    (void)close(descriptor); return [NSData dataWithData:data];
}

static NSDictionary *PCRuntimeHistoryReadBoundDictionaryPropertyList(NSString *path)
{
    NSData *data = PCRuntimeHistoryReadBoundTail(path, (unsigned long long)NSUIntegerMax);
    if (data == nil) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static BOOL PCRuntimeHistorySafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *identifier=(NSString *)value;
    return (![identifier hasPrefix:@"."] && [[identifier lastPathComponent] isEqualToString:identifier]);
}

static NSString *PCRuntimeHistoryOwnedDirectory(NSString *parent, NSString *name, BOOL createIfMissing)
{
    return PCWorkspaceIdentityResolvedDirectory(parent,name,createIfMissing);
}

static NSString *PCRuntimeHistoryOwnedRegularChild(NSString *root, NSString *name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static NSString *PCRuntimeHistoryExistingOwnedPath(NSString *root, id value)
{
    return PCWorkspaceIdentityExistingRegularDescendant(root,value);
}

static BOOL PCRuntimeHistoryOwnedNamedPath(NSString *root, NSString *expectedName, id value, NSString **outPath)
{
    if (outPath != NULL) *outPath=nil;
    if (value == nil) return YES;
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        ![expectedName isKindOfClass:[NSString class]] || [expectedName length] == 0U ||
        ![value isKindOfClass:[NSString class]] || ![(NSString *)value isAbsolutePath]) return NO;
    NSString *expected=[[root stringByAppendingPathComponent:expectedName] stringByStandardizingPath];
    NSString *candidate=[(NSString *)value stringByStandardizingPath];
    if (![candidate isEqualToString:expected]) return NO;
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes == nil) {
        if (outPath != NULL) *outPath=expected;
        return YES;
    }
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return NO;
    NSString *owned=PCRuntimeHistoryExistingOwnedPath(root,candidate);
    if (owned==nil) return NO;
    if (outPath != NULL) *outPath=owned;
    return YES;
}

@implementation PCRuntimeHistoryStore

+ (NSString *)runtimeSupportRoot
{
    NSArray *paths =
        NSSearchPathForDirectoriesInDomains(
            NSApplicationSupportDirectory,
            NSUserDomainMask,
            YES);

    if ([paths count] == 0)
        return nil;

    return PCRuntimeHistoryOwnedDirectory(
        [paths objectAtIndex:0], @"Pantheon Code", YES);
}


+ (NSString *)runtimeLogsRoot
{
    return PCRuntimeHistoryOwnedDirectory(
        [self runtimeSupportRoot], @"RuntimeLogs", YES);
}

+ (NSString *)runtimeHistoryRoot
{
    return PCRuntimeHistoryOwnedDirectory(
        [self runtimeSupportRoot], @"RuntimeHistory", YES);
}

+ (BOOL)persistRuntimeRecord:(NSDictionary *)record
                       error:(NSError **)error
{
    NSString *identifier =
        [record objectForKey:@"runtime_identifier"];

    if (!PCRuntimeHistorySafeIdentifier(identifier) ||
        ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"started_at"] isKindOfClass:[NSDate class]]) {
        if (error != NULL) {
            *error = [NSError
                errorWithDomain:PCRuntimeHistoryErrorDomain
                           code:1
                       userInfo:[NSDictionary dictionaryWithObject:
                           @"The runtime record has no identifier."
                           forKey:NSLocalizedDescriptionKey]];
        }

        return NO;
    }

    NSString *root = [self runtimeHistoryRoot];
    NSString *logRoot = [self runtimeLogsRoot];

    if ([root length] == 0 || [logRoot length] == 0) {
        if (error != NULL) {
            *error = [NSError
                errorWithDomain:PCRuntimeHistoryErrorDomain
                           code:2
                       userInfo:[NSDictionary dictionaryWithObject:
                           @"Pantheon Code could not prepare RuntimeHistory."
                           forKey:NSLocalizedDescriptionKey]];
        }

        return NO;
    }

    if (!PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".stdout.log"],[record objectForKey:@"stdout_log_path"],NULL) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".stderr.log"],[record objectForKey:@"stderr_log_path"],NULL) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".combined.log"],[record objectForKey:@"combined_log_path"],NULL) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".system-log-evidence.txt"],[record objectForKey:@"system_log_evidence_path"],NULL) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".application-log-evidence.txt"],[record objectForKey:@"application_log_evidence_path"],NULL)) return NO;

    NSString *recordName=[identifier stringByAppendingPathExtension:@"plist"];
    NSString *path=PCRuntimeHistoryOwnedRegularChild(root,recordName,YES);
    if ([path length] == 0U) return NO;

    BOOL wrote = PCDurableWriteRecordObject(record, path);   /* P4-05: -2 is retried, then a created record is withdrawn */
    if (!wrote || PCRuntimeHistoryOwnedRegularChild(root,recordName,NO) == nil)
        return NO;
    NSData *encoded=[NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    id expected=[NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (expected==nil || ![expected isEqual:PCRuntimeHistoryReadBoundDictionaryPropertyList(path)]) {
        if (error!=NULL) *error=[NSError errorWithDomain:PCRuntimeHistoryErrorDomain code:3 userInfo:[NSDictionary dictionaryWithObject:@"The retained record could not be confirmed after retention." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    return YES;
}

+ (NSDictionary *)runtimeRecordWithIdentifier:(NSString *)identifier
{
    if (!PCRuntimeHistorySafeIdentifier(identifier)) return nil;
    NSString *historyRoot=[self runtimeHistoryRoot];
    NSString *path=PCRuntimeHistoryOwnedRegularChild(
        historyRoot,[identifier stringByAppendingPathExtension:@"plist"],NO);
    if ([path length] == 0U) return nil;
    NSDictionary *record=PCRuntimeHistoryReadBoundDictionaryPropertyList(path);
    if (![record isKindOfClass:[NSDictionary class]] ||
        ![[record objectForKey:@"runtime_identifier"] isEqualToString:identifier]) return nil;
    NSString *logRoot=[self runtimeLogsRoot];
    NSString *ownedStdout=nil,*ownedStderr=nil,*ownedCombined=nil,*ownedSystem=nil,*ownedApplication=nil;
    if (!PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".stdout.log"],[record objectForKey:@"stdout_log_path"],&ownedStdout) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".stderr.log"],[record objectForKey:@"stderr_log_path"],&ownedStderr) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".combined.log"],[record objectForKey:@"combined_log_path"],&ownedCombined) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".system-log-evidence.txt"],[record objectForKey:@"system_log_evidence_path"],&ownedSystem) ||
        !PCRuntimeHistoryOwnedNamedPath(logRoot,[identifier stringByAppendingString:@".application-log-evidence.txt"],[record objectForKey:@"application_log_evidence_path"],&ownedApplication)) return nil;
    NSMutableDictionary *safeRecord=[NSMutableDictionary dictionaryWithDictionary:record];
    [safeRecord removeObjectForKey:@"runtime_history_persisted"];
    [safeRecord removeObjectForKey:@"runtime_history_persistence_error"];
    if (ownedStdout!=nil) [safeRecord setObject:ownedStdout forKey:@"stdout_log_path"];
    if (ownedStderr!=nil) [safeRecord setObject:ownedStderr forKey:@"stderr_log_path"];
    if (ownedCombined!=nil) [safeRecord setObject:ownedCombined forKey:@"combined_log_path"];
    if (ownedSystem!=nil) [safeRecord setObject:ownedSystem forKey:@"system_log_evidence_path"];
    if (ownedApplication!=nil) [safeRecord setObject:ownedApplication forKey:@"application_log_evidence_path"];
    PCRuntimeHistoryMarkInterrupted(safeRecord);
    return safeRecord;
}

+ (NSArray *)runtimeHistoryForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *failure=nil;
    NSArray *records=[self runtimeHistoryForWorkspaceRoot:workspaceRoot failure:&failure];
    return (failure!=nil ? nil : records);
}

+ (NSArray *)runtimeHistoryForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    BOOL strict = (failure == NULL);
    NSString *localFailure = nil;
    if (strict) failure = &localFailure;
    if (failure != NULL) *failure = nil;
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length]==0U) { if (failure!=NULL) *failure=@"workspace identity unavailable"; return nil; }
    NSString *canonicalRoot =
        [[[workspaceRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];
    NSArray *previousRoots=nil; BOOL previousUnavailable=NO;   /* Rev5 closure S5 (B7-005) */

    if ([canonicalRoot length] == 0) { if (failure!=NULL) *failure=@"workspace identity unavailable"; return nil; }

    NSString *root = [self runtimeHistoryRoot];
    NSError *listError = nil;
    NSArray *names = nil;
    if ([root length] == 0U) {   /* Rev5 P11-03: the directory is created when missing, so nil is an unreadable history, not an empty one */
        if (failure != NULL) *failure = @"the runtime history location could not be opened";
        return nil;
    }
    names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError];
    if (names == nil) {
        if (failure != NULL) *failure = [NSString stringWithFormat:@"the runtime history cannot be listed (%@)",
            (listError != nil ? [listError localizedDescription] : @"unknown error")];
        return nil;
    }

    NSMutableArray *records =
        [NSMutableArray array];

    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (![[name pathExtension] isEqualToString:@"plist"] || [name hasPrefix:@"."])
            continue;

        NSString *path=PCRuntimeHistoryOwnedRegularChild(root,name,NO);
        if ([path length] == 0U) { if (failure && *failure==nil) *failure=[NSString stringWithFormat:@"runtime record path unavailable: %@",name]; continue; }

        NSDictionary *record =
            PCRuntimeHistoryReadBoundDictionaryPropertyList(path);

        if (![record isKindOfClass:[NSDictionary class]]) { if (failure && *failure==nil) *failure=[NSString stringWithFormat:@"runtime record unreadable: %@",path]; continue; }

        id recordIdentifier=[record objectForKey:@"runtime_identifier"];
        id recordRoot=[record objectForKey:@"workspace_root"];
        id startedAt=[record objectForKey:@"started_at"];
        if (!PCRuntimeHistorySafeIdentifier(recordIdentifier) ||
            ![[(NSString *)recordIdentifier stringByAppendingPathExtension:@"plist"] isEqualToString:name] ||
            ![recordRoot isKindOfClass:[NSString class]] || ![(NSString *)recordRoot isAbsolutePath] || ![startedAt isKindOfClass:[NSDate class]]) { if (failure && *failure==nil) *failure=[NSString stringWithFormat:@"runtime record identity unavailable: %@",path]; continue; }
        NSString *canonicalRecordRoot=[[[(NSString *)recordRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (![canonicalRecordRoot isEqual:canonicalRoot] && previousRoots==nil && !previousUnavailable) {
            NSString *rootsFailure=nil;
            previousRoots=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspaceRoot failure:&rootsFailure];
            if (previousRoots==nil) { previousUnavailable=YES; if(failure!=NULL && *failure==nil) *failure=(rootsFailure ?: @"Previous workspace history is unavailable"); }
        }
        if (![canonicalRecordRoot isEqual:canonicalRoot] && previousUnavailable) continue;
        if (!PCWorkspaceIdentityRecordRootMatches(canonicalRoot, previousRoots, canonicalRecordRoot, startedAt)) continue;   /* Rev5 closure S5 (B7-005) */
        NSString *logRoot=[self runtimeLogsRoot];
        NSString *ownedStdout=nil,*ownedStderr=nil,*ownedCombined=nil,*ownedSystem=nil,*ownedApplication=nil;
        if (!PCRuntimeHistoryOwnedNamedPath(logRoot,[(NSString *)recordIdentifier stringByAppendingString:@".stdout.log"],[record objectForKey:@"stdout_log_path"],&ownedStdout) ||
            !PCRuntimeHistoryOwnedNamedPath(logRoot,[(NSString *)recordIdentifier stringByAppendingString:@".stderr.log"],[record objectForKey:@"stderr_log_path"],&ownedStderr) ||
            !PCRuntimeHistoryOwnedNamedPath(logRoot,[(NSString *)recordIdentifier stringByAppendingString:@".combined.log"],[record objectForKey:@"combined_log_path"],&ownedCombined) ||
            !PCRuntimeHistoryOwnedNamedPath(logRoot,[(NSString *)recordIdentifier stringByAppendingString:@".system-log-evidence.txt"],[record objectForKey:@"system_log_evidence_path"],&ownedSystem) ||
            !PCRuntimeHistoryOwnedNamedPath(logRoot,[(NSString *)recordIdentifier stringByAppendingString:@".application-log-evidence.txt"],[record objectForKey:@"application_log_evidence_path"],&ownedApplication)) { if (failure && *failure==nil) *failure=[NSString stringWithFormat:@"runtime log binding unavailable: %@",path]; continue; }
        NSMutableDictionary *safeRecord=[NSMutableDictionary dictionaryWithDictionary:record];
        [safeRecord removeObjectForKey:@"runtime_history_persisted"];
        [safeRecord removeObjectForKey:@"runtime_history_persistence_error"];
        if (ownedStdout!=nil) [safeRecord setObject:ownedStdout forKey:@"stdout_log_path"];
        if (ownedStderr!=nil) [safeRecord setObject:ownedStderr forKey:@"stderr_log_path"];
        if (ownedCombined!=nil) [safeRecord setObject:ownedCombined forKey:@"combined_log_path"];
        if (ownedSystem!=nil) [safeRecord setObject:ownedSystem forKey:@"system_log_evidence_path"];
        if (ownedApplication!=nil) [safeRecord setObject:ownedApplication forKey:@"application_log_evidence_path"];
        PCRuntimeHistoryMarkInterrupted(safeRecord);
        [records addObject:safeRecord];
    }

    NSSortDescriptor *sort =
        [[[NSSortDescriptor alloc]
            initWithKey:@"started_at"
              ascending:NO] autorelease];

    [records sortUsingDescriptors:
        [NSArray arrayWithObject:sort]];

    return (strict && localFailure != nil ? nil : records);
}


+ (NSString *)logTextForRuntimeRecord:(NSDictionary *)record
                                  key:(NSString *)key
                             maxBytes:(unsigned long long)maxBytes
{
    if (![record isKindOfClass:[NSDictionary class]] ||
        ![key isKindOfClass:[NSString class]] || maxBytes == 0ULL) return nil;

    NSString *identifier=[record objectForKey:@"runtime_identifier"];
    if (!PCRuntimeHistorySafeIdentifier(identifier)) return nil;

    NSString *suffix=nil;
    if ([key isEqualToString:@"stdout_log_path"]) suffix=@".stdout.log";
    else if ([key isEqualToString:@"stderr_log_path"]) suffix=@".stderr.log";
    else if ([key isEqualToString:@"combined_log_path"]) suffix=@".combined.log";
    else if ([key isEqualToString:@"system_log_evidence_path"]) suffix=@".system-log-evidence.txt";
    else if ([key isEqualToString:@"application_log_evidence_path"]) suffix=@".application-log-evidence.txt";
    else return nil;

    NSString *logRoot=[self runtimeLogsRoot];
    if ([logRoot length] == 0U) return nil;
    NSString *expectedName=[identifier stringByAppendingString:suffix];
    NSString *ownedPath=nil;
    if (!PCRuntimeHistoryOwnedNamedPath(logRoot,expectedName,[record objectForKey:key],&ownedPath) ||
        [ownedPath length] == 0U) return nil;

    NSData *data=PCRuntimeHistoryReadBoundTail(ownedPath, maxBytes);
    if (data == nil) return nil;
    NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text=[[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return text;
}

@end
