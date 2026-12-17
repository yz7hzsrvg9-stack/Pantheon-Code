#import "PCTaskHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"
#import "../JSON/PCJSON.h"   /* RC582 X2: the investigation export reads the copied JSONL files */
#import "../Conductor/PCConductor.h"
#include "../Conductor/PCConductorPaging.h"
#include "../Conductor/PCConductorCheckpoint.h"
#include "../Conductor/PCConductorTerminal.h"
#include "../Stage16/PCLineageCore.h"
#import "../Stage16/PCLineageOwner.h"
#include "../Changes/PCDurableFile.h"
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

@interface NSObject (PCTaskExportOwner)
- (BOOL)hasExecutionCustody;
- (NSDictionary *)taskPresentationSnapshot;
@end

static BOOL PCTaskArchiveBool(NSDictionary *run, NSString *key, BOOL expected)
{
    id value=[run objectForKey:key];
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() && [value boolValue]==expected);
}
static BOOL PCTaskArchiveCompressionSucceeded(NSDictionary *run)
{
    id status=[run objectForKey:@"exit_status"], signal=[run objectForKey:@"signal"];
    return (PCTaskArchiveBool(run,@"launched",YES) && PCTaskArchiveBool(run,@"wait_status_lost",NO) &&
        PCTaskArchiveBool(run,@"timed_out",NO) && PCTaskArchiveBool(run,@"cancelled",NO) &&
        PCTaskArchiveBool(run,@"exec_failed",NO) && PCTaskArchiveBool(run,@"termination_failed",NO) &&
        PCTaskArchiveBool(run,@"process_tree_terminated",YES) &&
        [status isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)status)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)status) && [status longLongValue]==0 &&
        [signal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signal)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)signal) && [signal longLongValue]==0);
}
static NSString *PCTaskArchiveCompressionError(NSDictionary *run)
{
    NSMutableString *text=[NSMutableString stringWithString:@"Archive compression did not complete."];
    NSArray *keys=[NSArray arrayWithObjects:@"launched",@"exec_failed",@"exec_failure_stage",@"exec_errno",@"wait_status_lost",@"wait_status_error",@"timed_out",@"termination_failed",@"process_tree_terminated",@"exit_status",@"signal",@"launch_error",nil];
    NSEnumerator *e=[keys objectEnumerator]; NSString *key;
    NSData *data; NSString *diagnostic;
    while ((key=[e nextObject])!=nil) {
        id value=[run objectForKey:key];
        if ([value isKindOfClass:[NSNumber class]] || [value isKindOfClass:[NSString class]])
            [text appendFormat:@" %@=%@;",key,value];
    }
    data=[run objectForKey:@"stderr_data"];
    if ([data isKindOfClass:[NSData class]] && [data length]>0U) {
        NSData *prefix=[data subdataWithRange:NSMakeRange(0U,MIN([data length],(NSUInteger)2048U))];
        diagnostic=[[[NSString alloc] initWithData:prefix encoding:NSUTF8StringEncoding] autorelease];
        if (diagnostic==nil) diagnostic=[[[NSString alloc] initWithData:prefix encoding:NSMacOSRomanStringEncoding] autorelease];
        if (diagnostic!=nil) [text appendFormat:@" stderr: %@%@",diagnostic,([data length]>[prefix length] ? @" (truncated)" : @"")];
    }
    return text;
}

/* Compression is permitted only at a positively absent candidate name. */
static BOOL PCTaskHistoryArchiveNameAbsent(NSString *path)
{
    struct stat st;
    return ([path length]>0U && lstat([path fileSystemRepresentation],&st)!=0 && errno==ENOENT);
}

static BOOL PCTaskHistoryConfirmArchive(NSString *path)
{
    struct stat before, after;
    const char *name=[path fileSystemRepresentation];
    return (name!=NULL && lstat(name,&before)==0 && S_ISREG(before.st_mode) &&
        pc_df_sync_file(name)==0 && pc_df_sync_parent_directory(name)==0 &&
        lstat(name,&after)==0 && S_ISREG(after.st_mode) && before.st_dev==after.st_dev &&
        before.st_ino==after.st_ino && before.st_size==after.st_size);
}

static id PCTaskHistoryReadBoundPropertyList(NSString *path)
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
        (unsigned long long)opened.st_size > (unsigned long long)~(NSUInteger)0) {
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
    return [NSPropertyListSerialization propertyListFromData:[NSData dataWithData:data]
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
}

static BOOL PCTaskHistorySafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]])
        return NO;

    NSString *identifier = (NSString *)value;
    if ([identifier length] == 0U ||
        [identifier isAbsolutePath] ||
        [identifier isEqualToString:@"."] ||
        [identifier isEqualToString:@".."] ||
        ![[identifier lastPathComponent] isEqualToString:identifier]) {
        return NO;
    }

    return YES;
}

static NSString *PCTaskHistoryCanonicalPath(id value)
{
    if (![value isKindOfClass:[NSString class]] ||
        [(NSString *)value length] == 0U) {
        return nil;
    }

    return [[[(NSString *)value stringByStandardizingPath]
        stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
}

static NSString *PCTaskHistoryExistingOwnedDirectChild(
    NSString *root,
    id childName,
    NSString *requiredType)
{
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        !PCTaskHistorySafeIdentifier(childName) ||
        ![requiredType isKindOfClass:[NSString class]]) {
        return nil;
    }

    NSDictionary *rootAttributes =
        [[NSFileManager defaultManager]
            fileAttributesAtPath:root
                    traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType]
            isEqualToString:NSFileTypeDirectory]) {
        return nil;
    }

    NSString *resolvedRoot = PCTaskHistoryCanonicalPath(root);
    if ([resolvedRoot length] == 0U)
        return nil;

    NSString *candidate =
        [[root stringByAppendingPathComponent:(NSString *)childName]
            stringByStandardizingPath];
    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            fileAttributesAtPath:candidate
                    traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:requiredType])
        return nil;

    NSString *resolvedCandidate = PCTaskHistoryCanonicalPath(candidate);
    NSString *prefix = ([resolvedRoot hasSuffix:@"/"]
        ? resolvedRoot
        : [resolvedRoot stringByAppendingString:@"/"]);
    if ([resolvedCandidate length] == 0U ||
        ![resolvedCandidate hasPrefix:prefix]) {
        return nil;
    }

    return resolvedCandidate;
}

static BOOL PCTaskHistoryValidPersistedTaskState(id value)
{
    if (![value isKindOfClass:[NSString class]])
        return NO;

    static NSArray *states = nil;
    if (states == nil) {
        states = [[NSArray alloc] initWithObjects:
            @"PREFLIGHT", @"RUNNING", @"WAITING", @"PAUSED",
            @"INTERRUPTED", @"ENDED", nil];
    }

    return [states containsObject:value];
}

static BOOL PCTaskHistoryValidPersistedStateHistory(
    id value,
    NSString *currentState)
{
    if (![value isKindOfClass:[NSArray class]])
        return NO;

    NSArray *history = (NSArray *)value;
    NSEnumerator *enumerator = [history objectEnumerator];
    NSDictionary *entry = nil;
    NSString *lastState = nil;

    while ((entry = [enumerator nextObject]) != nil) {
        if (![entry isKindOfClass:[NSDictionary class]])
            return NO;

        id state = [entry objectForKey:@"state"];
        id timestamp = [entry objectForKey:@"timestamp"];
        if (!PCTaskHistoryValidPersistedTaskState(state) ||
            ![timestamp isKindOfClass:[NSNumber class]]) {
            return NO;
        }
        lastState = (NSString *)state;
    }

    if ([history count] > 0U &&
        [currentState isKindOfClass:[NSString class]] &&
        ![lastState isEqualToString:currentState]) {
        return NO;
    }

    return YES;
}

static BOOL PCTaskHistoryManifestHasRetainedAuthority(
    NSDictionary *manifest,
    NSString *directoryIdentifier,
    NSString *workspaceRoot)
{
    if (![manifest isKindOfClass:[NSDictionary class]] ||
        !PCTaskHistorySafeIdentifier(directoryIdentifier)) {
        return NO;
    }

    id manifestIdentifier = [manifest objectForKey:@"taskIdentifier"];
    id manifestWorkspace = [manifest objectForKey:@"workspaceRoot"];
    id state = [manifest objectForKey:@"state"];
    id stateHistory = [manifest objectForKey:@"stateHistory"];

    if (!PCTaskHistorySafeIdentifier(manifestIdentifier) ||
        ![(NSString *)manifestIdentifier isEqualToString:directoryIdentifier] ||
        ![manifestWorkspace isKindOfClass:[NSString class]] ||
        !PCTaskHistoryValidPersistedTaskState(state) ||
        !PCTaskHistoryValidPersistedStateHistory(
            stateHistory,
            (NSString *)state)) {
        return NO;
    }

    if ([manifest objectForKey:@"projection"]==nil) {
        id contract=[manifest objectForKey:@"taskIntentContract"], source=([contract isKindOfClass:[NSDictionary class]] ? [contract objectForKey:@"source"] : nil);
        id objective=([contract isKindOfClass:[NSDictionary class]] ? [contract objectForKey:@"objective"] : nil);
        NSString *history, *stage, *lineages, *candidate; struct stat st;
        if ([source isEqual:@"CONDUCTOR_COMMISSION"] || ([[manifest objectForKey:@"lineageIdentifier"] isEqual:manifestIdentifier] && [objective isKindOfClass:[NSString class]] && [objective hasPrefix:@"intent:"])) return NO;
        /* A missing projection cannot fall back to legacy while the selected
         * identifier still has a canonical lineage owner. */
        history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:NULL];
        if (history==nil) return NO;
        stage=[history stringByAppendingPathComponent:@"Stage16"];
        if (lstat([stage fileSystemRepresentation],&st)!=0) { if(errno!=ENOENT)return NO; }
        else {
            if (!S_ISDIR(st.st_mode)) return NO;
            lineages=[stage stringByAppendingPathComponent:@"Lineages"];
            if (lstat([lineages fileSystemRepresentation],&st)!=0) { if(errno!=ENOENT)return NO; }
            else {
                if (!S_ISDIR(st.st_mode)) return NO;
                candidate=[lineages stringByAppendingPathComponent:directoryIdentifier];
                if (lstat([candidate fileSystemRepresentation],&st)==0 || errno!=ENOENT) return NO;
            }
        }
    }
    NSString *retainedWorkspace =
        PCTaskHistoryCanonicalPath(manifestWorkspace);
    return ([retainedWorkspace length] > 0U &&
        [retainedWorkspace isEqualToString:workspaceRoot]);
}

static NSInteger PCTaskHistoryCompare(
    id left,
    id right,
    void *context)
{
    (void)context;

    id rawLeftDate = [left objectForKey:@"startedAt"];
    id rawRightDate = [right objectForKey:@"startedAt"];
    NSDate *leftDate = ([rawLeftDate isKindOfClass:[NSDate class]]
        ? (NSDate *)rawLeftDate : nil);
    NSDate *rightDate = ([rawRightDate isKindOfClass:[NSDate class]]
        ? (NSDate *)rawRightDate : nil);

    if (leftDate == nil && rightDate == nil)
        return NSOrderedSame;

    if (leftDate == nil)
        return NSOrderedDescending;

    if (rightDate == nil)
        return NSOrderedAscending;

    return [rightDate compare:leftDate];
}

/* ------------------------------------------------------------------ *
 * RC582 X2: investigation-wide export helpers.  Read-only over the copied files; the result is a diagnostic status that nothing in
 * Pantheon reads back.
 * ------------------------------------------------------------------ */
static BOOL PCTaskHistoryAtRestRecord(NSDictionary *manifest)
{
    id archiveInfo=[manifest objectForKey:@"historyArchive"];
    return ([archiveInfo isKindOfClass:[NSDictionary class]] && [[archiveInfo objectForKey:@"recordClosed"] respondsToSelector:@selector(boolValue)] &&
        [[archiveInfo objectForKey:@"recordClosed"] boolValue]);
}

static unsigned long long PCTaskHistoryUnsignedValue(id value)
{
    return ([value respondsToSelector:@selector(unsignedLongLongValue)] ? [value unsignedLongLongValue] : 0ULL);
}

static double PCTaskHistoryUnixTime(id value)
{
    return ([value isKindOfClass:[NSDate class]] ? [(NSDate *)value timeIntervalSince1970] : 0.0);
}

/* Non-projected task records have no canonical conductor history to verify. */
static NSDictionary *PCTaskHistoryStagedTaskReport(NSString *taskIdentifier, NSString *exportName, NSDictionary *manifest)
{
    NSMutableDictionary *report=[NSMutableDictionary dictionaryWithObjectsAndKeys:taskIdentifier,@"task_identifier",exportName,@"folder",
        ([[manifest objectForKey:@"state"] isKindOfClass:[NSString class]] ? [manifest objectForKey:@"state"] : @"UNKNOWN"),@"state",
        [NSNumber numberWithBool:PCTaskHistoryAtRestRecord(manifest)],@"at_rest",[NSNumber numberWithBool:NO],@"accounted",[NSNumber numberWithBool:NO],@"complete",
        [NSArray arrayWithObject:@"CONDUCTOR_STORE_MISSING"],@"incomplete_reasons",
        [NSNumber numberWithDouble:PCTaskHistoryUnixTime([manifest objectForKey:@"startedAt"])],@"started_unix",
        [NSNumber numberWithDouble:PCTaskHistoryUnixTime([manifest objectForKey:@"finishedAt"])],@"finished_unix",nil];
    if ([[manifest objectForKey:@"startedAt"] isKindOfClass:[NSDate class]]) [report setObject:[[manifest objectForKey:@"startedAt"] description] forKey:@"started"];
    if ([[manifest objectForKey:@"finishedAt"] isKindOfClass:[NSDate class]]) [report setObject:[[manifest objectForKey:@"finishedAt"] description] forKey:@"finished"];
    if ([[manifest objectForKey:@"segmentIdentifier"] isKindOfClass:[NSString class]]) [report setObject:[manifest objectForKey:@"segmentIdentifier"] forKey:@"segment"];
    return report;
}

static NSDictionary *PCTaskHistoryConductorTaskReport(NSString *taskIdentifier, NSString *exportName,
                                                       NSDictionary *manifest, NSDictionary *conductor)
{
    NSMutableDictionary *report = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        taskIdentifier, @"task_identifier", exportName, @"folder",
        ([manifest objectForKey:@"state"] != nil ? [manifest objectForKey:@"state"] : @"UNKNOWN"), @"state",
        [NSNumber numberWithBool:(conductor != nil && [[conductor objectForKey:@"at_rest"] boolValue])], @"at_rest",
        [NSNumber numberWithBool:(conductor != nil && [[conductor objectForKey:@"store"] boolValue])], @"accounted",
        [NSNumber numberWithBool:(conductor != nil && [[conductor objectForKey:@"complete"] boolValue])], @"complete",
        (conductor != nil ? [conductor objectForKey:@"reasons"] : [NSArray arrayWithObject:@"CONDUCTOR_STORE_MISSING"]), @"incomplete_reasons",
        [NSNumber numberWithDouble:PCTaskHistoryUnixTime([manifest objectForKey:@"startedAt"])], @"started_unix",
        [NSNumber numberWithDouble:PCTaskHistoryUnixTime([manifest objectForKey:@"finishedAt"])], @"finished_unix", nil];
    if ([[manifest objectForKey:@"segmentIdentifier"] isKindOfClass:[NSString class]])
        [report setObject:[manifest objectForKey:@"segmentIdentifier"] forKey:@"segment"];
    return report;
}

/* Copy an owned regular entry without following a replaced final component. */
static BOOL PCTaskHistoryCopyConductorFile(int directoryFD, NSString *name, const struct stat *before, NSString *destination)
{
    const char *entryName = [name fileSystemRepresentation];
    int out, status = 0; pid_t child, waited;
    BOOL ok;
    uid_t owner = getuid();
    if (directoryFD < 0 || entryName == NULL || strchr(entryName, '/') != NULL ||
        strcmp(entryName, ".") == 0 || strcmp(entryName, "..") == 0) return NO;
    out = open([destination fileSystemRepresentation], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (out < 0) return NO;
    child = fork();
    if (child == 0) {
        struct stat opened, after; unsigned char buffer[65536];
        off_t total = 0; int in;
        if (fchdir(directoryFD) != 0) _exit(1);
        in = open(entryName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        if (in < 0 || fstat(in, &opened) != 0 || !S_ISREG(opened.st_mode) || opened.st_uid != owner ||
            opened.st_nlink != 1 || opened.st_dev != before->st_dev || opened.st_ino != before->st_ino) _exit(1);
        for (;;) {
            ssize_t n = read(in, buffer, sizeof(buffer)); size_t offset = 0;
            if (n < 0) { if (errno == EINTR) continue; _exit(1); }
            if (n == 0) break;
            total += n;
            while (offset < (size_t)n) {
                ssize_t w = write(out, buffer + offset, (size_t)n - offset);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) _exit(1);
                offset += (size_t)w;
            }
        }
        if (fstat(in, &after) != 0 || after.st_ino != opened.st_ino || after.st_dev != opened.st_dev ||
            after.st_size != opened.st_size || total != opened.st_size ||
            after.st_mtimespec.tv_sec != opened.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec != opened.st_mtimespec.tv_nsec ||
            after.st_ctimespec.tv_sec != opened.st_ctimespec.tv_sec || after.st_ctimespec.tv_nsec != opened.st_ctimespec.tv_nsec) _exit(1);
        if (close(in) != 0 || close(out) != 0) _exit(1);
        _exit(0);
    }
    do { waited = (child > 0 ? waitpid(child, &status, 0) : -1); } while (waited < 0 && errno == EINTR && child > 0);
    ok = (child > 0 && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if (close(out) != 0) ok = NO;
    if (!ok) unlink([destination fileSystemRepresentation]);
    return ok;
}

/* Copy the original coherent S1 records after validating each exact revision. */
static BOOL PCTaskHistoryStageIntent(NSString *historyRoot, NSString *lineage, NSString *staging)
{
    char path[PC_LN_PATH_MAX]; unsigned long latest=0UL, revision;
    size_t length=0U; pc_ln_status status;
    NSString *source, *destination; int directory=-1; BOOL ok=NO;
    NSFileManager *fm=[NSFileManager defaultManager];
    status=pc_ln_intent_read_latest([historyRoot fileSystemRepresentation],[lineage UTF8String],NULL,0U,&length,&latest);
    if (status!=PC_LN_INVALID_ARGUMENT || latest==0UL || length==0U || length>8U*1024U*1024U ||
        pc_ln_lineage_subpath([historyRoot fileSystemRepresentation],[lineage UTF8String],"intent",path,sizeof(path))!=PC_LN_OK) return NO;
    source=[NSString stringWithUTF8String:path]; destination=[staging stringByAppendingPathComponent:@"intent"];
    if (source==nil || ![fm createDirectoryAtPath:destination withIntermediateDirectories:NO attributes:nil error:NULL]) return NO;
    directory=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (directory<0) return NO;
    ok=YES;
    for (revision=1UL;revision<=latest && revision!=0UL;revision++) {
        size_t needed=0U, actual=0U; void *body=NULL; struct stat st;
        NSString *name=[NSString stringWithFormat:@"%06lu",revision];
        NSString *src=[source stringByAppendingPathComponent:name], *dst=[destination stringByAppendingPathComponent:name];
        char left[PC_PAGE_MIN_BYTES+1U], right[PC_PAGE_MIN_BYTES+1U]; pc_page_info a,b;
        status=pc_ln_intent_read_revision([historyRoot fileSystemRepresentation],[lineage UTF8String],revision,NULL,0U,&needed);
        if (status==PC_LN_NOT_FOUND) { if (revision==1UL) { ok=NO; break; } continue; }
        if (status!=PC_LN_INVALID_ARGUMENT || needed==0U || needed>8U*1024U*1024U || (body=malloc(needed))==NULL) { ok=NO; break; }
        status=pc_ln_intent_read_revision([historyRoot fileSystemRepresentation],[lineage UTF8String],revision,body,needed,&actual);
        free(body);
        if (status!=PC_LN_OK || actual!=needed || lstat([src fileSystemRepresentation],&st)!=0 ||
            !PCTaskHistoryCopyConductorFile(directory,name,&st,dst) ||
            pc_page_read([src fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,left,sizeof(left),&a)!=PC_PAGE_OK ||
            pc_page_read([dst fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,right,sizeof(right),&b)!=PC_PAGE_OK ||
            a.total_bytes!=b.total_bytes || strcmp(a.sha256,b.sha256)!=0) { ok=NO; break; }
    }
    (void)close(directory);
    return ok;
}

static BOOL PCTaskHistoryConductorTemporary(NSString *name)
{
    const char *s=[name UTF8String], *mark, *number, *p; char *end; long pid;
    if (s==NULL) return NO;
    if (strncmp(s,"notebook-stage-",15U)==0 && strlen(s)==21U) {
        for (p=s+15; *p; p++)
            if (!((*p>='A' && *p<='Z') || (*p>='a' && *p<='z') || (*p>='0' && *p<='9'))) return NO;
        return YES;
    }
    if (*s!='.') return NO;
    mark=strstr(s,".tmp.");
    if (mark==NULL) mark=strstr(s,".new.");
    if (mark==NULL || mark==s+1) return NO;
    number=mark+5; p=number;
    while (*p>='0' && *p<='9') p++;
    if (p==number || *p!='.') return NO;
    errno=0; pid=strtol(number,&end,10);
    if (errno!=0 || end!=p || pid<=0) return NO;
    number=++p;
    while ((*p>='0' && *p<='9') || (*p>='a' && *p<='f')) p++;
    if (p==number) return NO;
    return (*p=='\0' || (strncmp(mark,".new.",5U)==0 && strcmp(p,".tmp")==0));
}

/* These producer names carry the committed turn ordinal. */
static BOOL PCTaskHistoryConductorOrdinal(NSString *name, unsigned long *ordinal)
{
    const char *s = [name UTF8String];
    unsigned long value; unsigned int index; char extra;
    BOOL valid = NO;
    if (s == NULL) return NO;
    if (sscanf(s, "turn-%lu-rec%c", &value, &extra) == 1)
        valid = [name isEqualToString:[NSString stringWithFormat:@"turn-%06lu-rec", value]];
    else if (sscanf(s, "supervisor-%lu-rec%c", &value, &extra) == 1)
        valid = [name isEqualToString:[NSString stringWithFormat:@"supervisor-%06lu-rec", value]];
    else if (sscanf(s, "decision-%lu-json%c", &value, &extra) == 1)
        valid = [name isEqualToString:[NSString stringWithFormat:@"decision-%06lu-json", value]];
    else if (sscanf(s, "result-%lu-%u-json%c", &value, &index, &extra) == 2)
        valid = [name isEqualToString:[NSString stringWithFormat:@"result-%06lu-%02u-json", value, index]];
    else if (sscanf(s, "nbpre-%lu-%u-rec%c", &value, &index, &extra) == 2)
        valid = (index<32U && [name isEqualToString:[NSString stringWithFormat:@"nbpre-%06lu-%02u-rec", value, index]]);
    else if (sscanf(s, "nbhistory-%lu-%u-rec%c", &value, &index, &extra) == 2)
        valid = (index<32U && [name isEqualToString:[NSString stringWithFormat:@"nbhistory-%06lu-%02u-rec", value, index]]);
    else if (sscanf(s, "nbov-%lu-%u-rec%c", &value, &index, &extra) == 2)
        valid = (index<32U && [name isEqualToString:[NSString stringWithFormat:@"nbov-%06lu-%02u-rec", value, index]]);
    if (!valid) return NO;
    *ordinal = value;
    return YES;
}

/* Stage one lineage's canonical conductor history, then verify the staged bytes. */
/* Historical conductor records retain their original workspace path. */
static NSString *PCTaskHistoryHistoricalWorkspacePath(NSString *path)
{
    NSString *probe, *resolved; NSMutableArray *suffix; struct stat st;
    if (![path isKindOfClass:[NSString class]] || ![path isAbsolutePath]) return nil;
    probe=[path stringByStandardizingPath]; suffix=[NSMutableArray array];
    while (lstat([probe fileSystemRepresentation],&st)!=0) {
        NSString *parent;
        if (errno!=ENOENT || [probe isEqual:@"/"]) return nil;
        [suffix addObject:[probe lastPathComponent]];
        parent=[probe stringByDeletingLastPathComponent];
        if ([parent length]==0U || [parent isEqual:probe]) return nil;
        probe=parent;
    }
    resolved=[probe stringByResolvingSymlinksInPath];
    for (NSInteger i=(NSInteger)[suffix count]-1; i>=0; i--) resolved=[resolved stringByAppendingPathComponent:[suffix objectAtIndex:(NSUInteger)i]];
    return [resolved stringByStandardizingPath];
}

static BOOL PCTaskHistoryWorkspaceBinding(NSString *recorded, NSString *workspace)
{
    NSString *failure=nil; NSArray *previous; NSEnumerator *enumerator; NSDictionary *entry;
    if (![recorded isKindOfClass:[NSString class]] || ![recorded isAbsolutePath]) return NO;
    if ([PCTaskHistoryCanonicalPath(recorded) isEqual:PCTaskHistoryCanonicalPath(workspace)]) return YES;
    previous=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspace failure:&failure];
    if (previous==nil || failure!=nil) return NO;
    enumerator=[previous objectEnumerator];
    while ((entry=[enumerator nextObject])!=nil)
        if ([PCTaskHistoryHistoricalWorkspacePath([entry objectForKey:@"canonicalWorkspaceRoot"]) isEqual:PCTaskHistoryHistoricalWorkspacePath(recorded)]) return YES;
    return NO;
}

static BOOL PCTaskHistoryOwnerHoldsLineage(id owner, NSString *lineage)
{
    NSDictionary *snapshot; id identifier;
    if (owner==nil) return NO;
    if (![owner respondsToSelector:@selector(hasExecutionCustody)] || ![owner respondsToSelector:@selector(taskPresentationSnapshot)]) return YES;
    if (![owner hasExecutionCustody]) return NO;
    snapshot=[owner taskPresentationSnapshot]; identifier=[snapshot objectForKey:@"task_identifier"];
    return (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U || [identifier isEqual:lineage]);
}

static BOOL PCTaskHistoryTerminalReceiptValid(NSString *source, NSString *destination, NSString *name, const pc_cond_record *record, unsigned long cursor)
{
    NSString *sourcePath=PCWorkspaceIdentityRegularChild(source,name,NO), *stagedPath=PCWorkspaceIdentityRegularChild(destination,name,NO);
    char original[4097], staged[4097], tail, state[16]; pc_page_info sourceInfo, stagedInfo; unsigned int turn=0U;
    if (sourcePath==nil || stagedPath==nil ||
        pc_page_read([sourcePath fileSystemRepresentation],NULL,NULL,4096U,original,sizeof(original),&sourceInfo)!=PC_PAGE_OK ||
        pc_page_read([stagedPath fileSystemRepresentation],NULL,NULL,4096U,staged,sizeof(staged),&stagedInfo)!=PC_PAGE_OK ||
        sourceInfo.total_bytes==0U || sourceInfo.total_bytes>=sizeof(original) || sourceInfo.total_bytes!=stagedInfo.total_bytes ||
        strcmp(sourceInfo.sha256,stagedInfo.sha256)!=0) return NO;
    if (record->end_reason==PC_END_USER) {
        char canonical[128]; int consumed=0, length;
        if (sscanf(staged,"user-end-v1\nstate=%15[A-Z]\nturns=%u\n%n",state,&turn,&consumed)!=2 ||
            consumed!=(int)stagedInfo.total_bytes ||
            (strcmp(state,"ACTIVE") && strcmp(state,"WAITING") && strcmp(state,"PAUSED")) || turn>cursor) return NO;
        length=snprintf(canonical,sizeof(canonical),"user-end-v1\nstate=%s\nturns=%u\n",state,turn);
        return (length==consumed && memcmp(canonical,staged,(size_t)consumed)==0);
    }
    /* 13 Dec (owner): a Development task that finishes its work ends by assignment (PC_END_RESERVED) with the same
     * "TERMINAL v1" terminal-rec as a concluded Investigation; it was never recognised, so every finished Development task
     * exported as incomplete. */
    if (record->end_reason==PC_END_CONCLUDED || record->end_reason==PC_END_RESERVED) {
        NSString *receipt=[[[NSString alloc] initWithBytes:staged length:stagedInfo.total_bytes encoding:NSUTF8StringEncoding] autorelease];
        NSArray *lines=[receipt componentsSeparatedByString:@"\n"];
        NSString *outcome, *fingerprint, *basis, *identity; pc_term_outcome kind;
        const char *line=strstr(staged,"\nturn=");
        if ([lines count]!=6U || ![[lines objectAtIndex:0] isEqual:@"TERMINAL v1"] ||
            ![[lines objectAtIndex:1] hasPrefix:@"outcome="] || ![[lines objectAtIndex:2] hasPrefix:@"basis_fingerprint="] ||
            ![[lines objectAtIndex:3] hasPrefix:@"basis_record="]) return NO;
        outcome=[[lines objectAtIndex:1] substringFromIndex:8U]; fingerprint=[[lines objectAtIndex:2] substringFromIndex:18U];
        basis=[[lines objectAtIndex:3] substringFromIndex:13U]; kind=pc_term_outcome_from_name([outcome UTF8String]);
        identity=[NSString stringWithFormat:@"terminal-rec:%@:%@",outcome,fingerprint];
        return ([fingerprint length]>0U && [identity isEqual:[NSString stringWithUTF8String:record->end_receipt]] &&
            pc_term_receipt_matches(staged,kind,[fingerprint UTF8String],[basis UTF8String]) &&
            line!=NULL && sscanf(line,"\nturn=%u%c",&turn,&tail)==2 && tail=='\n' && turn==cursor);
    }
    return NO;
}

/* Recheck the same settled record and receipt after the final cursor observation. */
static BOOL PCTaskHistorySettlementStillBound(NSString *history, NSString *lineage, NSString *staging, unsigned long cursor)
{
    char resolved[PC_LN_PATH_MAX], left[PC_PAGE_MIN_BYTES+1U], right[PC_PAGE_MIN_BYTES+1U];
    pc_page_info a, b; pc_cond_record record;
    NSString *source, *destination, *srcRecord, *dstRecord, *terminalName=nil;
    if (history==nil || lineage==nil || pc_ln_lineage_subpath([history fileSystemRepresentation],[lineage UTF8String],"conductor",resolved,sizeof(resolved))!=PC_LN_OK) return NO;
    source=[NSString stringWithUTF8String:resolved]; destination=[staging stringByAppendingPathComponent:@"conductor"];
    srcRecord=PCWorkspaceIdentityRegularChild(source,@"investigation",NO);
    dstRecord=PCWorkspaceIdentityRegularChild(destination,@"investigation",NO);
    if (srcRecord==nil || dstRecord==nil ||
        pc_page_read([srcRecord fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,left,sizeof(left),&a)!=PC_PAGE_OK ||
        pc_page_read([dstRecord fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,right,sizeof(right),&b)!=PC_PAGE_OK ||
        a.total_bytes!=b.total_bytes || strcmp(a.sha256,b.sha256)!=0 ||
        pc_cond_record_read([dstRecord fileSystemRepresentation],&record)!=PC_IO_OK || record.state!=PC_ST_ENDED) return NO;
    if (record.end_reason==PC_END_USER)
        terminalName=(record.last_reentry_uin==0U ? @"user-end-rec" : [NSString stringWithFormat:@"user-end-after-uin-%04u-rec",record.last_reentry_uin]);
    else if (record.end_reason==PC_END_CONCLUDED || record.end_reason==PC_END_RESERVED) terminalName=@"terminal-rec";
    return (terminalName!=nil && PCTaskHistoryTerminalReceiptValid(source,destination,terminalName,&record,cursor));
}

static NSDictionary *PCTaskHistoryStageConductorRecords(NSString *historyRoot, NSString *lineage, NSString *workspace, NSString *staging, id exportOwner, pc_ln_cursor *cursorOut, pc_ln_status *cursorStatusOut)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray *reasons = [NSMutableArray array], *refused = [NSMutableArray array];
    NSMutableArray *uncommitted = [NSMutableArray array], *unclassified = [NSMutableArray array], *diagnosticsCopied = [NSMutableArray array], *temporary = [NSMutableArray array];
    NSMutableArray *captureRecords = [NSMutableArray array]; /* CC-9: diagnostic captures, not committed turns. */
    NSMutableArray *missingTurns = [NSMutableArray array], *unverifiedTurns=[NSMutableArray array], *missingDecisions = [NSMutableArray array], *unverifiedDecisions = [NSMutableArray array];
    NSMutableArray *missingResults = [NSMutableArray array], *badDigests = [NSMutableArray array], *notRetained = [NSMutableArray array];
    NSString *destination = [staging stringByAppendingPathComponent:@"conductor"], *diagnostics = [staging stringByAppendingPathComponent:@"uncommitted-diagnostics"], *source = nil;
    BOOL diagnosticsReady=NO;
    NSString *parent = historyRoot, *component;
    NSArray *components = [NSArray arrayWithObjects:@"Stage16", @"Lineages", lineage, @"conductor", nil];
    pc_ln_cursor start, end;
    pc_cond_record ownerRecord;
    BOOL ownerRecordOK=NO;
    pc_ln_status startStatus = PC_LN_IO_ERROR, endStatus = PC_LN_IO_ERROR;
    unsigned long cursor = 0UL, calls = 0UL, present = 0UL, unbound = 0UL, recovered = 0UL, t;
    BOOL atRest = NO, cursorOK = NO, storeOK = YES, settlementOK=NO;
    char resolved[PC_LN_PATH_MAX];
    struct stat directoryBefore, directoryAfter;
    NSEnumerator *componentEnumerator = [components objectEnumerator];
    memset(&start,0,sizeof(start)); memset(&end,0,sizeof(end));
    if (![fm createDirectoryAtPath:destination withIntermediateDirectories:NO attributes:nil error:NULL]) storeOK = NO;
    while (storeOK && (component = [componentEnumerator nextObject]) != nil) {
        struct stat st;
        parent = [parent stringByAppendingPathComponent:component];
        if (lstat([parent fileSystemRepresentation], &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) storeOK = NO;
    }
    if (storeOK && pc_ln_lineage_subpath([historyRoot fileSystemRepresentation], [lineage UTF8String], "conductor", resolved, sizeof(resolved)) == PC_LN_OK &&
        lstat(resolved, &directoryBefore) == 0 && S_ISDIR(directoryBefore.st_mode)) source = [NSString stringWithUTF8String:resolved];
    if (source == nil) {
        [reasons addObject:@"CONDUCTOR_STORE_MISSING"];
    } else {
        DIR *directory;
        struct dirent *entry;
        memset(&start, 0, sizeof(start)); memset(&end, 0, sizeof(end));
        startStatus = pc_ln_cursor_read([historyRoot fileSystemRepresentation], [lineage UTF8String], &start);
        if (startStatus == PC_LN_OK) { cursor = start.turn; cursorOK = YES; }
        else if (startStatus == PC_LN_NOT_FOUND && pc_ln_lineage_validate([historyRoot fileSystemRepresentation], [lineage UTF8String]) == PC_LN_OK) cursorOK = YES;
        if (!cursorOK || cursor > UINT_MAX) { cursorOK = NO; [reasons addObject:@"CONDUCTOR_CURSOR_UNREADABLE"]; }
        directory = opendir([source fileSystemRepresentation]);
        if (directory == NULL) [reasons addObject:@"CONDUCTOR_STORE_UNREADABLE"];
        else {
            struct stat openedDirectory;
            BOOL directoryValid = (fstat(dirfd(directory), &openedDirectory) == 0 && S_ISDIR(openedDirectory.st_mode) &&
                openedDirectory.st_uid == getuid() && openedDirectory.st_dev == directoryBefore.st_dev && openedDirectory.st_ino == directoryBefore.st_ino);
            if (!directoryValid) [reasons addObject:@"CONDUCTOR_STORE_CHANGED"];
            while (directoryValid) {
                NSAutoreleasePool *entryPool = [[NSAutoreleasePool alloc] init];
                NSString *name;
                unsigned long ordinal = 0UL;
                struct stat entryStat;
                errno = 0; entry = readdir(directory);
                if (entry == NULL) {
                    if (errno != 0) [reasons addObject:@"CONDUCTOR_STORE_UNREADABLE"];
                    [entryPool release]; break;
                }
                name = [NSString stringWithUTF8String:entry->d_name];
                if (name == nil) [refused addObject:@"(non-UTF8 entry)"];
                else if (![name isEqualToString:@"."] && ![name isEqualToString:@".."]) {
                    if (PCTaskHistoryConductorTemporary(name)) [temporary addObject:name];
                    else if (lstat([[source stringByAppendingPathComponent:name] fileSystemRepresentation], &entryStat) != 0 ||
                        !S_ISREG(entryStat.st_mode) || entryStat.st_uid != getuid() || entryStat.st_nlink != 1) [refused addObject:name];
                    else if (PCTaskHistoryConductorOrdinal(name, &ordinal) && (!cursorOK || ordinal > cursor)) {
                        [(cursorOK ? uncommitted : unclassified) addObject:name];
                        if (!diagnosticsReady) diagnosticsReady=[fm createDirectoryAtPath:diagnostics withIntermediateDirectories:NO attributes:nil error:NULL];
                        if (diagnosticsReady && PCTaskHistoryCopyConductorFile(dirfd(directory),name,&entryStat,[diagnostics stringByAppendingPathComponent:name])) [diagnosticsCopied addObject:name];
                        else [refused addObject:name];
                    }
                    else if (!PCTaskHistoryCopyConductorFile(dirfd(directory), name, &entryStat, [destination stringByAppendingPathComponent:name])) [refused addObject:name];
                    else if ([name hasPrefix:@"request-catalogue-"] || ([name hasPrefix:@"request-"] && [name hasSuffix:@"-json"])) [captureRecords addObject:name]; /* CC-9 */
                }
                [entryPool release];
            }
            if (directoryValid && ([uncommitted count]>0U || [unclassified count]>0U) && diagnosticsReady) {
                struct stat hostStat; NSString *hostName=@"investigation";
                if (lstat([[source stringByAppendingPathComponent:hostName] fileSystemRepresentation],&hostStat)!=0 ||
                    !S_ISREG(hostStat.st_mode) || hostStat.st_uid!=getuid() || hostStat.st_nlink!=1 ||
                    !PCTaskHistoryCopyConductorFile(dirfd(directory),hostName,&hostStat,[diagnostics stringByAppendingPathComponent:@"host-investigation-rec"]))
                    [refused addObject:@"host-investigation-rec"];
                else [diagnosticsCopied addObject:@"host-investigation-rec"];
            }
            if (directoryValid && (fstat(dirfd(directory), &directoryAfter) != 0 || directoryAfter.st_mtimespec.tv_sec != openedDirectory.st_mtimespec.tv_sec ||
                directoryAfter.st_mtimespec.tv_nsec != openedDirectory.st_mtimespec.tv_nsec || directoryAfter.st_ctimespec.tv_sec != openedDirectory.st_ctimespec.tv_sec ||
                directoryAfter.st_ctimespec.tv_nsec != openedDirectory.st_ctimespec.tv_nsec)) [reasons addObject:@"CONDUCTOR_STORE_CHANGED"];
            closedir(directory);
        }
        if ([refused count] > 0U) [reasons addObject:@"CONDUCTOR_ENTRIES_REFUSED"];
        if (lstat([source fileSystemRepresentation], &directoryAfter) != 0 || directoryAfter.st_dev != directoryBefore.st_dev || directoryAfter.st_ino != directoryBefore.st_ino)
            [reasons addObject:@"CONDUCTOR_STORE_CHANGED"];
        ownerRecordOK=(pc_cond_record_read([[destination stringByAppendingPathComponent:@"investigation"] fileSystemRepresentation],&ownerRecord)==PC_IO_OK);
        if (cursorOK) for (t = 1UL; t != 0UL && t <= cursor; t++) {
            NSAutoreleasePool *turnPool = [[NSAutoreleasePool alloc] init];
            NSString *turnName = [NSString stringWithFormat:@"turn-%06lu-rec", t];
            NSString *turnPath = [destination stringByAppendingPathComponent:turnName];
            char *bodyBytes=NULL, *decisionBytes=NULL; size_t bodyLength=0U, decisionLength=0U;
            NSString *decisionName=[NSString stringWithFormat:@"decision-%06lu-json",t], *decisionPath=[destination stringByAppendingPathComponent:decisionName];
            int bodyStatus=pc_fs_read_bounded([turnPath fileSystemRepresentation],4U*1024U*1024U,&bodyBytes,&bodyLength);
            int decisionStatus=pc_fs_read_bounded([decisionPath fileSystemRepresentation],96U*1024U*1024U,&decisionBytes,&decisionLength);
            NSString *body=(bodyStatus==0 ? [[[NSString alloc] initWithBytes:bodyBytes length:bodyLength encoding:NSUTF8StringEncoding] autorelease] : nil);
            NSData *decisionData=(decisionStatus==0 ? [NSData dataWithBytes:decisionBytes length:decisionLength] : nil);
            NSString *decisionText=(decisionData!=nil ? [[[NSString alloc] initWithData:decisionData encoding:NSUTF8StringEncoding] autorelease] : nil);
            id decision=(decisionData!=nil ? [PCJSON parseJSONData:decisionData error:NULL] : nil);
            NSDictionary *facts=((decisionStatus==0 && [decision isKindOfClass:[NSDictionary class]]) || decisionStatus==1 ? [PCConductor exportFactsForCommittedTurnBody:body turn:(unsigned int)t decision:decision] : nil);
            free(bodyBytes); free(decisionBytes);
            if(bodyStatus==1) [missingTurns addObject:turnName];
            else if(bodyStatus!=0 || body==nil || (decisionStatus==0 && facts==nil)) [unverifiedTurns addObject:turnName];
            if(decisionStatus==1) { if(facts==nil || [[facts objectForKey:@"decision"] boolValue]) [missingDecisions addObject:decisionName]; }
            else if(decisionStatus!=0 || ![decision isKindOfClass:[NSDictionary class]]) [unverifiedDecisions addObject:decisionName];
            if (facts != nil) {
                unsigned int i, n=[[facts objectForKey:@"call_count"] unsignedIntValue];
                NSString *supervisor=[facts objectForKey:@"supervisor_digest"];
                if ([supervisor isKindOfClass:[NSString class]] && [supervisor length]>0U) {
                    NSString *supervisorPath=[destination stringByAppendingPathComponent:[NSString stringWithFormat:@"supervisor-%06lu-rec",t]];
                    pc_cond_record checked; pc_page_info info; char page[PC_PAGE_MIN_BYTES+1U];
                    if (pc_cond_record_read([supervisorPath fileSystemRepresentation],&checked)!=PC_IO_OK ||
                        pc_page_read([supervisorPath fileSystemRepresentation],[supervisor UTF8String],NULL,PC_PAGE_MIN_BYTES,page,sizeof(page),&info)!=PC_PAGE_OK)
                        [reasons addObject:[NSString stringWithFormat:@"SUPERVISOR_UNVERIFIED: %lu",t]];
                }
                {
                    NSEnumerator *events=[[facts objectForKey:@"ref_events"] objectEnumerator]; NSDictionary *event;
                    while ((event=[events nextObject])!=nil) {
                        NSString *ref=[event objectForKey:@"ref"], *marker=[event objectForKey:@"id"], *path=nil;
                        unsigned int refTurn=0U, refCall=0U; char extra; char *bytes=NULL; size_t length=0U; id entry=nil;
                        if (![ref isKindOfClass:[NSString class]] || ![ref hasPrefix:@"nbov-"]) continue;
                        if (sscanf([ref UTF8String],"nbov-%u-%u-rec%c",&refTurn,&refCall,&extra)==2 && refTurn>0U && refTurn<=cursor && refCall<32U &&
                            [ref isEqual:[NSString stringWithFormat:@"nbov-%06u-%02u-rec",refTurn,refCall]])
                            path=PCWorkspaceIdentityRegularChild(destination,ref,NO);
                        if (path!=nil && pc_fs_read_bounded([path fileSystemRepresentation],4U*1024U*1024U,&bytes,&length)==0) {
                            NSData *data=[NSData dataWithBytes:bytes length:length]; entry=[PCJSON parseJSONData:data error:NULL];
                        }
                        free(bytes);
                        if (![entry isKindOfClass:[NSDictionary class]] || ![marker isKindOfClass:[NSString class]] ||
                            ![[marker substringFromIndex:MIN([marker length],(NSUInteger)6U)] isEqual:[entry objectForKey:@"identifier"]] ||
                            ![marker hasPrefix:@"nbrev-"] || ![[entry objectForKey:@"text"] isKindOfClass:[NSString class]] || ![[entry objectForKey:@"reason"] isKindOfClass:[NSString class]])
                            [reasons addObject:[NSString stringWithFormat:@"NOTEBOOK_OVERFLOW_MISSING_OR_INVALID: %@",ref]];
                        /* No existing staged-owner receipt proves this entry's exact committed bytes. */
                        [reasons addObject:[NSString stringWithFormat:@"NOTEBOOK_OVERFLOW_BINDING_UNVERIFIED: %@",ref]];
                    }
                }
                calls += n; if ([[facts objectForKey:@"recovered"] boolValue]) recovered++;
                for (i = 0U; i < n; i++) {
                    NSString *key = [NSString stringWithFormat:@"%u", i];
                    NSString *name = [NSString stringWithFormat:@"result-%06lu-%02u-json", t, i];
                    NSString *path = [destination stringByAppendingPathComponent:name];
                    NSDictionary *binding = [[facts objectForKey:@"digests"] objectForKey:key];
                    NSArray *decisionCalls=[[facts objectForKey:@"decision_object"] objectForKey:@"calls"];
                    NSDictionary *call=([decisionCalls isKindOfClass:[NSArray class]] && i<[decisionCalls count] ? [decisionCalls objectAtIndex:i] : nil);
                    NSString *tool=([call isKindOfClass:[NSDictionary class]] ? [call objectForKey:@"name"] : nil);
                    const char *toolBytes=([tool isKindOfClass:[NSString class]] ? [tool UTF8String] : NULL);
                    char callID[PC_COND_ID_MAX]; pc_call_fact journalFact;
                    char page[PC_PAGE_MIN_BYTES + 1U]; pc_page_info info; pc_page_status status;
                    snprintf(callID,sizeof(callID),"t%luc%u",t,i);
                    if (!ownerRecordOK || toolBytes==NULL || strlen(toolBytes)!=[tool lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || pc_calls_call_fact(&ownerRecord,[destination fileSystemRepresentation],callID,&journalFact)!=PC_IO_OK ||
                        journalFact.turn!=(unsigned int)t || strcmp(journalFact.tool,toolBytes)!=0 ||
                        (journalFact.state!=PC_CALL_DONE && journalFact.state!=PC_CALL_FAILED) ||
                        ![[PCConductor exportArgumentHashForDecisionText:decisionText index:i] isEqual:[NSString stringWithUTF8String:journalFact.args_sha256]])
                        [reasons addObject:[NSString stringWithFormat:@"CALL_JOURNAL_BINDING_UNVERIFIED: %@",[NSString stringWithUTF8String:callID]]];
                    if ([[facts objectForKey:@"retention_failed"] containsObject:key]) { [notRetained addObject:name]; continue; }
                    if (![fm fileExistsAtPath:path]) { [missingResults addObject:name]; continue; }
                    present++;
                    status = pc_page_read([path fileSystemRepresentation], (binding != nil ? [[binding objectForKey:@"sha256"] UTF8String] : NULL), NULL, PC_PAGE_MIN_BYTES, page, sizeof(page), &info);
                    if (status != PC_PAGE_OK || (binding != nil && info.total_bytes != [[binding objectForKey:@"bytes"] unsignedLongValue])) [badDigests addObject:name];
                    else if (binding == nil) unbound++;
                }
            }
            [turnPool release];
        }
        if ([missingTurns count]) [reasons addObject:@"TURN_RECORD_MISSING"];
        if ([unverifiedTurns count]) [reasons addObject:@"TURN_RECORD_UNVERIFIED"];
        if ([missingDecisions count]) [reasons addObject:@"DECISION_RECORD_MISSING"];
        if ([unverifiedDecisions count]) [reasons addObject:@"DECISION_RECORD_UNVERIFIED"];
        if ([missingResults count]) [reasons addObject:@"RESULT_MISSING"];
        if ([badDigests count]) [reasons addObject:@"RESULT_DIGEST_MISMATCH"];
        if (unbound > 0UL) [reasons addObject:@"RESULT_DIGEST_MISSING"];
        if ([notRetained count]) [reasons addObject:@"RESULT_NOT_RETAINED"];
        endStatus = pc_ln_cursor_read([historyRoot fileSystemRepresentation], [lineage UTF8String], &end);
        if (!cursorOK || endStatus != startStatus || (endStatus == PC_LN_OK && (end.turn != start.turn || end.epoch != start.epoch || strcmp(end.segment_id, start.segment_id) != 0)))
            [reasons addObject:@"CONDUCTOR_ADVANCED_DURING_EXPORT"];
        else {
            pc_cond_record record;
            NSString *stagedRecord = [destination stringByAppendingPathComponent:@"investigation"];
            NSString *sourceRecord = [source stringByAppendingPathComponent:@"investigation"];
            char a[PC_PAGE_MIN_BYTES + 1U], b[PC_PAGE_MIN_BYTES + 1U]; pc_page_info ai, bi;
            NSString *objective, *recordWorkspace;
            BOOL bindingOK = NO, bytesOK = NO, journalOK=NO;
            size_t pendingCalls=0U;
            if (pc_cond_record_read([stagedRecord fileSystemRepresentation], &record) == PC_IO_OK) {
                objective = [NSString stringWithUTF8String:record.objective];
                recordWorkspace = [NSString stringWithUTF8String:record.workspace];
                bindingOK = (record.investigation_id[0] != '\0' && objective != nil && recordWorkspace != nil &&
                    PCTaskHistoryWorkspaceBinding(recordWorkspace,workspace) &&
                    [objective isEqual:[NSString stringWithFormat:@"intent:%@#1",lineage]] &&
                    record.turns_used <= cursor);
            }
            bytesOK=(pc_page_read([stagedRecord fileSystemRepresentation], NULL, NULL, PC_PAGE_MIN_BYTES, a, sizeof(a), &ai) == PC_PAGE_OK &&
                pc_page_read([sourceRecord fileSystemRepresentation], NULL, NULL, PC_PAGE_MIN_BYTES, b, sizeof(b), &bi) == PC_PAGE_OK &&
                ai.total_bytes==bi.total_bytes && strcmp(ai.sha256, bi.sha256) == 0);
            if (!bindingOK) [reasons addObject:@"INVESTIGATION_BINDING_UNVERIFIED"];
            if (!bytesOK) [reasons addObject:@"INVESTIGATION_RECORD_CHANGED_OR_UNREADABLE"];
            if (bindingOK && cursorOK) {
                journalOK=(pc_calls_after_committed_turn(&record,[destination fileSystemRepresentation],(unsigned int)cursor,&pendingCalls)==PC_IO_OK && pendingCalls==0U);
                if (!journalOK) [reasons addObject:@"CALL_JOURNAL_UNVERIFIED"];
            }
            if (bindingOK && (record.sup.checkpoint_ref[0]!='\0' || record.sup.last_checkpoint!=0U)) {
                NSString *expected=[NSString stringWithFormat:@"checkpoint-%06u-pck",record.sup.last_checkpoint];
                NSString *reference=[NSString stringWithUTF8String:record.sup.checkpoint_ref];
                NSString *commission=[NSString stringWithFormat:@"intent:%@#1",lineage];
                pc_ckpt_payload *checkpoint=(pc_ckpt_payload *)calloc(1U,sizeof(*checkpoint));
                if (checkpoint==NULL || record.sup.last_checkpoint==0U || ![reference isEqual:expected] ||
                    pc_ckpt_read_file([[destination stringByAppendingPathComponent:expected] fileSystemRepresentation],checkpoint)!=PC_CKPT_OK ||
                    strcmp(checkpoint->investigation_id,record.investigation_id)!=0 || checkpoint->decision_count!=record.sup.last_checkpoint ||
                    ![[NSString stringWithUTF8String:checkpoint->commission.ref] isEqual:commission] || strcmp(checkpoint->accounting_ref,"investigation#accounting")!=0 ||
                    !cursorOK || checkpoint->committed_turn>cursor) [reasons addObject:@"CHECKPOINT_UNVERIFIED"];
                else {
                    unsigned int ri; unsigned long prior=1UL;
                    NSString *prefix=[NSString stringWithFormat:@"intent:%@#",lineage];
                    for (ri=0U;ri<checkpoint->n_revisions;ri++) {
                        NSString *ref=[NSString stringWithUTF8String:checkpoint->revisions[ri]], *number=([ref hasPrefix:prefix] ? [ref substringFromIndex:[prefix length]] : nil);
                        const char *digits=[number UTF8String]; char *endptr=NULL; unsigned long revision; size_t needed=0U;
                        NSString *item, *src, *dst; char pa[PC_PAGE_MIN_BYTES+1U], pb[PC_PAGE_MIN_BYTES+1U]; pc_page_info ia, ib;
                        errno=0; revision=(digits!=NULL ? strtoul(digits,&endptr,10) : 0UL);
                        item=[NSString stringWithFormat:@"%06lu",revision];
                        src=[[[historyRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"Stage16/Lineages/%@/intent",lineage]] stringByAppendingPathComponent:item] stringByStandardizingPath];
                        dst=[[staging stringByAppendingPathComponent:@"intent"] stringByAppendingPathComponent:item];
                        if (digits==NULL || endptr==digits || *endptr!='\0' || errno==ERANGE || revision<=prior || ![number isEqual:[NSString stringWithFormat:@"%lu",revision]] ||
                            pc_ln_intent_read_revision([historyRoot fileSystemRepresentation],[lineage UTF8String],revision,NULL,0U,&needed)!=PC_LN_INVALID_ARGUMENT ||
                            pc_page_read([src fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,pa,sizeof(pa),&ia)!=PC_PAGE_OK ||
                            pc_page_read([dst fileSystemRepresentation],NULL,NULL,PC_PAGE_MIN_BYTES,pb,sizeof(pb),&ib)!=PC_PAGE_OK || ia.total_bytes!=ib.total_bytes || strcmp(ia.sha256,ib.sha256)!=0)
                            [reasons addObject:[NSString stringWithFormat:@"INTENT_REVISION_UNVERIFIED: %@",(ref ?: @"invalid")]];
                        prior=revision;
                    }
                }
                if (checkpoint!=NULL && checkpoint->committed_turn==cursor && checkpoint->brief_source==PC_CKPT_SOURCE_UNAVAILABLE) [reasons addObject:@"BRIEF_BINDING_UNVERIFIED"];
                else if (checkpoint!=NULL && checkpoint->committed_turn==cursor && checkpoint->brief.ref[0]!='\0') {
                    char page[PC_PAGE_MIN_BYTES+1U]; pc_page_info info;
                    if (checkpoint->brief_source!=PC_CKPT_SOURCE_PRESENT || checkpoint->committed_turn!=cursor || strcmp(checkpoint->brief.ref,"notebook")!=0 ||
                        pc_page_read([[destination stringByAppendingPathComponent:@"notebook"] fileSystemRepresentation],checkpoint->brief.sha256,NULL,PC_PAGE_MIN_BYTES,page,sizeof(page),&info)!=PC_PAGE_OK)
                        [reasons addObject:@"BRIEF_BINDING_UNVERIFIED"];
                }
                free(checkpoint);
            }
            if (bindingOK && record.state==PC_ST_ENDED) {
                NSString *terminalName=nil;
                BOOL receiptOK=NO;
                if (record.end_reason==PC_END_USER)
                    terminalName=(record.last_reentry_uin==0U ? @"user-end-rec" : [NSString stringWithFormat:@"user-end-after-uin-%04u-rec",record.last_reentry_uin]);
                else if (record.end_reason==PC_END_CONCLUDED || record.end_reason==PC_END_RESERVED) terminalName=@"terminal-rec";
                receiptOK=(terminalName!=nil && PCTaskHistoryTerminalReceiptValid(source,destination,terminalName,&record,cursor));
                if (!receiptOK)
                    [reasons addObject:@"TERMINAL_RECEIPT_MISSING_OR_UNREADABLE"];
                settlementOK=(bindingOK && bytesOK && cursorOK && journalOK &&
                    receiptOK && !PCTaskHistoryOwnerHoldsLineage(exportOwner,lineage));
                if (!settlementOK) [reasons addObject:@"TERMINAL_BINDING_UNVERIFIED"];
            }
            atRest=(settlementOK && record.state==PC_ST_ENDED);
        }
    }
    if (!settlementOK) [reasons addObject:@"SCOPE_PUBLICATION_UNCONFIRMED"];
    if (cursorOut!=NULL) *cursorOut=end;
    if (cursorStatusOut!=NULL) *cursorStatusOut=endStatus;
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:(source != nil)], @"store", [NSNumber numberWithBool:atRest], @"at_rest",
        [NSNumber numberWithBool:YES], @"historical_resource_unverified",
        [NSNumber numberWithBool:([reasons count] == 0U)], @"complete", reasons, @"reasons",
        [NSNumber numberWithUnsignedLong:cursor], @"cursor_start", [NSNumber numberWithUnsignedLong:(endStatus == PC_LN_OK ? end.turn : 0UL)], @"cursor_end",
        [NSNumber numberWithUnsignedLong:cursor], @"turns_committed", [NSNumber numberWithUnsignedLong:calls], @"calls",
        [NSNumber numberWithUnsignedLong:present], @"results_present", [NSNumber numberWithUnsignedLong:unbound], @"results_unbound",
        [NSNumber numberWithUnsignedLong:recovered], @"recovered_turns", missingTurns, @"turn_records_missing", unverifiedTurns, @"turn_records_unverified", missingDecisions, @"decisions_missing", unverifiedDecisions, @"decisions_unverified",
        missingResults, @"results_missing", badDigests, @"results_digest_mismatch", notRetained, @"results_not_retained",
        captureRecords, @"capture_records", uncommitted, @"uncommitted_records", unclassified, @"cursor_unclassified_records", diagnosticsCopied, @"uncommitted_diagnostics_copied", temporary, @"ignored_temporary", refused, @"refused_entries", nil];
}

/* Copy one retained task directory into the staging folder: task.plist first (so the copied archive can only be newer than the
 * copied record's windows -- an entry moving from a window to the archive during the copy is in one of them), then the history
 * files, then the rest.  Only owned regular files and directories are copied, at every depth; a symlink or foreign entry is refused
 * (named), and a refused entry makes that task record incomplete in the export status. */
/* RC582 review L3: a subdirectory is copied only when everything inside it is a regular file or directory owned by this user
 * (no symlink, device or foreign entry anywhere below it). */
static BOOL PCTaskHistoryTreeIsPlain(NSString *directory)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator *walker = [fm enumeratorAtPath:directory];
    NSString *relative = nil;
    unsigned long me = (unsigned long)getuid();
    if (walker == nil) return NO;
    while ((relative = [walker nextObject]) != nil) {
        NSDictionary *attributes = [fm fileAttributesAtPath:[directory stringByAppendingPathComponent:relative] traverseLink:NO];
        NSString *type = [attributes objectForKey:NSFileType];
        if (attributes == nil || !([type isEqualToString:NSFileTypeRegular] || [type isEqualToString:NSFileTypeDirectory])) return NO;
        if ([[attributes objectForKey:NSFileOwnerAccountID] unsignedLongValue] != me) return NO;
    }
    return YES;
}

static BOOL PCTaskHistoryStageTaskDirectory(NSString *taskDirectory, NSString *destination, NSMutableArray *refused, NSString **errorText)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;
    NSMutableArray *ordered = [NSMutableArray arrayWithObject:@"task.plist"];
    NSArray *listed = [fm contentsOfDirectoryAtPath:taskDirectory error:&error];
    NSArray *names = [listed sortedArrayUsingSelector:@selector(compare:)];
    NSUInteger i;
    if (listed==nil) { if (errorText!=NULL) *errorText=([error localizedDescription] ?: @"The task directory could not be listed."); return NO; }
    for (i = 0U; i < [names count]; i++)
        if (![ordered containsObject:[names objectAtIndex:i]]) [ordered addObject:[names objectAtIndex:i]];
    if (![fm createDirectoryAtPath:destination withIntermediateDirectories:NO attributes:nil error:&error]) {
        if (errorText != NULL) *errorText = ([error localizedDescription] != nil ? [error localizedDescription] : @"The export folder could not be created.");
        return NO;
    }
    for (i = 0U; i < [ordered count]; i++) {
        NSString *name = [ordered objectAtIndex:i];
        NSDictionary *attributes = [fm fileAttributesAtPath:[taskDirectory stringByAppendingPathComponent:name] traverseLink:NO];
        NSString *type = [attributes objectForKey:NSFileType];
        NSString *source = nil;
        if (attributes == nil) continue;   /* not present (e.g. no archive yet) */
        if ([type isEqualToString:NSFileTypeRegular] || [type isEqualToString:NSFileTypeDirectory])
            source = PCTaskHistoryExistingOwnedDirectChild(taskDirectory, name, type);
        if ([source length] > 0U && [type isEqualToString:NSFileTypeDirectory] && !PCTaskHistoryTreeIsPlain(source)) source = nil;   /* RC582 review L3 */
        if ([source length] == 0U) { [refused addObject:name]; continue; }
        error = nil;
        if (![fm copyItemAtPath:source toPath:[destination stringByAppendingPathComponent:name] error:&error]) {
            int attempt;   /* RC582 X2: a live record is rewritten by an atomic replace; a copy that met the replace is retried */
            BOOL copied = NO;
            for (attempt = 0; attempt < 3 && !copied && [name isEqualToString:@"task.plist"]; attempt++) {
                usleep(50000);
                [fm removeItemAtPath:[destination stringByAppendingPathComponent:name] error:NULL];
                error = nil;
                copied = [fm copyItemAtPath:source toPath:[destination stringByAppendingPathComponent:name] error:&error];
            }
            if (copied) continue;
            if ([name isEqualToString:@"task.plist"]) {
                if (errorText != NULL) *errorText = ([error localizedDescription] != nil ? [error localizedDescription] : @"A task record could not be copied.");
                return NO;
            }
            [refused addObject:name];
        }
    }
    return YES;
}

/* A deterministic display order is not a claim of lineage chronology. */
static NSInteger PCTaskHistoryIdentifierOrder(id left, id right, void *context)
{
    NSDictionary *ranks=(NSDictionary *)context;
    NSNumber *a=[ranks objectForKey:[[left objectForKey:@"admittedManifest"] objectForKey:@"segmentIdentifier"]];
    NSNumber *b=[ranks objectForKey:[[right objectForKey:@"admittedManifest"] objectForKey:@"segmentIdentifier"]];
    if (a!=nil && b==nil) return NSOrderedAscending;
    if (a==nil && b!=nil) return NSOrderedDescending;
    if (a!=nil && b!=nil && [a unsignedIntegerValue]!=[b unsignedIntegerValue]) return ([a unsignedIntegerValue]<[b unsignedIntegerValue] ? NSOrderedAscending : NSOrderedDescending);
    return [[left objectForKey:@"taskIdentifier"] compare:[right objectForKey:@"taskIdentifier"]];
}

@interface PCTaskHistoryStore (Private)
- (NSString *)agentTasksRoot;
- (NSArray *)recentTasksWithLimit:(NSUInteger)limit requireContinuationAuthority:(BOOL)requireContinuationAuthority failure:(NSString **)failure;
@end

@implementation PCTaskHistoryStore

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];

    if (self) {
        _workspaceRoot =
            [[[[workspaceRoot stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath] copy];

        _workspaceIdentifier =
            [[PCWorkspaceIdentity
                incarnationIdentifierForWorkspaceRoot:_workspaceRoot
                                                 error:NULL] copy];
    }

    return self;
}

- (void)setExportOwner:(id)owner
{
    if (owner!=_exportOwner) { [_exportOwner release]; _exportOwner=[owner retain]; }
}

- (NSString *)agentTasksRoot
{
    if ([_workspaceIdentifier length] == 0)
        return nil;

    NSString *historyRoot =
        [PCWorkspaceIdentity
            historyRootForWorkspaceRoot:_workspaceRoot
                                  error:NULL];

    if ([historyRoot length] == 0U)
        return nil;

    return PCTaskHistoryExistingOwnedDirectChild(
        historyRoot,
        @"AgentTasks",
        NSFileTypeDirectory);
}


- (NSArray *)recentTasksWithLimit:(NSUInteger)limit failure:(NSString **)failure
{
    return [self recentTasksWithLimit:limit requireContinuationAuthority:NO failure:failure];
}

- (NSString *)ownedRetainedTaskDirectoryForIdentifier:(NSString *)taskIdentifier
{
    if (!PCTaskHistorySafeIdentifier(taskIdentifier))
        return nil;

    NSString *root = [self agentTasksRoot];
    if ([root length] == 0U)
        return nil;

    NSString *taskDirectory =
        PCTaskHistoryExistingOwnedDirectChild(
            root,
            taskIdentifier,
            NSFileTypeDirectory);
    if ([taskDirectory length] == 0U)
        return nil;

    NSString *manifestPath =
        PCTaskHistoryExistingOwnedDirectChild(
            taskDirectory,
            @"task.plist",
            NSFileTypeRegular);
    if ([manifestPath length] == 0U)
        return nil;

    NSDictionary *manifest =
        (NSDictionary *)PCTaskHistoryReadBoundPropertyList(manifestPath);
    if (!PCTaskHistoryManifestHasRetainedAuthority(
            manifest,
            taskIdentifier,
            _workspaceRoot)) {
        return nil;
    }

    return taskDirectory;
}




/* A damaged task mirror is not authority.  Recover only facts independently
 * bound to a same-identifier lineage and this workspace. */
static NSDictionary *PCTaskHistoryUnavailableRow(NSString *name, NSString *historyRoot, NSString *workspaceRoot, NSString *reason)
{
    NSMutableDictionary *row=[NSMutableDictionary dictionaryWithObjectsAndKeys:name,@"taskIdentifier",[NSNumber numberWithBool:YES],@"history_unavailable",reason,@"history_unavailable_reason",nil];
    char directory[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    struct stat before, after, lineageBefore, lineageAfter, dirBefore, dirAfter;
    pc_cond_record *record;
    NSString *lineagePath=[[[historyRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:name];
    if (pc_ln_lineage_subpath([historyRoot fileSystemRepresentation],[name UTF8String],"conductor",directory,sizeof(directory)) != PC_LN_OK ||
        lstat([lineagePath fileSystemRepresentation],&lineageBefore)!=0 || !S_ISDIR(lineageBefore.st_mode) ||
        lstat(directory,&dirBefore)!=0 || !S_ISDIR(dirBefore.st_mode) ||
        snprintf(path,sizeof(path),"%s/investigation",directory) >= (int)sizeof(path) || lstat(path,&before)!=0 || !S_ISREG(before.st_mode)) return row;
    record=(pc_cond_record *)calloc(1U,sizeof(*record));
    if (record==NULL) return row;
    if (pc_cond_record_read(path,record)==PC_IO_OK && lstat(path,&after)==0 && S_ISREG(after.st_mode) &&
        lstat([lineagePath fileSystemRepresentation],&lineageAfter)==0 && S_ISDIR(lineageAfter.st_mode) && lineageBefore.st_dev==lineageAfter.st_dev && lineageBefore.st_ino==lineageAfter.st_ino &&
        lstat(directory,&dirAfter)==0 && S_ISDIR(dirAfter.st_mode) && dirBefore.st_dev==dirAfter.st_dev && dirBefore.st_ino==dirAfter.st_ino &&
        before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size &&
        before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec &&
        before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec &&
        [PCTaskHistoryCanonicalPath([NSString stringWithUTF8String:record->workspace]) isEqual:workspaceRoot]) {
        PCLineageOwner *owner=[[[PCLineageOwner alloc] initWithHistoryRoot:historyRoot] autorelease];
        NSDictionary *intent=[owner intentForLineage:name revision:1UL];
        id objective=[intent objectForKey:@"objective"];
        if (lstat(path,&after)==0 && S_ISREG(after.st_mode) && before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size &&
            before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec &&
            before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec &&
            lstat([lineagePath fileSystemRepresentation],&lineageAfter)==0 && S_ISDIR(lineageAfter.st_mode) && lineageBefore.st_dev==lineageAfter.st_dev && lineageBefore.st_ino==lineageAfter.st_ino &&
            lstat(directory,&dirAfter)==0 && S_ISDIR(dirAfter.st_mode) && dirBefore.st_dev==dirAfter.st_dev && dirBefore.st_ino==dirAfter.st_ino) {
            [row setObject:name forKey:@"lineageIdentifier"];
            if ([objective isKindOfClass:[NSString class]] && [objective length]>0U) [row setObject:objective forKey:@"prompt"];
        }
    }
    free(record);
    return row;
}

- (NSArray *)recentTasksWithLimit:(NSUInteger)limit requireContinuationAuthority:(BOOL)requireContinuationAuthority failure:(NSString **)failure
{
    if (failure!=NULL) *failure=nil;
    if ([_workspaceIdentifier length]==0U) { if ([_workspaceRoot length]==0U) return [NSArray array]; if(failure)*failure=@"The workspace history identity is unavailable."; return nil; }
    NSString *historyRoot=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
    if ([historyRoot length]==0U) { if(failure)*failure=@"The retained history location could not be resolved."; return nil; }
    NSString *path=[historyRoot stringByAppendingPathComponent:@"AgentTasks"]; struct stat st;
    if (lstat([path fileSystemRepresentation],&st)!=0) {
        if(errno==ENOENT) return [NSArray array];
        if(failure)*failure=[NSString stringWithFormat:@"The retained task directory cannot be examined: %@ (%s)",path,strerror(errno)]; return nil;
    }
    NSString *root=PCTaskHistoryExistingOwnedDirectChild(historyRoot,@"AgentTasks",NSFileTypeDirectory);
    if ([root length]==0U) { if(failure)*failure=[NSString stringWithFormat:@"The retained task directory is unavailable: %@",path]; return nil; }
    NSError *listError=nil;
    NSArray *names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError];
    if(names==nil) { if(failure)*failure=[NSString stringWithFormat:@"The retained task directory cannot be listed: %@ (%@)",root,([listError localizedDescription] ?: @"unknown error")]; return nil; }
    NSMutableArray *tasks=[NSMutableArray array];
#define PCTASK_UNAVAILABLE(message) do { NSString *why=(message); if (failure && *failure==nil) *failure=why; if (requireContinuationAuthority) return nil; [tasks addObject:PCTaskHistoryUnavailableRow(name,historyRoot,_workspaceRoot,why)]; goto task_unavailable_next; } while (0)
    for (id name in names) {
        if (![name isKindOfClass:[NSString class]] || [name hasPrefix:@"."] || [name isEqualToString:@"latest.plist"] || !PCTaskHistorySafeIdentifier(name)) continue;
        NSString *taskDirectory=PCTaskHistoryExistingOwnedDirectChild(root,name,NSFileTypeDirectory);
        if ([taskDirectory length]==0U) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task entry cannot be examined: %@",[root stringByAppendingPathComponent:name]])); }
        NSString *manifestPath=PCTaskHistoryExistingOwnedDirectChild(taskDirectory,@"task.plist",NSFileTypeRegular);
        if ([manifestPath length]==0U) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task manifest is unavailable: %@",[taskDirectory stringByAppendingPathComponent:@"task.plist"]])); }
        NSDictionary *manifest=(NSDictionary *)PCTaskHistoryReadBoundPropertyList(manifestPath);
        if (![manifest isKindOfClass:[NSDictionary class]]) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task manifest is unreadable: %@",manifestPath])); }
        id ident=[manifest objectForKey:@"taskIdentifier"];
        if (![ident isKindOfClass:[NSString class]] || ![ident isEqual:name]) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task identity is invalid: %@",manifestPath])); }
        id workspace=[manifest objectForKey:@"workspaceRoot"];
        if (![workspace isKindOfClass:[NSString class]] || ![workspace isAbsolutePath]) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task workspace is invalid: %@",manifestPath])); }
        NSString *canonicalWorkspace=PCTaskHistoryCanonicalPath(workspace);
        if ([canonicalWorkspace length]==0U) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task workspace is unavailable: %@",manifestPath])); }
        if (![canonicalWorkspace isEqual:_workspaceRoot]) continue;
        for (NSString *field in [NSArray arrayWithObjects:@"prompt",@"permissionMode",@"taskApproval",nil]) {
            id value=[manifest objectForKey:field];
            if (value!=nil && ![value isKindOfClass:[NSString class]]) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task display field is invalid: %@",manifestPath])); }
        }
        id taskState=[manifest objectForKey:@"state"], stateHistory=[manifest objectForKey:@"stateHistory"], started=[manifest objectForKey:@"startedAt"], finished=[manifest objectForKey:@"finishedAt"];
        if (!PCTaskHistoryValidPersistedTaskState(taskState) || !PCTaskHistoryValidPersistedStateHistory(stateHistory,taskState) || ![started isKindOfClass:[NSDate class]] || (finished!=nil && ![finished isKindOfClass:[NSDate class]])) { PCTASK_UNAVAILABLE(([NSString stringWithFormat:@"Retained task state is invalid: %@",manifestPath])); }
        if (requireContinuationAuthority) {
            id startedAt=[manifest objectForKey:@"startedAt"], intentContract=[manifest objectForKey:@"taskIntentContract"];
            if (!PCTaskHistoryManifestHasRetainedAuthority(manifest,name,_workspaceRoot) || ![startedAt isKindOfClass:[NSDate class]] || ![intentContract isKindOfClass:[NSDictionary class]]) continue;
        }
        NSMutableDictionary *task=[NSMutableDictionary dictionaryWithDictionary:manifest];
        [tasks addObject:task];
    task_unavailable_next: ;
    }
#undef PCTASK_UNAVAILABLE
    [tasks sortUsingFunction:PCTaskHistoryCompare context:NULL];
    if(limit>0U && [tasks count]>limit) return [tasks subarrayWithRange:NSMakeRange(0,limit)];
    return tasks;
}

- (void)dealloc
{
    [_workspaceRoot release];
    [_workspaceIdentifier release]; [_exportOwner release];

    [super dealloc];
}


- (BOOL)exportRetainedTaskWithIdentifier:(NSString *)taskIdentifier
                          toArchivePath:(NSString *)destinationPath
                                 status:(NSDictionary **)status
                                  error:(NSString **)errorText
{
    NSDictionary *manifest;
    if (status != NULL) *status = nil;
    if (errorText != NULL) *errorText = nil;
    NSString *taskDirectory = [self ownedRetainedTaskDirectoryForIdentifier:taskIdentifier];
    if ([taskDirectory length] == 0U || [destinationPath length] == 0U) {
        if (errorText != NULL)
            *errorText = @"The retained task changed before export and can no longer be proven authoritative.";
        return NO;
    }
    manifest = (NSDictionary *)PCTaskHistoryReadBoundPropertyList([taskDirectory stringByAppendingPathComponent:@"task.plist"]);
    if (!PCTaskHistoryManifestHasRetainedAuthority(manifest,taskIdentifier,_workspaceRoot) ||
        ([manifest objectForKey:@"projection"]!=nil && ![[manifest objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"])) {
        if (errorText!=NULL) *errorText=@"The selected task manifest is unavailable or invalid.";
        return NO;
    }
    return [self exportInvestigationForTaskIdentifier:taskIdentifier toArchivePath:destinationPath status:status error:errorText];
}

/* RC582 X2: see the header.  The members are found by the same owned-path and retained-authority checks as the single-task export. */
- (BOOL)stageInvestigationExportForTaskIdentifier:(NSString *)taskIdentifier
                                    intoDirectory:(NSString *)stagingDirectory
                                           status:(NSDictionary **)status
                                            error:(NSString **)errorText
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *root = [self agentTasksRoot];
    NSString *taskDirectory = [self ownedRetainedTaskDirectoryForIdentifier:taskIdentifier];
    NSDictionary *manifest = nil;
    NSString *lineage = nil;
    NSMutableArray *members = [NSMutableArray array];
    NSMutableArray *reports = [NSMutableArray array];
    NSMutableArray *refusedAll = [NSMutableArray array];
    NSMutableArray *excluded = [NSMutableArray array];        /* RC582 review M1: lineage records the export cannot prove */
    NSMutableArray *segments = [NSMutableArray array], *predecessors = [NSMutableArray array];   /* RC582 review M1: the chain */
    NSMutableArray *chainGaps = [NSMutableArray array];
    NSMutableString *text = [NSMutableString string];
    NSDictionary *conductorReport = nil;
    NSMutableDictionary *segmentRanks=[NSMutableDictionary dictionary]; NSMutableSet *memberSegments=[NSMutableSet set]; NSString *chainProof=nil, *chainHistory=nil;
    pc_ln_cursor conductorCursor; pc_ln_status conductorCursorStatus=PC_LN_IO_ERROR;
    NSUInteger i, completeCount = 0U, notAtRest = 0U;
    unsigned long long expected = 0ULL, missing = 0ULL, toolCalls = 0ULL, toolMissing = 0ULL, duplicates = 0ULL, unparseable = 0ULL;
    NSError *error = nil;
    BOOL complete = YES, chainChanged=NO, intentStaged=NO;
    memset(&conductorCursor,0,sizeof(conductorCursor));

    if (status != NULL) *status = nil;
    if (errorText != NULL) *errorText = nil;
    if ([taskDirectory length] == 0U || [root length] == 0U || [stagingDirectory length] == 0U) {
        if (errorText != NULL)
            *errorText = @"The retained task changed before export and can no longer be proven authoritative.";
        return NO;
    }
    manifest = (NSDictionary *)PCTaskHistoryReadBoundPropertyList([taskDirectory stringByAppendingPathComponent:@"task.plist"]);
    if (!PCTaskHistoryManifestHasRetainedAuthority(manifest,taskIdentifier,_workspaceRoot) ||
        ([manifest objectForKey:@"projection"]!=nil && ![[manifest objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"]) ||
        ([manifest objectForKey:@"lineageIdentifier"]!=nil && ![[manifest objectForKey:@"lineageIdentifier"] isKindOfClass:[NSString class]]) ||
        ([[manifest objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"] && !PCTaskHistorySafeIdentifier([manifest objectForKey:@"lineageIdentifier"]))) {
        if (errorText!=NULL) *errorText=@"The selected task manifest is unavailable or invalid.";
        return NO;
    }
    lineage = [manifest objectForKey:@"lineageIdentifier"];
    if (![lineage isKindOfClass:[NSString class]] || [lineage length] == 0U) {
        lineage = nil;
        [members addObject:[NSDictionary dictionaryWithObjectsAndKeys:taskIdentifier, @"taskIdentifier",
            ([manifest objectForKey:@"startedAt"] != nil ? [manifest objectForKey:@"startedAt"] : [NSDate distantPast]), @"startedAt", manifest, @"admittedManifest", nil]];
    } else {
        NSArray *names = [fm contentsOfDirectoryAtPath:root error:&error];
        if (names==nil) { if(errorText)*errorText=@"The task membership directory is unavailable."; return NO; }
        for (i = 0U; i < [names count]; i++) {
            NSString *name = [names objectAtIndex:i];
            NSString *directory = nil;
            NSDictionary *candidate = nil;
            if ([name isEqualToString:@"latest.plist"] || !PCTaskHistorySafeIdentifier(name)) continue;
            directory = [self ownedRetainedTaskDirectoryForIdentifier:name];
            if ([directory length] == 0U) {   /* RC582 review M1: a record of this lineage that cannot be proven is named, never silently left out */
                NSString *plain = PCTaskHistoryExistingOwnedDirectChild(root, name, NSFileTypeDirectory);
                NSDictionary *other = ([plain length] > 0U ? (NSDictionary *)PCTaskHistoryReadBoundPropertyList([plain stringByAppendingPathComponent:@"task.plist"]) : nil);
                if (!PCTaskHistoryManifestHasRetainedAuthority(other,name,_workspaceRoot) || !PCTaskHistorySafeIdentifier([other objectForKey:@"lineageIdentifier"]) ||
                    ([other objectForKey:@"projection"]!=nil && ![[other objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"]) || [[other objectForKey:@"lineageIdentifier"] isEqual:lineage])
                    [excluded addObject:name];
                continue;
            }
            candidate = (NSDictionary *)PCTaskHistoryReadBoundPropertyList([directory stringByAppendingPathComponent:@"task.plist"]);
            if (!PCTaskHistoryManifestHasRetainedAuthority(candidate,name,_workspaceRoot) || !PCTaskHistorySafeIdentifier([candidate objectForKey:@"lineageIdentifier"]) ||
                ([candidate objectForKey:@"projection"]!=nil && ![[candidate objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"])) { [excluded addObject:name]; continue; }
            if ([name isEqual:taskIdentifier] && ![candidate isEqual:manifest]) { if(errorText)*errorText=@"The selected task manifest changed before export."; return NO; }
            if (![[candidate objectForKey:@"lineageIdentifier"] isEqual:lineage]) continue;
            [members addObject:[NSDictionary dictionaryWithObjectsAndKeys:name, @"taskIdentifier",
                ([candidate objectForKey:@"startedAt"] != nil ? [candidate objectForKey:@"startedAt"] : [NSDate distantPast]), @"startedAt", candidate, @"admittedManifest", nil]];
        }
    }
    if (lineage!=nil) {
        char chain[32768]; pc_ln_status chainStatus;
        chainHistory=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
        chainStatus=(chainHistory!=nil ? pc_ln_segment_chain([chainHistory fileSystemRepresentation],[lineage UTF8String],chain,sizeof(chain)) : PC_LN_IO_ERROR);
        if (chainStatus==PC_LN_OK) {
            NSArray *ordered=[[NSString stringWithUTF8String:chain] componentsSeparatedByString:@"\n"]; NSUInteger rank=0U;
            chainProof=[NSString stringWithUTF8String:chain];
            for (NSString *segment in ordered) if ([segment length]>0U) [segmentRanks setObject:[NSNumber numberWithUnsignedInteger:rank++] forKey:segment];
        } else [chainGaps addObject:@"SEGMENT_ORDER_UNVERIFIED: committed lineage chain unavailable."];
        for (NSDictionary *member in members) {
            NSDictionary *admitted=[member objectForKey:@"admittedManifest"];
            id segment=[admitted objectForKey:@"segmentIdentifier"];
            if (![segment isKindOfClass:[NSString class]] || [segmentRanks objectForKey:segment]==nil || [memberSegments containsObject:segment]) {
                [chainGaps addObject:[NSString stringWithFormat:@"SEGMENT_MEMBERSHIP_UNVERIFIED: %@",[member objectForKey:@"taskIdentifier"]]];
            }
            else {
                [memberSegments addObject:segment];
            }
        }
    }
    [members sortUsingFunction:PCTaskHistoryIdentifierOrder context:segmentRanks];
    if ([members count] == 0U || ![fm createDirectoryAtPath:stagingDirectory withIntermediateDirectories:NO
            attributes:[NSDictionary dictionaryWithObject:[NSNumber numberWithUnsignedLong:0700UL] forKey:NSFilePosixPermissions] error:&error]) {
        if (errorText != NULL) *errorText = ([error localizedDescription] != nil ? [error localizedDescription] : @"The export folder could not be created.");
        return NO;
    }
    if (lineage!=nil) {
        intentStaged=PCTaskHistoryStageIntent([PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL],lineage,stagingDirectory);
        if (!intentStaged) { complete=NO; [excluded addObject:@"S1_INTENT_UNAVAILABLE_OR_UNVERIFIED"]; }
    }
    for (i = 0U; i < [members count]; i++) {
        NSDictionary *memberManifest = [[members objectAtIndex:i] objectForKey:@"admittedManifest"];
        if ([[memberManifest objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"]) {
            NSString *historyRoot = [PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
            conductorReport = PCTaskHistoryStageConductorRecords(historyRoot, (lineage != nil ? lineage : @""), _workspaceRoot, stagingDirectory, _exportOwner, &conductorCursor, &conductorCursorStatus);
            break;
        }
    }
    for (i = 0U; i < [members count]; i++) {
        NSString *identifier = [[members objectAtIndex:i] objectForKey:@"taskIdentifier"];
        NSString *exportName = [NSString stringWithFormat:@"%02lu-%@", (unsigned long)(i + 1U), identifier];
        NSString *staged = [stagingDirectory stringByAppendingPathComponent:exportName];
        NSString *source = [self ownedRetainedTaskDirectoryForIdentifier:identifier];   /* re-proven at copy time */
        NSMutableArray *refused = [NSMutableArray array];
        NSString *copyError = nil;
        NSDictionary *stagedManifest = nil, *report = nil;
        if ([source length] == 0U || !PCTaskHistoryStageTaskDirectory(source, staged, refused, &copyError)) {
            if (errorText != NULL)
                *errorText = [NSString stringWithFormat:@"Task %@ could not be exported: %@", identifier,
                    (copyError != nil ? copyError : @"it changed before export and can no longer be proven authoritative.")];
            return NO;
        }
        stagedManifest = (NSDictionary *)PCTaskHistoryReadBoundPropertyList([staged stringByAppendingPathComponent:@"task.plist"]);
        if (!PCTaskHistoryManifestHasRetainedAuthority(stagedManifest,identifier,_workspaceRoot) || ![stagedManifest isEqual:[[members objectAtIndex:i] objectForKey:@"admittedManifest"]]) {
            if (errorText!=NULL) *errorText=[NSString stringWithFormat:@"Task %@ changed before its manifest was copied.",identifier];
            return NO;
        }
        if ([[stagedManifest objectForKey:@"projection"] isEqual:@"CONDUCTOR_RECORD_PROJECTION"]) {
            report = PCTaskHistoryConductorTaskReport(identifier, exportName, stagedManifest, conductorReport);
        } else
            report = PCTaskHistoryStagedTaskReport(identifier, exportName,
                ([stagedManifest isKindOfClass:[NSDictionary class]] ? stagedManifest : [NSDictionary dictionary]));
        if ([refused count] > 0U) {
            NSMutableDictionary *withRefused = [NSMutableDictionary dictionaryWithDictionary:report];
            [withRefused setObject:refused forKey:@"refused_entries"];
            report = withRefused;
            [refusedAll addObjectsFromArray:refused];
        }
        if ([refused count] > 0U) {   /* RC582 review L3: an entry that was not copied makes the task record incomplete */
            NSMutableDictionary *withReason = [NSMutableDictionary dictionaryWithDictionary:report];
            NSMutableArray *reasons = [NSMutableArray arrayWithArray:([[report objectForKey:@"incomplete_reasons"] isKindOfClass:[NSArray class]] ? [report objectForKey:@"incomplete_reasons"] : [NSArray array])];
            [reasons addObject:[NSString stringWithFormat:@"ENTRIES_NOT_COPIED: %@", [refused componentsJoinedByString:@", "]]];
            [withReason setObject:reasons forKey:@"incomplete_reasons"];
            [withReason setObject:[NSNumber numberWithBool:NO] forKey:@"complete"];
            report = withReason;
        }
        if ([[stagedManifest objectForKey:@"segmentIdentifier"] isKindOfClass:[NSString class]])
            [segments addObject:[stagedManifest objectForKey:@"segmentIdentifier"]];
        if ([[stagedManifest objectForKey:@"predecessorSegmentIdentifier"] isKindOfClass:[NSString class]] &&
            [[stagedManifest objectForKey:@"predecessorSegmentIdentifier"] length] > 0U)
            [predecessors addObject:[NSArray arrayWithObjects:exportName, [stagedManifest objectForKey:@"predecessorSegmentIdentifier"], nil]];
        [reports addObject:report];
        if ([[report objectForKey:@"complete"] boolValue]) completeCount++; else complete = NO;
        if (![[report objectForKey:@"at_rest"] boolValue]) notAtRest++;
        expected += PCTaskHistoryUnsignedValue([report objectForKey:@"history_entries"]);
        missing += PCTaskHistoryUnsignedValue([report objectForKey:@"history_missing"]);
        toolCalls += PCTaskHistoryUnsignedValue([report objectForKey:@"tool_calls"]);
        toolMissing += PCTaskHistoryUnsignedValue([report objectForKey:@"tool_calls_missing"]);
        duplicates += PCTaskHistoryUnsignedValue([report objectForKey:@"archive_duplicate_lines"]);
        unparseable += PCTaskHistoryUnsignedValue([report objectForKey:@"archive_unparseable_lines"]);
    }

    if (conductorReport!=nil) {
        BOOL unique=NO;
        for (NSString *folderName in [NSArray arrayWithObjects:@"intent",@"conductor",nil]) {
            NSString *folder=[stagingDirectory stringByAppendingPathComponent:folderName];
            NSArray *names=[fm contentsOfDirectoryAtPath:folder error:NULL];
            if ([names count]>0U) unique=YES;
        }
        for (NSDictionary *report in reports) {
            NSString *folder=[stagingDirectory stringByAppendingPathComponent:[report objectForKey:@"folder"]];
            NSArray *names=[fm contentsOfDirectoryAtPath:folder error:NULL];
            for (NSString *name in names) if (![name isEqual:@"task.plist"]) unique=YES;
        }
        if (!unique) { if(errorText)*errorText=@"The canonical investigation and intent are unavailable; the remaining task projection has no unique retained history."; return NO; }
    }
    for (i = 0U; i < [predecessors count]; i++) {   /* RC582 review M1: every predecessor segment must belong to an exported record */
        NSArray *pair = [predecessors objectAtIndex:i];
        if (![segments containsObject:[pair objectAtIndex:1U]])
            [chainGaps addObject:[NSString stringWithFormat:@"%@ follows segment %@, which no exported record holds", [pair objectAtIndex:0U], [pair objectAtIndex:1U]]];
    }
    if (chainProof!=nil) {
        char afterChain[32768];
        if (pc_ln_segment_chain([chainHistory fileSystemRepresentation],[lineage UTF8String],afterChain,sizeof(afterChain))!=PC_LN_OK || ![chainProof isEqual:[NSString stringWithUTF8String:afterChain]])
            { chainChanged=YES; [chainGaps addObject:@"SEGMENT_CHAIN_CHANGED_DURING_EXPORT"]; }
    }
    if (conductorReport!=nil && [[conductorReport objectForKey:@"at_rest"] boolValue]) {
        pc_ln_cursor finalCursor; pc_ln_status cursorStatus=pc_ln_cursor_read([chainHistory fileSystemRepresentation],[lineage UTF8String],&finalCursor);
        BOOL stillBound=(chainProof!=nil && !chainChanged && cursorStatus==conductorCursorStatus &&
            (cursorStatus==PC_LN_NOT_FOUND || (cursorStatus==PC_LN_OK && finalCursor.turn==conductorCursor.turn &&
             finalCursor.epoch==conductorCursor.epoch && strcmp(finalCursor.segment_id,conductorCursor.segment_id)==0)) &&
            !PCTaskHistoryOwnerHoldsLineage(_exportOwner,lineage) &&
            PCTaskHistorySettlementStillBound(chainHistory,lineage,stagingDirectory,conductorCursor.turn));
        if (!stillBound) {
            NSMutableDictionary *changed=[NSMutableDictionary dictionaryWithDictionary:conductorReport];
            NSMutableArray *why=[NSMutableArray arrayWithArray:[conductorReport objectForKey:@"reasons"]];
            [why addObject:@"OWNER_CHANGED_DURING_EXPORT"]; [changed setObject:why forKey:@"reasons"]; [changed setObject:[NSNumber numberWithBool:NO] forKey:@"at_rest"]; [changed setObject:[NSNumber numberWithBool:NO] forKey:@"complete"]; conductorReport=changed;
            for (i=0U;i<[reports count];i++) {
                NSDictionary *report=[reports objectAtIndex:i];
                if ([[report objectForKey:@"at_rest"] boolValue] && [[report objectForKey:@"accounted"] boolValue]) {
                    NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:report]; [updated setObject:[NSNumber numberWithBool:NO] forKey:@"at_rest"]; [updated setObject:[NSNumber numberWithBool:NO] forKey:@"complete"]; [updated setObject:why forKey:@"incomplete_reasons"]; [reports replaceObjectAtIndex:i withObject:updated];
                    notAtRest++; if(completeCount>0U)completeCount--;
                }
            }
        }
    }
    if ([excluded count] > 0U || [chainGaps count] > 0U ||
        (conductorReport != nil && ![[conductorReport objectForKey:@"complete"] boolValue])) complete = NO;

    [text appendString:@"Pantheon Code investigation export -- status (diagnostic only; computed from the copied files in this folder)\n"];
    [text appendFormat:@"complete: %@\n", (complete ? @"true" : @"false")];
    [text appendFormat:@"export_mode: %@\n", (notAtRest == 0U ? @"AT_REST" : @"NOT_AT_REST (owner settlement was not established)")];
    [text appendFormat:@"generated: %@\n", [[NSDate date] description]];
    [text appendFormat:@"lineage: %@\n", (lineage != nil ? lineage : @"(none: the task was not bound to an investigation; this export holds that task only)")];
    [text appendFormat:@"requested_task: %@\n", taskIdentifier];
    [text appendFormat:@"tasks: %lu (complete: %lu, not at rest: %lu)\n", (unsigned long)[reports count], (unsigned long)completeCount, (unsigned long)notAtRest];
    if (conductorReport == nil) {
        [text appendFormat:@"history_entries: %llu\nhistory_missing: %llu\n", expected, missing];
        [text appendFormat:@"tool_calls: %llu\ntool_calls_missing: %llu\n", toolCalls, toolMissing];
        [text appendFormat:@"archive_duplicate_lines: %llu\narchive_unparseable_lines: %llu\n", duplicates, unparseable];
    }
    if (conductorReport != nil) {
        [text appendFormat:@"conductor_store: %@\nconductor_turns_committed: %@\nconductor_cursor_start: %@\nconductor_cursor_end: %@\nconductor_calls: %@\n",
            ([[conductorReport objectForKey:@"store"] boolValue] ? @"present" : @"missing"), [conductorReport objectForKey:@"turns_committed"],
            [conductorReport objectForKey:@"cursor_start"], [conductorReport objectForKey:@"cursor_end"], [conductorReport objectForKey:@"calls"]];
        [text appendFormat:@"conductor_results_present: %@\nconductor_results_missing: %lu\nconductor_results_digest_mismatch: %lu\nconductor_results_not_retained: %lu\nconductor_results_unbound: %@\nconductor_decisions_missing: %lu\nconductor_decisions_unverified: %lu\nconductor_uncommitted_outside_history: %lu\nconductor_cursor_unclassified: %lu\nconductor_diagnostics_copied: %lu\nconductor_refused_entries: %lu\n",
            [conductorReport objectForKey:@"results_present"], (unsigned long)[[conductorReport objectForKey:@"results_missing"] count],
            (unsigned long)[[conductorReport objectForKey:@"results_digest_mismatch"] count], (unsigned long)[[conductorReport objectForKey:@"results_not_retained"] count],
            [conductorReport objectForKey:@"results_unbound"], (unsigned long)[[conductorReport objectForKey:@"decisions_missing"] count],
            (unsigned long)[[conductorReport objectForKey:@"decisions_unverified"] count], (unsigned long)[[conductorReport objectForKey:@"uncommitted_records"] count], (unsigned long)[[conductorReport objectForKey:@"cursor_unclassified_records"] count], (unsigned long)[[conductorReport objectForKey:@"uncommitted_diagnostics_copied"] count], (unsigned long)[[conductorReport objectForKey:@"refused_entries"] count]];
        [text appendString:@"conductor history is exported as its canonical records under conductor/; it is not converted.\n"];
        /* CC-9: preserve exact encoder output rather than assuming dictionary enumeration is repeatable. */
        [text appendString:@"CC-9 request captures: wire-splice-v1 capture_body_parts are concatenated in order. Literal strings are UTF-8 body fragments; for each catalogue_field object insert the UTF-8 bytes of that named string from the request-catalogue record. Verify SHA-256 of the concatenated bytes against capture_body_sha256. The catalogue is named request-catalogue-<pantheon_capture_ref>-json. Its digest is SHA-256 of the UTF-8 PCJSON encoding of [instructions_json, tools_json]. Older captures and fallback captures contain the full request directly. A capture is diagnostic and is not a committed turn.\n"];
        [text appendFormat:@"conductor_capture_records: %lu\n",(unsigned long)[[conductorReport objectForKey:@"capture_records"] count]];
    }
    if ([refusedAll count] > 0U)
        [text appendFormat:@"refused_entries: %@\n", [refusedAll componentsJoinedByString:@", "]];
    [text appendString:@"incomplete_reasons:\n"];
    for (i = 0U; i < [excluded count]; i++)   /* RC582 review M1 */
        [text appendFormat:@"  - investigation: RECORD_NOT_EXPORTED: task record %@ of this investigation could not be proven (e.g. the workspace was moved or renamed since) and is not in this export\n", [excluded objectAtIndex:i]];
    for (i = 0U; i < [chainGaps count]; i++)
        [text appendFormat:@"  - investigation: INVESTIGATION_CHAIN_GAP: %@\n", [chainGaps objectAtIndex:i]];
    for (i = 0U; i < [reports count]; i++) {
        NSArray *reasons = [[reports objectAtIndex:i] objectForKey:@"incomplete_reasons"];
        NSUInteger r;
        for (r = 0U; r < [reasons count]; r++)
            [text appendFormat:@"  - %@: %@\n", [[reports objectAtIndex:i] objectForKey:@"folder"], [reasons objectAtIndex:r]];
    }
    if (conductorReport != nil)
        [text appendString:@"Canonical history: copied committed turns, decisions and results are in conductor/; copied coherent intent revisions are in intent/ when available. Uncommitted or cursor-unclassified diagnostics, when present, are in uncommitted-diagnostics/ and are not committed history. INDEX.json records inventory and qualifications.\n"];
    else
        [text appendString:@"Canonical conductor history is unavailable for these task records.\n"];
    if (conductorReport!=nil && [[conductorReport objectForKey:@"historical_resource_unverified"] boolValue])
        [text appendString:@"Historical resource usage is incomplete or unavailable; retained totals may be lower bounds. This is separate from current-segment settlement.\n"];
    [text appendString:@"note: complete describes required records for the captured boundary; at_rest separately describes owner settlement. A successful copy alone never makes either true.\n"];

    {
        NSMutableDictionary *index = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:complete], @"complete",
            [NSNumber numberWithBool:(notAtRest==0U)], @"at_rest",
            (lineage != nil ? (id)lineage : (id)[NSNull null]), @"lineage",
            taskIdentifier, @"requested_task",
            reports, @"tasks",
            excluded, @"excluded_records",     /* RC582 review M1 */
            chainGaps, @"chain_gaps", nil];
        if (conductorReport != nil) { [index setObject:conductorReport forKey:@"conductor"]; [index setObject:[conductorReport objectForKey:@"historical_resource_unverified"] forKey:@"historical_resource_unverified"]; }
        NSString *indexText = [PCJSON stringify:index];
        BOOL wrote = ([indexText length] > 0U &&
            [indexText writeToFile:[stagingDirectory stringByAppendingPathComponent:@"INDEX.json"] atomically:YES encoding:NSUTF8StringEncoding error:NULL] &&
            [text writeToFile:[stagingDirectory stringByAppendingPathComponent:@"EXPORT-STATUS.txt"] atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
        if (!wrote) {
            if (errorText != NULL) *errorText = @"The export index or status could not be written.";
            return NO;
        }
        if (status != NULL) {
            NSMutableDictionary *summary=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:complete], @"complete",
                [NSNumber numberWithBool:(notAtRest == 0U)], @"at_rest",
                [NSNumber numberWithUnsignedInt:(unsigned int)[reports count]], @"tasks", text, @"text", nil];
            if (conductorReport!=nil) {
                [summary setObject:[conductorReport objectForKey:@"historical_resource_unverified"] forKey:@"historical_resource_unverified"];
                [summary setObject:[conductorReport objectForKey:@"turns_committed"] forKey:@"conductor_turns_committed"];
                [summary setObject:[conductorReport objectForKey:@"calls"] forKey:@"conductor_calls"];
            } else {
                [summary setObject:[NSNumber numberWithUnsignedLongLong:missing] forKey:@"history_missing"];
                [summary setObject:[NSNumber numberWithUnsignedLongLong:toolMissing] forKey:@"tool_calls_missing"];
            }
            *status=summary;
        }
    }
    return YES;
}

- (BOOL)exportInvestigationForTaskIdentifier:(NSString *)taskIdentifier
                               toArchivePath:(NSString *)destinationPath
                                      status:(NSDictionary **)status
                                       error:(NSString **)errorText
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *work = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Pantheon-Investigation-Export-%@", [[NSProcessInfo processInfo] globallyUniqueString]]];
    NSString *staging = [work stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Pantheon-Investigation-%@", (PCTaskHistorySafeIdentifier(taskIdentifier) ? taskIdentifier : @"task")]];
    BOOL ok = NO;
    if (errorText != NULL) *errorText = nil;
    if ([destinationPath length] == 0U ||
        ![fm createDirectoryAtPath:work withIntermediateDirectories:NO
            attributes:[NSDictionary dictionaryWithObject:[NSNumber numberWithUnsignedLong:0700UL] forKey:NSFilePosixPermissions] error:NULL]) {
        if (errorText != NULL) *errorText = @"The temporary export folder could not be created.";
        return NO;
    }
    ok = [self stageInvestigationExportForTaskIdentifier:taskIdentifier intoDirectory:staging status:status error:errorText];
    if (ok && !PCTaskHistoryArchiveNameAbsent(destinationPath)) {
        ok=NO;
        if (errorText!=NULL) *errorText=@"The archive candidate name is occupied or unavailable.";
    }
    if (ok) {   /* D18-09: ditto runs through the canonical process launcher (as the single-task export) */
        NSDictionary *run = [PCProcessLauncher runCapturedExecutable:@"/usr/bin/ditto"
                                                           arguments:[NSArray arrayWithObjects:
                                                               @"-c", @"-k", @"--sequesterRsrc", @"--keepParent",
                                                               staging, destinationPath, nil]
                                                    currentDirectory:@"/"
                                                             options:[NSDictionary dictionaryWithObject:
                                                                 [NSNumber numberWithDouble:600.0] forKey:@"timeout_seconds"]];
        ok = PCTaskArchiveCompressionSucceeded(run);
        if (!ok) {
            if (errorText != NULL) *errorText=PCTaskArchiveCompressionError(run);
        }
    }
    if (ok && !PCTaskHistoryConfirmArchive(destinationPath)) {
        if (errorText!=NULL) *errorText=[NSString stringWithFormat:@"Archive confirmation is unavailable; any visible candidate remains at %@.",destinationPath];
        ok=NO;
    }
    [fm removeItemAtPath:work error:NULL];
    return ok;
}

@end
