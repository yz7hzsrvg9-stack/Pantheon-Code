#import "PCDebuggerHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"
#import "../Runtime/PCCrashEvidenceStore.h"
#import <CoreFoundation/CoreFoundation.h>

/* A different or missing incarnation does not establish whether its producer is alive. */
static void PCDebuggerHistoryMarkInterrupted(NSMutableDictionary *record)
{
    NSString *state = [record objectForKey:@"state"];
    if (![state isKindOfClass:[NSString class]]) return;
    if (!([state isEqualToString:@"CONNECTED"] || [state isEqualToString:@"RUNNING"] ||
          [state isEqualToString:@"STOPPED"])) return;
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
#include <limits.h>
#include <unistd.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */

static id PCDebuggerHistoryReadBoundPropertyListPinned(NSString *path, int *pinned)
{
    struct stat before, opened, after, named;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (pinned) *pinned=-1;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return nil;
    if (pinned && fcntl(descriptor,F_SETFD,FD_CLOEXEC)!=0) { close(descriptor); return nil; }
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
        opened.st_size != after.st_size || totalRead != targetBytes ||
        lstat([path fileSystemRepresentation], &named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino || opened.st_size!=named.st_size) {
        (void)close(descriptor);
        return nil;
    }
    {
        id result=[NSPropertyListSerialization propertyListFromData:[NSData dataWithData:data]
            mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
        if (result!=nil && pinned) *pinned=descriptor; else (void)close(descriptor);
        return result;
    }
}
static id PCDebuggerHistoryReadBoundPropertyList(NSString *path)
{ return PCDebuggerHistoryReadBoundPropertyListPinned(path, NULL); }

static NSString *PCDebuggerHistoryErrorDomain =
    @"PantheonCode.DebuggerHistory";

static BOOL PCDebuggerHistorySafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *identifier=(NSString *)value;
    return (![identifier hasPrefix:@"."] && [[identifier lastPathComponent] isEqualToString:identifier]);
}

static NSString *PCDebuggerHistoryOwnedDirectory(NSString *parent, NSString *name, BOOL createIfMissing)
{
    return PCWorkspaceIdentityResolvedDirectory(parent,name,createIfMissing);
}

static NSString *PCDebuggerHistoryOwnedRegularChild(NSString *root, NSString *name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static NSString *PCDebuggerHistoryExistingOwnedPath(NSString *root, id value)
{
    return PCWorkspaceIdentityExistingRegularDescendant(root,value);
}

static BOOL PCDebuggerHistoryOwnedTranscriptPath(NSString *root, NSString *identifier, id value, NSString **outPath)
{
    if (outPath != NULL) *outPath=nil;
    if (value == nil) return YES;
    if (!PCDebuggerHistorySafeIdentifier(identifier) ||
        ![value isKindOfClass:[NSString class]] || ![(NSString *)value isAbsolutePath]) return NO;
    NSString *expected=[[root stringByAppendingPathComponent:
        [NSString stringWithFormat:@"debugger-%@.log",identifier]] stringByStandardizingPath];
    NSString *candidate=[(NSString *)value stringByStandardizingPath];
    if (![candidate isEqualToString:expected]) return NO;
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes == nil) {
        if (outPath != NULL) *outPath=expected;
        return YES;
    }
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return NO;
    NSString *owned=PCDebuggerHistoryExistingOwnedPath(root,candidate);
    if (owned==nil) return NO;
    if (outPath != NULL) *outPath=owned;
    return YES;
}

@interface PCDebuggerHistoryStore (Private)
+ (NSArray *)debuggerRowsForWorkspaceRoot:(NSString *)workspaceRoot presentation:(BOOL)presentation failure:(NSString **)failure;
@end

@implementation PCDebuggerHistoryStore

+ (NSString *)debuggerSupportRoot
{
    NSArray *paths = NSSearchPathForDirectoriesInDomains(
        NSApplicationSupportDirectory, NSUserDomainMask, YES);
    if ([paths count] == 0) return nil;
    return PCDebuggerHistoryOwnedDirectory(
        [paths objectAtIndex:0], @"Pantheon Code", YES);
}


+ (NSString *)debuggerLogsRoot
{
    return PCDebuggerHistoryOwnedDirectory(
        [self debuggerSupportRoot], @"DebuggerLogs", YES);
}

+ (NSString *)debuggerHistoryRoot
{
    return PCDebuggerHistoryOwnedDirectory(
        [self debuggerSupportRoot], @"DebuggerHistory", YES);
}

+ (BOOL)persistDebuggerRecord:(NSDictionary *)record error:(NSError **)error
{
    NSString *identifier = [record objectForKey:@"debugger_identifier"];
    if (!PCDebuggerHistorySafeIdentifier(identifier) ||
        ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"started_at"] isKindOfClass:[NSDate class]]) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:PCDebuggerHistoryErrorDomain
                                         code:1
                                     userInfo:[NSDictionary dictionaryWithObject:
                                         @"The debugger record has no identifier."
                                         forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }

    NSString *root = [self debuggerHistoryRoot];
    NSString *logRoot = [self debuggerLogsRoot];
    if ([root length] == 0 || [logRoot length] == 0) return NO;
    if (!PCDebuggerHistoryOwnedTranscriptPath(logRoot,identifier,[record objectForKey:@"transcript_path"],NULL)) return NO;
    NSString *recordName=[identifier stringByAppendingPathExtension:@"plist"];
    NSString *path=PCDebuggerHistoryOwnedRegularChild(root,recordName,YES);
    if ([path length] == 0U) return NO;
    BOOL wrote = PCDurableWriteRecordObject(record, path);   /* P4-05 (same family) */
    if (!wrote || PCDebuggerHistoryOwnedRegularChild(root,recordName,NO) == nil)
        return NO;
    NSData *encoded=[NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    id expected=[NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (expected==nil || ![expected isEqual:PCDebuggerHistoryReadBoundPropertyList(path)]) {
        if (error!=NULL) *error=[NSError errorWithDomain:PCDebuggerHistoryErrorDomain code:3 userInfo:[NSDictionary dictionaryWithObject:@"The retained record could not be confirmed after retention." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    id associations=[record objectForKey:@"retained_crash_evidence"];
    if (associations!=nil) {
        if (![associations isKindOfClass:[NSArray class]]) return NO;
        NSString *proofRoot=PCDebuggerHistoryOwnedDirectory([self debuggerSupportRoot],@"DebuggerCrashProofs",YES);
        if (proofRoot==nil) return NO;
        for (id association in associations) {
            id crash=([association isKindOfClass:[NSDictionary class]] ? [association objectForKey:@"crash_evidence_identifier"] : nil);
            if (!PCDebuggerHistorySafeIdentifier(crash)) return NO;
            NSString *proofPath=PCDebuggerHistoryOwnedRegularChild(proofRoot,[crash stringByAppendingPathExtension:@"plist"],YES);
            NSDictionary *proof=[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"debugger_identifier",[record objectForKey:@"workspace_root"],@"workspace_root",association,@"association",nil];
            if (proofPath==nil || !PCDurableWriteRecordObject(proof,proofPath) || ![proof isEqual:PCDebuggerHistoryReadBoundPropertyList(proofPath)]) return NO;
        }
    }
    return YES;
}

+ (BOOL)confirmedCrashAssociation:(NSDictionary *)association parent:(NSDictionary *)parent
{
    id crash=[association objectForKey:@"crash_evidence_identifier"], identifier=[parent objectForKey:@"debugger_identifier"], workspace=[parent objectForKey:@"workspace_root"];
    if (!PCDebuggerHistorySafeIdentifier(crash) || !PCDebuggerHistorySafeIdentifier(identifier) || ![workspace isKindOfClass:[NSString class]]) return NO;
    NSString *root=PCDebuggerHistoryOwnedDirectory([self debuggerSupportRoot],@"DebuggerCrashProofs",NO);
    NSString *path=(root!=nil ? PCDebuggerHistoryOwnedRegularChild(root,[crash stringByAppendingPathExtension:@"plist"],NO) : nil);
    NSDictionary *proof=(path!=nil ? PCDebuggerHistoryReadBoundPropertyList(path) : nil);
    return [[proof objectForKey:@"debugger_identifier"] isEqual:identifier] && [[proof objectForKey:@"workspace_root"] isEqual:workspace] && [[proof objectForKey:@"association"] isEqual:association];
}

+ (NSArray *)debuggerHistoryForWorkspaceRoot:(NSString *)workspaceRoot
{
    return [self debuggerRowsForWorkspaceRoot:workspaceRoot presentation:YES failure:NULL];
}

+ (NSArray *)debuggerHistoryForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{ return [self debuggerRowsForWorkspaceRoot:workspaceRoot presentation:NO failure:failure]; }

+ (NSArray *)debuggerRowsForWorkspaceRoot:(NSString *)workspaceRoot presentation:(BOOL)presentation failure:(NSString **)failure
{
    if (failure!=NULL) *failure=nil;
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length]==0U) { if (failure!=NULL) *failure=@"workspace identity unavailable"; return nil; }
    NSString *canonicalRoot = [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonicalRoot length] == 0) { if (failure!=NULL) *failure=@"workspace identity unavailable"; return nil; }
    NSArray *previousRoots=nil;   /* Rev5 closure S5 (B7-005) */

    NSString *root = [self debuggerHistoryRoot];
    NSError *listError=nil;
    NSArray *names=([root length]>0 ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError] : nil);
    if (names==nil) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"debugger history listing unavailable at %@ (%@)",root,(listError ?: @"unknown")]; return nil; }
    NSMutableArray *records = [NSMutableArray array];
    BOOL incomplete=NO;
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil) {
        if (![[name pathExtension] isEqualToString:@"plist"] || [name hasPrefix:@"."]) continue;
        NSString *recordPath=PCDebuggerHistoryOwnedRegularChild(root,name,NO);
        if ([recordPath length] == 0U) { if (presentation) { incomplete=YES; continue; } if (failure!=NULL) *failure=[NSString stringWithFormat:@"debugger record path unavailable: %@",name]; return nil; }
        NSDictionary *record = (NSDictionary *)PCDebuggerHistoryReadBoundPropertyList(recordPath);
        if (![record isKindOfClass:[NSDictionary class]]) { if (presentation) { incomplete=YES; continue; } if (failure!=NULL) *failure=[NSString stringWithFormat:@"debugger record unreadable: %@",recordPath]; return nil; }
        id recordIdentifier=[record objectForKey:@"debugger_identifier"];
        id recordRoot=[record objectForKey:@"workspace_root"];
        id startedAt=[record objectForKey:@"started_at"];
        if (!PCDebuggerHistorySafeIdentifier(recordIdentifier) ||
            ![[(NSString *)recordIdentifier stringByAppendingPathExtension:@"plist"] isEqualToString:name] ||
            ![recordRoot isKindOfClass:[NSString class]] || ![(NSString *)recordRoot isAbsolutePath] || ![startedAt isKindOfClass:[NSDate class]]) { if (presentation) { incomplete=YES; continue; } if (failure!=NULL) *failure=[NSString stringWithFormat:@"debugger record identity unavailable: %@",recordPath]; return nil; }
        NSString *canonicalRecordRoot=[[[(NSString *)recordRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (![canonicalRecordRoot isEqual:canonicalRoot] && previousRoots==nil) {
            previousRoots=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspaceRoot failure:failure];
            if (previousRoots==nil) { if (presentation) { incomplete=YES; continue; } return nil; }
        }
        if (!PCWorkspaceIdentityRecordRootMatches(canonicalRoot, previousRoots, canonicalRecordRoot, startedAt)) continue;   /* Rev5 closure S5 (B7-005) */
        NSString *ownedTranscript=nil;
        if (!PCDebuggerHistoryOwnedTranscriptPath([self debuggerLogsRoot],(NSString *)recordIdentifier,[record objectForKey:@"transcript_path"],&ownedTranscript)) { if (presentation) { incomplete=YES; continue; } if (failure!=NULL) *failure=[NSString stringWithFormat:@"debugger transcript unavailable: %@",recordPath]; return nil; }
        NSMutableDictionary *safeRecord=[NSMutableDictionary dictionaryWithDictionary:record];
        if (ownedTranscript!=nil) [safeRecord setObject:ownedTranscript forKey:@"transcript_path"];
        PCDebuggerHistoryMarkInterrupted(safeRecord);
        [records addObject:safeRecord];
    }

    NSSortDescriptor *sort = [[[NSSortDescriptor alloc]
        initWithKey:@"started_at" ascending:NO] autorelease];
    [records sortUsingDescriptors:[NSArray arrayWithObject:sort]];
    if (incomplete) [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"state",@"Some debugger history could not be verified; its workspace association is unknown.",@"message",nil]];
    return records;
}

+ (NSString *)breakpointPathForWorkspaceRoot:(NSString *)workspaceRoot
{
    return [PCWorkspaceIdentity
        ownedHistoryFilePathForWorkspaceRoot:workspaceRoot
                                    childName:@"debugger-breakpoints.plist"
                                 allowMissing:YES
                                        error:NULL];
}

static NSDictionary *PCBreakpointWitness = nil;
static int PCBreakpointWitnessFD = -1;
static NSString *PCBreakpointWitnessPath = nil;

static void PCBreakpointClearWitness(void)
{
    [PCBreakpointWitness release]; PCBreakpointWitness=nil;
    [PCBreakpointWitnessPath release]; PCBreakpointWitnessPath=nil;
    if (PCBreakpointWitnessFD >= 0) close(PCBreakpointWitnessFD);
    PCBreakpointWitnessFD=-1;
}

static int PCBreakpointBeforeRollback(const char *path, void *context)
{
    struct stat opened, named;
    (void)context;
    if (PCBreakpointWitnessFD<0 || fstat(PCBreakpointWitnessFD,&opened)!=0 || lstat(path,&named)!=0 ||
        !S_ISREG(named.st_mode) || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino) { errno=ESTALE; return -1; }
    return 0;
}

static BOOL PCBreakpointValidPath(NSString *path)
{
    if (![path isKindOfClass:[NSString class]] || [path length]==0U || [path isAbsolutePath]) return NO;
    for (NSString *part in [path pathComponents]) if ([part isEqual:@".."] || [part isEqual:@"."]) return NO;
    return YES;
}

+ (BOOL)isValidBreakpointRelativePath:(NSString *)path
{
    return PCBreakpointValidPath(path);
}

+ (NSArray *)breakpointsForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *path;
    struct stat st;
    id rows;
    NSMutableSet *locations;
    @synchronized(self) {
        path=[self breakpointPathForWorkspaceRoot:workspaceRoot];
        if ([path length]==0U) return nil;
        if (lstat([path fileSystemRepresentation], &st)!=0)
            return (errno==ENOENT ? [NSArray array] : nil);
        if (!S_ISREG(st.st_mode)) return nil;
        rows=PCDebuggerHistoryReadBoundPropertyList(path);
        if (![rows isKindOfClass:[NSArray class]]) return nil;
        locations=[NSMutableSet set];
        for (id row in rows) {
            id number; long long line; NSArray *location;
            if (![row isKindOfClass:[NSDictionary class]] || !PCBreakpointValidPath([row objectForKey:@"path"])) return nil;
            number=[row objectForKey:@"line"];
            if (![number isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)number)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)number)) return nil;
            line=[number longLongValue];
            if (line<1 || line>UINT_MAX || [number doubleValue]!=(double)line) return nil;
            location=[NSArray arrayWithObjects:[row objectForKey:@"path"], number, nil];
            if ([locations containsObject:location]) return nil;
            [locations addObject:location];
        }
        return rows;
    }
    return nil;
}

+ (BOOL)updateBreakpointForWorkspaceRoot:(NSString *)workspaceRoot relativePath:(NSString *)relativePath
                                    line:(unsigned int)line enabled:(BOOL)enabled toggle:(BOOL)toggle
                                 existed:(BOOL *)existed writtenRow:(NSDictionary **)writtenRow error:(NSError **)error
{
    @synchronized(self) {
        NSArray *existing; NSMutableArray *rows; NSString *path; NSUInteger found=NSNotFound, index;
        NSDictionary *row=nil; struct stat opened, named;
        if (existed) *existed=NO; if (writtenRow) *writtenRow=nil;
        if (!PCBreakpointValidPath(relativePath) || line==0U || [workspaceRoot length]==0U) goto failure;
        path=[self breakpointPathForWorkspaceRoot:workspaceRoot];
        existing=[self breakpointsForWorkspaceRoot:workspaceRoot];
        if (path==nil || existing==nil) goto failure;
        rows=[NSMutableArray arrayWithArray:existing];
        for (index=0U; index<[rows count]; index++) {
            NSDictionary *candidate=[rows objectAtIndex:index];
            if ([[candidate objectForKey:@"path"] isEqual:relativePath] && [[candidate objectForKey:@"line"] unsignedIntValue]==line) { found=index; break; }
        }
        if (existed) *existed=(found!=NSNotFound);
        if (toggle) enabled=(found==NSNotFound);
        if (enabled) {
            row=[NSDictionary dictionaryWithObjectsAndKeys:relativePath,@"path",[NSNumber numberWithUnsignedInt:line],@"line",[NSDate date],@"updated_at",nil];
            if (found==NSNotFound) [rows addObject:row]; else [rows replaceObjectAtIndex:found withObject:row];
        } else if (found!=NSNotFound) [rows removeObjectAtIndex:found];
        PCBreakpointClearWitness();
        if (!PCDurableWriteObject(rows,path) || [PCWorkspaceIdentity ownedHistoryFilePathForWorkspaceRoot:workspaceRoot childName:@"debugger-breakpoints.plist" allowMissing:NO error:NULL]==nil) goto failure;
        if (enabled && writtenRow!=NULL) {
            NSArray *verified=PCDebuggerHistoryReadBoundPropertyListPinned(path, &PCBreakpointWitnessFD);
            NSDictionary *persisted=nil;
            NSData *encoded=[NSPropertyListSerialization dataFromPropertyList:row format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
            id expected=(encoded != nil ? [NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            NSData *encodedRows=[NSPropertyListSerialization dataFromPropertyList:rows format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
            id expectedRows=(encodedRows != nil ? [NSPropertyListSerialization propertyListFromData:encodedRows mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            if ([verified isKindOfClass:[NSArray class]]) for (id candidate in verified) if ([candidate isKindOfClass:[NSDictionary class]] && [[candidate objectForKey:@"path"] isEqual:relativePath] && [[candidate objectForKey:@"line"] unsignedIntValue]==line) { persisted=candidate; break; }
            if ([verified isEqual:expectedRows] && [persisted isEqual:expected] && PCBreakpointWitnessFD>=0 && fstat(PCBreakpointWitnessFD,&opened)==0 && lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(opened.st_mode) && opened.st_dev==named.st_dev && opened.st_ino==named.st_ino) {
                *writtenRow=[[persisted retain] autorelease];
                if (found==NSNotFound) { PCBreakpointWitness=[persisted retain]; PCBreakpointWitnessPath=[path copy]; }
                else PCBreakpointClearWitness();
            } else PCBreakpointClearWitness();
        }
        return YES;
    failure:
        if (error) *error=[NSError errorWithDomain:PCDebuggerHistoryErrorDomain code:4 userInfo:[NSDictionary dictionaryWithObject:@"The workspace breakpoint ledger is unavailable or could not be safely updated." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    return NO;
}

+ (BOOL)rollbackBreakpointForWorkspaceRoot:(NSString *)workspaceRoot row:(NSDictionary *)row error:(NSError **)error
{
    @synchronized(self) {
        struct stat opened, named; NSArray *rows; BOOL found=NO;
        NSMutableArray *updated; NSData *data; int status;
        NSString *path=[self breakpointPathForWorkspaceRoot:workspaceRoot];
        if (row==nil || row!=PCBreakpointWitness || ![path isEqual:PCBreakpointWitnessPath] || PCBreakpointWitnessFD<0 ||
            fstat(PCBreakpointWitnessFD,&opened)!=0 || lstat([path fileSystemRepresentation],&named)!=0 ||
            opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino) goto unavailable;
        rows=[self breakpointsForWorkspaceRoot:workspaceRoot];
        for (NSDictionary *candidate in rows) if ([candidate isEqual:row]) { found=YES; break; }
        if (!found) goto unavailable;
        updated=[NSMutableArray arrayWithArray:rows]; [updated removeObject:row];
        data=[NSPropertyListSerialization dataFromPropertyList:updated format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        if (data==nil) goto unavailable;
        status=pc_df_write_file_checked([path fileSystemRepresentation],[data bytes],[data length],-1,PCBreakpointBeforeRollback,NULL);
        PCBreakpointClearWitness();
        if (status==0) return YES;
        if (error) *error=[NSError errorWithDomain:PCDebuggerHistoryErrorDomain code:4 userInfo:[NSDictionary dictionaryWithObject:@"Breakpoint rollback could not be confirmed." forKey:NSLocalizedDescriptionKey]];
        return NO;
    unavailable:
        if (row==PCBreakpointWitness) PCBreakpointClearWitness();
        if (error) *error=[NSError errorWithDomain:PCDebuggerHistoryErrorDomain code:4 userInfo:[NSDictionary dictionaryWithObject:@"The retained breakpoint changed or could not be verified; rollback was not applied." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    return NO;
}

+ (BOOL)setBreakpointForWorkspaceRoot:(NSString *)workspaceRoot relativePath:(NSString *)relativePath line:(unsigned int)line enabled:(BOOL)enabled error:(NSError **)error
{
    return [self updateBreakpointForWorkspaceRoot:workspaceRoot relativePath:relativePath line:line enabled:enabled toggle:NO existed:NULL writtenRow:NULL error:error];
}

@end
