#include "../Workspace/PCTextStreamCore.h"
#import "PCCommandHistoryStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Process/PCProcessLauncher.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <pthread.h>
#include <limits.h>
#include <stdio.h>
#include "../Stage16/PCIdentity.h"
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */



/* LT2 W1-28-009: the one bounded reader of this store, read from the tail (the Runtime store's PCRuntimeHistoryReadBoundTail
 * pattern).  maxBytes NSUIntegerMax reads the whole file (the store's own property lists); the Commands pane reads at most the last
 * maxBytes of a raw log, which run_command never bounds (owner decision), so a very large log can no longer exhaust memory there. */
static NSData *PCCommandHistoryReadBoundTail(NSString *path, unsigned long long maxBytes, BOOL *truncated)
{
    struct stat before, opened, after; int descriptor; NSMutableData *data; unsigned long long length,start,readStart,targetBytes,totalRead=0ULL; unsigned char buffer[65536]; NSUInteger cut;
    if (truncated != NULL) *truncated=NO;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U || maxBytes==0ULL) return nil;
    if (lstat([path fileSystemRepresentation], &before)!=0 || !S_ISREG(before.st_mode)) return nil;
    descriptor=open([path fileSystemRepresentation], O_RDONLY); if (descriptor<0) return nil;
    if (fstat(descriptor, &opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size<0) { (void)close(descriptor); return nil; }
    length=(unsigned long long)opened.st_size; start=(length>maxBytes ? length-maxBytes : 0ULL); readStart=(start>3ULL ? start-3ULL : 0ULL); targetBytes=length-readStart;
    if (targetBytes>(unsigned long long)NSUIntegerMax || (readStart>0ULL && lseek(descriptor, (off_t)readStart, SEEK_SET)<0)) { (void)close(descriptor); return nil; }
    data=[NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead<targetBytes) { size_t wanted=sizeof(buffer); unsigned long long remaining=targetBytes-totalRead; if (remaining<(unsigned long long)wanted) wanted=(size_t)remaining; ssize_t count=read(descriptor,buffer,wanted); if (count>0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead+=(unsigned long long)count; continue; } if (count==0) break; if (errno==EINTR) continue; (void)close(descriptor); return nil; }
    if (fstat(descriptor, &after)!=0 || !S_ISREG(after.st_mode) || opened.st_dev != after.st_dev || opened.st_ino != after.st_ino || opened.st_size != after.st_size || totalRead != targetBytes) { (void)close(descriptor); return nil; }
    (void)close(descriptor); if (truncated != NULL) *truncated=(start>0ULL); cut=pc_ts_utf8_safe_tail_start([data bytes],[data length],(size_t)(start-readStart)); return [data subdataWithRange:NSMakeRange(cut,[data length]-cut)];
}

static NSData *PCCommandHistoryReadBoundRegularFile(NSString *path)
{
    return PCCommandHistoryReadBoundTail(path, (unsigned long long)NSUIntegerMax, NULL);
}

static NSDictionary *PCCommandHistoryReadBoundDictionaryPropertyList(NSString *path)
{
    NSData *data = PCCommandHistoryReadBoundRegularFile(path);
    if (data == nil) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static BOOL PCCommandHistorySafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *identifier=(NSString *)value;
    return (![identifier hasPrefix:@"."] && [[identifier lastPathComponent] isEqualToString:identifier]);
}

static BOOL PCCommandHistoryCanonicalReceiptName(NSString *name)
{
    if (![name isKindOfClass:[NSString class]] || ![name hasPrefix:@"COMMAND-"] || ![[name pathExtension] isEqual:@"plist"]) return NO;
    NSString *identifier=[name stringByDeletingPathExtension];
    if ([identifier length]!=24U) return NO;
    NSString *suffix=[identifier substringFromIndex:8U];
    return [suffix rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789ABCDEF"] invertedSet]].location==NSNotFound;
}

static NSString *PCCommandHistoryOwnedDirectory(NSString *parent, NSString *name, BOOL createIfMissing)
{
    return PCWorkspaceIdentityResolvedDirectory(parent,name,createIfMissing);
}

static NSString *PCCommandHistoryOwnedRegularChild(NSString *root, NSString *name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static BOOL PCCommandHistoryOwnedLogPath(NSString *root, NSString *expectedName, id value, NSString **outPath)
{
    if (outPath != NULL) *outPath=nil;
    if (value == nil) return YES;
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        ![expectedName isKindOfClass:[NSString class]] || [expectedName length] == 0U ||
        ![value isKindOfClass:[NSString class]] || ![(NSString *)value isAbsolutePath]) return NO;
    NSString *resolvedRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *expected=[[root stringByAppendingPathComponent:expectedName] stringByStandardizingPath];
    NSString *candidate=[(NSString *)value stringByStandardizingPath];
    if (![candidate isEqualToString:expected]) return NO;
    NSDictionary *rootAttributes=[[NSFileManager defaultManager] fileAttributesAtPath:root traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return NO;
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes == nil) {
        if (outPath != NULL) *outPath=expected;
        return YES;
    }
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return NO;
    NSString *resolvedCandidate=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[resolvedRoot hasSuffix:@"/"] ? resolvedRoot : [resolvedRoot stringByAppendingString:@"/"];
    if (![resolvedCandidate hasPrefix:prefix]) return NO;
    if (outPath != NULL) *outPath=resolvedCandidate;
    return YES;
}

@interface PCCommandHistoryClaimPin : NSObject
{
@public
    int descriptor, rootFD, baseFD, kindFD;
    long ownerPID;
    NSString *rootPath, *identifier;
    dev_t rootDevice, baseDevice, kindDevice, claimDevice;
    ino_t rootInode, baseInode, kindInode, claimInode;
}
@end
@implementation PCCommandHistoryClaimPin
- (id)init
{
    self=[super init];
    if (self) descriptor=rootFD=baseFD=kindFD=-1;
    return self;
}
- (void)dealloc
{
    if (descriptor>=0) (void)close(descriptor); /* never unlock an inherited description */
    if (rootFD>=0) (void)close(rootFD);
    if (baseFD>=0) (void)close(baseFD);
    if (kindFD>=0) (void)close(kindFD);
    [rootPath release]; [identifier release]; [super dealloc];
}
@end

static void PCCommandHistoryCancelPin(void *context)
{
    PCCommandHistoryClaimPin **pin=(PCCommandHistoryClaimPin **)context;
    [*pin release]; *pin=nil;
}

static int PCCommandHistoryOpenPinDirectory(NSString *path, struct stat *opened)
{
    int fd, flags=O_RDONLY, pathLength; struct stat named; char name[PATH_MAX];
    const char *raw=[path fileSystemRepresentation];
    if (raw==NULL) return -1;
    pathLength=snprintf(name,sizeof(name),"%s",raw); if (pathLength<0 || pathLength>=(int)sizeof(name)) return -1;
#ifdef O_NOFOLLOW
    flags|=O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags|=O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    flags|=O_CLOEXEC;
#endif
    fd=open(name,flags);
    if (fd<0) return -1;
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)!=0 || fstat(fd,opened)!=0 || !S_ISDIR(opened->st_mode) ||
        lstat(name,&named)!=0 || !S_ISDIR(named.st_mode) ||
        opened->st_dev!=named.st_dev || opened->st_ino!=named.st_ino) { close(fd); return -1; }
    return fd;
}

static PCCommandHistoryClaimPin *PCCommandHistoryNewClaimPin(Class owner, NSString *identifier, BOOL *missing, BOOL *busy)
{
    NSString *rootPath,*basePath,*kindPath,*claimPath;
    struct stat root,base,kind,claim; int flags=O_RDONLY,rc,oldCancel,restoreStatus=0; BOOL ready=NO, held=NO;
    PCCommandHistoryClaimPin *pin=nil, *result=nil;
    if (missing!=NULL) *missing=NO;
    if (busy!=NULL) *busy=NO;
    if (!PCCommandHistorySafeIdentifier(identifier) || ![identifier hasPrefix:@"COMMAND-"] || [identifier UTF8String]==NULL ||
        strlen([identifier UTF8String])!=[identifier lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || !pc_id_valid([identifier UTF8String])) return nil;
    rootPath=[owner historyRoot]; basePath=[rootPath stringByAppendingPathComponent:@".PantheonIdentityClaims"];
    kindPath=[basePath stringByAppendingPathComponent:@"COMMAND"]; claimPath=[kindPath stringByAppendingPathComponent:identifier];
    if (lstat([rootPath fileSystemRepresentation],&root)!=0 || !S_ISDIR(root.st_mode)) return nil;
    if (lstat([basePath fileSystemRepresentation],&base)!=0) { if (missing!=NULL && errno==ENOENT) *missing=YES; return nil; }
    if (!S_ISDIR(base.st_mode)) return nil;
    if (lstat([kindPath fileSystemRepresentation],&kind)!=0) { if (missing!=NULL && errno==ENOENT) *missing=YES; return nil; }
    if (!S_ISDIR(kind.st_mode)) return nil;
    if (lstat([claimPath fileSystemRepresentation],&claim)!=0) { if (missing!=NULL && errno==ENOENT) *missing=YES; return nil; }
    if (!S_ISDIR(claim.st_mode)) return nil;
#ifdef O_NOFOLLOW
    flags|=O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags|=O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    flags|=O_CLOEXEC;
#endif
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return nil;
    pthread_cleanup_push(PCCommandHistoryCancelPin,&pin);
    @try {
        do {
            pin=[[PCCommandHistoryClaimPin alloc] init]; if (pin==nil) break;
            pin->ownerPID=(long)getpid();
            pin->rootPath=[rootPath copy]; pin->identifier=[identifier copy];
            if (pin->rootPath==nil || pin->identifier==nil) break;
            pin->rootFD=PCCommandHistoryOpenPinDirectory(rootPath,&root); if (pin->rootFD<0) break;
            pin->baseFD=PCCommandHistoryOpenPinDirectory(basePath,&base); if (pin->baseFD<0) break;
            pin->kindFD=PCCommandHistoryOpenPinDirectory(kindPath,&kind); if (pin->kindFD<0) break;
            pin->descriptor=open([claimPath fileSystemRepresentation],flags);
            if (pin->descriptor<0 || fcntl(pin->descriptor,F_SETFD,FD_CLOEXEC)!=0) break;
            pin->rootDevice=root.st_dev; pin->rootInode=root.st_ino; pin->baseDevice=base.st_dev; pin->baseInode=base.st_ino;
            pin->kindDevice=kind.st_dev; pin->kindInode=kind.st_ino; pin->claimDevice=claim.st_dev; pin->claimInode=claim.st_ino;
            if (![owner claimPin:pin validForIdentifier:identifier]) break;
            do { rc=flock(pin->descriptor,LOCK_EX|LOCK_NB); } while (rc!=0 && errno==EINTR);
            if (rc!=0) {
                int lockError=errno;
                if (lockError==EWOULDBLOCK && [owner claimPin:pin validForIdentifier:identifier]) held=YES;
                break;
            }
            if (![owner claimPin:pin validForIdentifier:identifier]) break;
            ready=YES;
        } while (0);
    } @catch (id exception) { PCCommandHistoryCancelPin(&pin); @throw; }
      @finally { if (!ready) PCCommandHistoryCancelPin(&pin); restoreStatus=pthread_setcancelstate(oldCancel,NULL); }
    if (restoreStatus!=0) { PCCommandHistoryCancelPin(&pin); ready=NO; }
    if (oldCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    if (ready) { result=pin; pin=nil; }
    pthread_cleanup_pop(0);
    if (busy!=NULL) *busy=(held && restoreStatus==0);
    return result;
}


@implementation PCCommandHistoryStore

+ (BOOL)claimPin:(PCCommandHistoryClaimPin *)pin validForIdentifier:(NSString *)identifier
{
    struct stat root,base,kind,claim,held,openedRoot,openedBase,openedKind;
    NSString *basePath, *kindPath, *claimPath;
    if (pin==nil || pin->ownerPID!=(long)getpid() || ![identifier isEqual:pin->identifier]) return NO;
    basePath=[pin->rootPath stringByAppendingPathComponent:@".PantheonIdentityClaims"];
    kindPath=[basePath stringByAppendingPathComponent:@"COMMAND"];
    claimPath=[kindPath stringByAppendingPathComponent:identifier];
    return pin->rootFD>=0 && fstat(pin->rootFD,&openedRoot)==0 && S_ISDIR(openedRoot.st_mode) && openedRoot.st_dev==pin->rootDevice && openedRoot.st_ino==pin->rootInode &&
        pin->baseFD>=0 && fstat(pin->baseFD,&openedBase)==0 && S_ISDIR(openedBase.st_mode) && openedBase.st_dev==pin->baseDevice && openedBase.st_ino==pin->baseInode &&
        pin->kindFD>=0 && fstat(pin->kindFD,&openedKind)==0 && S_ISDIR(openedKind.st_mode) && openedKind.st_dev==pin->kindDevice && openedKind.st_ino==pin->kindInode &&
        lstat([pin->rootPath fileSystemRepresentation],&root)==0 && S_ISDIR(root.st_mode) && root.st_dev==pin->rootDevice && root.st_ino==pin->rootInode &&
        lstat([basePath fileSystemRepresentation],&base)==0 && S_ISDIR(base.st_mode) && base.st_dev==pin->baseDevice && base.st_ino==pin->baseInode &&
        lstat([kindPath fileSystemRepresentation],&kind)==0 && S_ISDIR(kind.st_mode) && kind.st_dev==pin->kindDevice && kind.st_ino==pin->kindInode &&
        lstat([claimPath fileSystemRepresentation],&claim)==0 && S_ISDIR(claim.st_mode) && claim.st_dev==pin->claimDevice && claim.st_ino==pin->claimInode &&
        pin->descriptor>=0 && fstat(pin->descriptor,&held)==0 && S_ISDIR(held.st_mode) && held.st_dev==pin->claimDevice && held.st_ino==pin->claimInode;
}

 + (PCCommandHistoryClaimPin *)newClaimPinForIdentifier:(NSString *)identifier missing:(BOOL *)missing
{ return PCCommandHistoryNewClaimPin(self,identifier,missing,NULL); }

+ (NSString *)supportRoot
{
    NSArray *paths = NSSearchPathForDirectoriesInDomains(
        NSApplicationSupportDirectory, NSUserDomainMask, YES);
    if ([paths count] == 0)
        return nil;
    return PCCommandHistoryOwnedDirectory(
        [paths objectAtIndex:0], @"Pantheon Code", YES);
}

+ (NSString *)ensureDirectory:(NSString *)name
{
    return PCCommandHistoryOwnedDirectory([self supportRoot],name,YES);
}

+ (NSString *)historyRoot
{
    return [self ensureDirectory:@"CommandHistory"];
}

+ (NSString *)logRoot
{
    return [self ensureDirectory:@"CommandLogs"];
}

+ (NSDictionary *)reconcileInterruptedRecordsForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSMutableArray *interrupted=[NSMutableArray array], *unreadable=[NSMutableArray array], *writeFailed=[NSMutableArray array];
    NSString *root=[self historyRoot];
    NSString *expected=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=([expected isEqual:@"/"] ? expected : [expected stringByAppendingString:@"/"]);
    NSArray *names=([root length] && [expected length] ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL] : nil);
    if (names==nil) [unreadable addObject:@"history"];
    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) { [unreadable addObject:@"history"]; return [NSDictionary dictionaryWithObjectsAndKeys:interrupted,@"interrupted",unreadable,@"unreadable",writeFailed,@"write_failed",nil]; }
    @try { for (NSString *name in names) {
        if (!PCCommandHistoryCanonicalReceiptName(name)) continue;
        NSString *identifier=[name stringByDeletingPathExtension];
        NSString *path=PCCommandHistoryOwnedRegularChild(root,name,NO);
        NSDictionary *initial=(path!=nil ? PCCommandHistoryReadBoundDictionaryPropertyList(path) : nil);
        if (![initial isKindOfClass:[NSDictionary class]] || ![[initial objectForKey:@"command_identifier"] isEqual:identifier]) { [unreadable addObject:identifier]; continue; }
        NSString *stored=[initial objectForKey:@"workspace_root"];
        if (![stored isKindOfClass:[NSString class]]) { [unreadable addObject:identifier]; continue; }
        NSString *actual=[[[stored stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (![actual isEqual:expected] && ![actual hasPrefix:prefix]) continue;
        NSString *state=[initial objectForKey:@"state"];
        if (![state isEqual:@"RUNNING"] && ![state isEqual:@"OUTCOME_UNKNOWN"]) continue;
        /* A claim establishes process custody, not which workspace
         * incarnation created this path-keyed record. Preserve its bytes and
         * report it as unreconciled until an owner can prove that association. */
        [unreadable addObject:identifier];
    } } @finally { (void)pthread_setcancelstate(oldCancel,NULL); if (oldCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel(); }
    return [NSDictionary dictionaryWithObjectsAndKeys:interrupted,@"interrupted",unreadable,@"unreadable",writeFailed,@"write_failed",nil];
}

 + (BOOL)persistRecord:(NSDictionary *)record error:(NSError **)error
{
    NSString *identifier = [record objectForKey:@"command_identifier"];
    if (!PCCommandHistorySafeIdentifier(identifier) ||
        ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"started_at"] isKindOfClass:[NSDate class]]) return NO;

    NSString *root = [self historyRoot];
    NSString *logRoot = [self logRoot];
    if ([root length] == 0 || [logRoot length] == 0)
        return NO;
    if (!PCCommandHistoryOwnedLogPath(logRoot,[identifier stringByAppendingString:@".stdout.log"],[record objectForKey:@"stdout_log_path"],NULL) ||
        !PCCommandHistoryOwnedLogPath(logRoot,[identifier stringByAppendingString:@".stderr.log"],[record objectForKey:@"stderr_log_path"],NULL) ||
        !PCCommandHistoryOwnedLogPath(logRoot,[identifier stringByAppendingString:@".combined.log"],[record objectForKey:@"combined_log_path"],NULL)) return NO;

    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    BOOL result=NO;
    @try {
        @synchronized(self) {
            NSString *recordName=[identifier stringByAppendingPathExtension:@"plist"];
            NSString *path=PCCommandHistoryOwnedRegularChild(root,recordName,YES);
            result=([path length] != 0U && PCDurableWriteRecordObject(record,path) &&
                PCCommandHistoryOwnedRegularChild(root,recordName,NO)!=nil);
        }
    } @finally { (void)pthread_setcancelstate(oldCancel,NULL); if (oldCancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel(); }
    return result;
}

/* Exact owner read for an in-flight result crossing.  It never uses the
 * presentation list's 500-record truncation or follows an unowned leaf. */
+ (NSDictionary *)retainedRecordForIdentifier:(NSString *)identifier workspaceRoot:(NSString *)workspaceRoot
{
    if (!PCCommandHistorySafeIdentifier(identifier) || ![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length]==0U) return nil;
    NSString *root=[self historyRoot], *logRoot=[self logRoot];
    NSString *path=PCCommandHistoryOwnedRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO);
    NSDictionary *record=(path!=nil ? PCCommandHistoryReadBoundDictionaryPropertyList(path) : nil);
    id storedRoot=[record objectForKey:@"workspace_root"];
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"command_identifier"] isEqual:identifier] ||
        ![storedRoot isKindOfClass:[NSString class]] || ![[record objectForKey:@"started_at"] isKindOfClass:[NSDate class]]) return nil;
    NSString *expected=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *actual=[[[storedRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![expected isEqual:actual]) return nil;
    for (NSString *stream in [NSArray arrayWithObjects:@"stdout",@"stderr",@"combined",nil]) {
        NSString *key=[stream stringByAppendingString:@"_log_path"];
        NSString *name=[NSString stringWithFormat:@"%@.%@.log",identifier,stream];
        NSString *owned=nil;
        if (![[record objectForKey:key] isKindOfClass:[NSString class]] || !PCCommandHistoryOwnedLogPath(logRoot,name,[record objectForKey:key],&owned) ||
            owned==nil || ![[[[NSFileManager defaultManager] fileAttributesAtPath:owned traverseLink:NO] objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return nil;
    }
    return record;
}


+ (NSArray *)historyForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    if (failure != NULL) *failure = nil;
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length]==0U) return [NSArray array];
    NSString *canonical = [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonical length] == 0)
        return [NSArray array];

    NSString *root = [self historyRoot];
    NSError *listError = nil;
    NSArray *files = nil;
    if ([root length] == 0U) {   /* Rev5 P11-03: the directory is created when missing, so nil is an unreadable history, not an empty one */
        if (failure != NULL) *failure = @"the command history location could not be opened";
        return nil;
    }
    files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError];
    if (files == nil) {
        if (failure != NULL) *failure = [NSString stringWithFormat:@"the command history cannot be listed (%@)",
            (listError != nil ? [listError localizedDescription] : @"unknown error")];
        return nil;
    }
    NSMutableArray *records = [NSMutableArray array];
    NSEnumerator *enumerator = [files objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        BOOL stdoutBound, stderrBound, combinedBound;
        if (![[name pathExtension] isEqualToString:@"plist"])
            continue;
        NSString *recordPath=PCCommandHistoryOwnedRegularChild(root,name,NO);
        if ([recordPath length] == 0U) { if(failure && *failure==nil)*failure=@"Some command records could not be verified"; continue; }
        NSDictionary *record = PCCommandHistoryReadBoundDictionaryPropertyList(recordPath);
        if (![record isKindOfClass:[NSDictionary class]]) { if(failure && *failure==nil)*failure=@"Some command records could not be read"; continue; }
        id identifier=[record objectForKey:@"command_identifier"];
        id recordWorkspace=[record objectForKey:@"workspace_root"];
        id startedAt=[record objectForKey:@"started_at"];
        if (![[record objectForKey:@"state"] isKindOfClass:[NSString class]]) { if(failure && *failure==nil)*failure=@"Some command records are malformed"; continue; }
        if (!PCCommandHistorySafeIdentifier(identifier) ||
            ![[(NSString *)identifier stringByAppendingPathExtension:@"plist"] isEqualToString:name] ||
            ![recordWorkspace isKindOfClass:[NSString class]] || ![startedAt isKindOfClass:[NSDate class]]) { if(failure && *failure==nil)*failure=@"Some command records are malformed"; continue; }
        NSString *recordRoot=[[[(NSString *)recordWorkspace stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        /* A former pathname and timestamp do not bind this global record
         * to the relocated workspace's incarnation. */
        if (![recordRoot isEqual:canonical]) continue;
        NSString *ownedStdout=nil, *ownedStderr=nil, *ownedCombined=nil;
        NSString *logRoot=[self logRoot];
        stdoutBound=PCCommandHistoryOwnedLogPath(logRoot,[(NSString *)identifier stringByAppendingString:@".stdout.log"],[record objectForKey:@"stdout_log_path"],&ownedStdout);
        stderrBound=PCCommandHistoryOwnedLogPath(logRoot,[(NSString *)identifier stringByAppendingString:@".stderr.log"],[record objectForKey:@"stderr_log_path"],&ownedStderr);
        combinedBound=PCCommandHistoryOwnedLogPath(logRoot,[(NSString *)identifier stringByAppendingString:@".combined.log"],[record objectForKey:@"combined_log_path"],&ownedCombined);
        NSMutableDictionary *safeRecord=[NSMutableDictionary dictionaryWithDictionary:record];
        if (!stdoutBound) [safeRecord removeObjectForKey:@"stdout_log_path"];
        if (!stderrBound) [safeRecord removeObjectForKey:@"stderr_log_path"];
        if (!combinedBound) [safeRecord removeObjectForKey:@"combined_log_path"];
        if ((!stdoutBound || !stderrBound || !combinedBound) && failure && *failure==nil) *failure=@"Some command log bindings are unavailable";
        if (ownedStdout!=nil) [safeRecord setObject:ownedStdout forKey:@"stdout_log_path"];
        if (ownedStderr!=nil) [safeRecord setObject:ownedStderr forKey:@"stderr_log_path"];
        if (ownedCombined!=nil) [safeRecord setObject:ownedCombined forKey:@"combined_log_path"];
        /* A foreign incarnation alone does not establish interruption. */
        if ([[safeRecord objectForKey:@"state"] isEqual:@"RUNNING"] &&
            ![[safeRecord objectForKey:@"owner_process_incarnation"] isEqual:PCProcessIncarnationToken()]) {
            BOOL claimMissing=NO, claimBusy=NO;
            PCCommandHistoryClaimPin *pin=PCCommandHistoryNewClaimPin(self,identifier,&claimMissing,&claimBusy);
            [pin release];
            [safeRecord setObject:@"RUNNING" forKey:@"recorded_state"];
            {
                id prior=[safeRecord objectForKey:@"message"];
                id owner=[safeRecord objectForKey:@"owner_process_incarnation"];
                NSString *note=([owner isKindOfClass:[NSString class]] && [owner length]>0U
                    ? ((pin==nil && claimBusy) ? @"Recorded active in another instance; its command claim is held." : @"Recorded active in another instance; current state unavailable.")
                    : ((pin==nil && claimBusy) ? @"Recorded active; the command claim is held, but its owning instance is unavailable." : @"Recorded active; owning instance and current state unavailable."));
                [safeRecord setObject:([prior isKindOfClass:[NSString class]] && [prior length]>0U ? [NSString stringWithFormat:@"%@ %@",prior,note] : note) forKey:@"message"];
            }
            [safeRecord setObject:[NSNumber numberWithBool:YES] forKey:@"outcome_unknown"];
        }
        [records addObject:safeRecord];
    }

    NSSortDescriptor *sort = [[[NSSortDescriptor alloc]
        initWithKey:@"started_at" ascending:NO] autorelease];
    [records sortUsingDescriptors:[NSArray arrayWithObject:sort]];

    /*
     * Keep the classic-Mac presentation bounded while leaving the durable
     * underlying audit records intact on disk.
     */
    if ([records count] > 500) {
        return [records subarrayWithRange:NSMakeRange(0, 500)];
    }

    return records;
}


+ (NSString *)logTextForCommandRecord:(NSDictionary *)record key:(NSString *)key maxBytes:(unsigned long long)maxBytes
{
    return [self logTextForCommandRecord:record key:key maxBytes:maxBytes available:NULL truncated:NULL];
}

+ (NSString *)logTextForCommandRecord:(NSDictionary *)record key:(NSString *)key maxBytes:(unsigned long long)maxBytes available:(BOOL *)available truncated:(BOOL *)truncated
{
    if (available != NULL) *available=NO;
    if (truncated != NULL) *truncated=NO;
    if (![record isKindOfClass:[NSDictionary class]] ||
        ![key isKindOfClass:[NSString class]] || maxBytes == 0ULL) return nil;

    NSString *identifier=[record objectForKey:@"command_identifier"];
    if (!PCCommandHistorySafeIdentifier(identifier)) return nil;

    NSString *suffix=nil;
    if ([key isEqualToString:@"stdout_log_path"]) suffix=@".stdout.log";
    else if ([key isEqualToString:@"stderr_log_path"]) suffix=@".stderr.log";
    else if ([key isEqualToString:@"combined_log_path"]) suffix=@".combined.log";
    else return nil;

    NSString *logRoot=[self logRoot];
    if ([logRoot length] == 0U) return nil;
    NSString *expectedName=[identifier stringByAppendingString:suffix];
    NSString *ownedPath=nil;
    if (!PCCommandHistoryOwnedLogPath(logRoot,expectedName,[record objectForKey:key],&ownedPath) ||
        [ownedPath length] == 0U) return nil;

    NSData *data=PCCommandHistoryReadBoundTail(ownedPath, maxBytes, truncated);
    if (data == nil) return nil;
    NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text=[[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    if (available != NULL) *available=(text != nil);
    return text;
}


/* Global receipts have no current-investigation ownership witness. Leave
 * them untouched rather than pruning unrelated evidence. */

@end
