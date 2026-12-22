#import "../UI/PCRegionalDate.h"
#import "PCW33TableSizing.h"
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#import "PCTasksPane.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Agent/PCTaskHistoryStore.h"
#import "../Conductor/PCConductorCore.h"
#import "../JSON/PCJSON.h"
#import "../Process/PCProcessLauncher.h"
#import "../Changes/PCChangeLedger.h"
#import "../Build/PCBuildHistoryStore.h"
#import "../Application/PCConductorPresenting.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Stage16/PCLineageOwner.h"
#include "../Stage16/PCLineageCore.h"
#import "../Editor/PCSourceDocument.h"
#include "../Changes/PCDurableFile.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>

@interface PCTasksPane (W33RunToggle)
- (void)w33ToggleRunRowsAtRow:(NSInteger)row;
@end
/* Owner, 15 Dec: a real disclosure triangle in the State column (shown, open or closed), not a text arrow. */
@interface PCTaskStateCell : NSTextFieldCell
{
    int _disclosure;   /* 0 none, 1 closed, 2 open, 3 a run row (indented, no triangle) */
}
- (void)setDisclosure:(int)disclosure;
@end
@implementation PCTaskStateCell
- (void)setDisclosure:(int)disclosure { _disclosure=disclosure; }
- (id)copyWithZone:(NSZone *)zone { PCTaskStateCell *copy=[super copyWithZone:zone]; copy->_disclosure=_disclosure; return copy; }
- (void)drawWithFrame:(NSRect)frame inView:(NSView *)view
{
    NSRect text=frame;
    if (_disclosure==1 || _disclosure==2) {
        NSButtonCell *triangle=[[[NSButtonCell alloc] init] autorelease];
        [triangle setBezelStyle:NSDisclosureBezelStyle]; [triangle setButtonType:NSOnOffButton]; [triangle setTitle:@""];
        [triangle setControlSize:NSSmallControlSize]; [triangle setState:(_disclosure==2 ? NSOnState : NSOffState)];
        [triangle drawWithFrame:NSMakeRect(NSMinX(frame)+1.0,NSMinY(frame)+floor((NSHeight(frame)-14.0)/2.0),14.0,14.0) inView:view];
    }
    if (_disclosure!=0) { text.origin.x+=16.0; text.size.width=MAX((CGFloat)0.0,NSWidth(text)-16.0); }
    [super drawWithFrame:text inView:view];
}
@end

@interface PCTasksTableView : NSTableView
@end
@implementation PCTasksTableView
- (void)mouseDown:(NSEvent *)event
{
    NSPoint point=[self convertPoint:[event locationInWindow] fromView:nil]; NSInteger row=[self rowAtPoint:point], column=[self columnAtPoint:point];
    if (row>=0 && column>=0 && [[[[self tableColumns] objectAtIndex:(NSUInteger)column] identifier] isEqual:@"state"] && point.x<NSMinX([self frameOfCellAtColumn:column row:row])+18.0 && [[self delegate] respondsToSelector:@selector(w33ToggleRunRowsAtRow:)]) {
        [(PCTasksPane *)[self delegate] w33ToggleRunRowsAtRow:row]; return;
    }
    [super mouseDown:event];
}
@end

@interface PCSourceDocument (PCTaskExportPredecessor)
+ (NSString *)retainPredecessorAtPath:(NSString *)path admittedSHA:(NSData *)sha workspaceRoot:(NSString *)workspaceRoot error:(NSError **)error;
@end

/* Quick name/identity snapshot taken after the Save panel. The worker checks
 * it against a full byte observation before doing any export work. */
static NSDictionary *PCTasksExportMetadata(NSString *path)
{
    struct stat parent, parentAfter, first, second;
    NSString *directory=[path stringByDeletingLastPathComponent];
    const char *name=[path fileSystemRepresentation], *dir=[directory fileSystemRepresentation];
    if (name==NULL || dir==NULL || ![path isAbsolutePath] || lstat(dir,&parent)!=0 || !S_ISDIR(parent.st_mode)) return nil;
    if (lstat(name,&first)!=0) {
        if (errno!=ENOENT || lstat(dir,&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) || parent.st_dev!=parentAfter.st_dev || parent.st_ino!=parentAfter.st_ino) return nil;
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"exists",[NSNumber numberWithUnsignedLongLong:parent.st_dev],@"parentDevice",[NSNumber numberWithUnsignedLongLong:parent.st_ino],@"parentInode",nil];
    }
    if (!S_ISREG(first.st_mode) || first.st_size<0 || lstat(name,&second)!=0 || lstat(dir,&parentAfter)!=0 || !S_ISREG(second.st_mode) || !S_ISDIR(parentAfter.st_mode) ||
        parent.st_dev!=parentAfter.st_dev || parent.st_ino!=parentAfter.st_ino || first.st_dev!=second.st_dev || first.st_ino!=second.st_ino || first.st_size!=second.st_size ||
        first.st_mtimespec.tv_sec!=second.st_mtimespec.tv_sec || first.st_mtimespec.tv_nsec!=second.st_mtimespec.tv_nsec ||
        first.st_ctimespec.tv_sec!=second.st_ctimespec.tv_sec || first.st_ctimespec.tv_nsec!=second.st_ctimespec.tv_nsec) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"exists",[NSNumber numberWithUnsignedLongLong:parent.st_dev],@"parentDevice",[NSNumber numberWithUnsignedLongLong:parent.st_ino],@"parentInode",[NSNumber numberWithUnsignedLongLong:second.st_dev],@"device",[NSNumber numberWithUnsignedLongLong:second.st_ino],@"inode",[NSNumber numberWithLongLong:second.st_size],@"size",[NSNumber numberWithLongLong:second.st_mtimespec.tv_sec],@"mtime",[NSNumber numberWithLongLong:second.st_mtimespec.tv_nsec],@"mtimeNsec",[NSNumber numberWithLongLong:second.st_ctimespec.tv_sec],@"ctime",[NSNumber numberWithLongLong:second.st_ctimespec.tv_nsec],@"ctimeNsec",nil];
}

static BOOL PCTasksExportObservationMatchesMetadata(NSDictionary *observation, NSDictionary *metadata)
{
    if (observation==nil || metadata==nil) return NO;
    NSMutableDictionary *withoutDigest=[NSMutableDictionary dictionaryWithDictionary:observation];
    [withoutDigest removeObjectForKey:@"sha"];
    return [withoutDigest isEqual:metadata];
}

/* Transient Save-panel observation, bounded by the opened file's size. */
static NSDictionary *PCTasksExportObservation(NSString *path)
{
    struct stat parent, parentAfter, before, opened, after, named;
    int fd=-1; unsigned char bytes[65536], digest[CC_SHA256_DIGEST_LENGTH];
    unsigned long long remaining; CC_SHA256_CTX hash;
    NSString *directory=[path stringByDeletingLastPathComponent];
    const char *name=[path fileSystemRepresentation], *dir=[directory fileSystemRepresentation];
    if (name==NULL || dir==NULL || ![path isAbsolutePath] || lstat(dir,&parent)!=0 || !S_ISDIR(parent.st_mode)) return nil;
    if (lstat(name,&before)!=0) {
        if (errno!=ENOENT || lstat(dir,&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) || parent.st_dev!=parentAfter.st_dev || parent.st_ino!=parentAfter.st_ino) return nil;
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"exists",[NSNumber numberWithUnsignedLongLong:parent.st_dev],@"parentDevice",[NSNumber numberWithUnsignedLongLong:parent.st_ino],@"parentInode",nil];
    }
    if (!S_ISREG(before.st_mode) || before.st_size<0) return nil;
    fd=open(name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0 || fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino || before.st_size!=opened.st_size) goto fail;
    remaining=(unsigned long long)opened.st_size; CC_SHA256_Init(&hash);
    while (remaining>0ULL) {
        size_t count=(remaining<sizeof(bytes) ? (size_t)remaining : sizeof(bytes));
        ssize_t n=read(fd,bytes,count);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) goto fail;
        CC_SHA256_Update(&hash,bytes,(CC_LONG)n); remaining-=(unsigned long long)n;
    }
    if (fstat(fd,&after)!=0 || lstat(name,&named)!=0 || lstat(dir,&parentAfter)!=0 ||
        !S_ISREG(named.st_mode) || !S_ISDIR(parentAfter.st_mode) || parent.st_dev!=parentAfter.st_dev || parent.st_ino!=parentAfter.st_ino ||
        opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size ||
        opened.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        opened.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        after.st_dev!=named.st_dev || after.st_ino!=named.st_ino || after.st_size!=named.st_size ||
        after.st_mtimespec.tv_sec!=named.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec!=named.st_mtimespec.tv_nsec ||
        after.st_ctimespec.tv_sec!=named.st_ctimespec.tv_sec || after.st_ctimespec.tv_nsec!=named.st_ctimespec.tv_nsec) goto fail;
    if (close(fd)!=0) { fd=-1; goto fail; }
    fd=-1; CC_SHA256_Final(digest,&hash);
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"exists",[NSNumber numberWithUnsignedLongLong:parent.st_dev],@"parentDevice",[NSNumber numberWithUnsignedLongLong:parent.st_ino],@"parentInode",[NSNumber numberWithUnsignedLongLong:after.st_dev],@"device",[NSNumber numberWithUnsignedLongLong:after.st_ino],@"inode",[NSNumber numberWithLongLong:after.st_size],@"size",[NSNumber numberWithLongLong:after.st_mtimespec.tv_sec],@"mtime",[NSNumber numberWithLongLong:after.st_mtimespec.tv_nsec],@"mtimeNsec",[NSNumber numberWithLongLong:after.st_ctimespec.tv_sec],@"ctime",[NSNumber numberWithLongLong:after.st_ctimespec.tv_nsec],@"ctimeNsec",[NSData dataWithBytes:digest length:sizeof(digest)],@"sha",nil];
fail:
    if (fd>=0) (void)close(fd);
    return nil;
}

static NSInteger PCTaskEventCompare(
    id left,
    id right,
    void *context)
{
    double leftTime =
        [[left objectForKey:@"timestamp"] doubleValue];

    double rightTime =
        [[right objectForKey:@"timestamp"] doubleValue];

    if (leftTime < rightTime)
        return NSOrderedAscending;

    if (leftTime > rightTime)
        return NSOrderedDescending;

    return NSOrderedSame;
}

@interface PCTasksPane (Private)
+ (NSDictionary *)w16PlacementForTask:(NSDictionary *)task;
+ (NSString *)w16DecisionCountText:(NSDictionary *)run;
+ (NSArray *)w16LinesForTask:(NSDictionary *)task run:(NSDictionary *)run;
- (void)w16AppendLines:(NSArray *)lines toString:(NSMutableAttributedString *)output body:(NSFont *)body bold:(NSFont *)bold quiet:(NSColor *)quiet;
- (void)exportRunSummary;
- (void)showSelectedTask;
- (void)loadTasksInBackground:(NSDictionary *)context;
- (void)finishTasksReload:(NSDictionary *)result;
- (void)applyReloadedTasks:(NSArray *)tasks;
- (NSPoint)detailScrollOrigin;
- (void)restoreDetailScrollOrigin:(NSPoint)origin;
- (NSString *)shortPrompt:(NSString *)prompt;
- (NSString *)displayDateForDate:(NSDate *)date;
- (NSString *)displayTimeForDate:(NSDate *)date;
- (void)historyDisplayPreferencesChanged:(NSNotification *)notification;
- (NSString *)displayDurationForTask:(NSDictionary *)task;
- (void)chooseHistory:(id)sender;
- (NSString *)historyChoiceTitle:(NSDictionary *)choice;
- (void)appendLine:(NSString *)line
              font:(NSFont *)font
             color:(NSColor *)color
          toString:(NSMutableAttributedString *)output;
- (NSString *)selectedTaskIdentifier;
- (NSString *)selectedTaskDirectory;
- (void)exportSelectedTaskLog:(id)sender;
- (void)exportSelectedInvestigationLog:(id)sender;   /* RC582 X2 */
- (void)exportSelectedLog:(BOOL)investigation;      /* RC582 X2 */
- (void)exportTaskLogInBackground:(NSDictionary *)context;
- (void)finishTaskLogExport:(NSDictionary *)result;
- (void)verifyExportForRevealInBackground:(NSDictionary *)result;
- (void)finishExportReveal:(NSDictionary *)result;
@end


/* D17-14 (C04 §2, C05 §6.2, UI-01): the State column shows the lineage's OWN recorded execution state, read with the
 * conductor record's read-only reader (no lease, no mutation).  The task.plist state mirror is not authority and is never displayed.
 * A task whose lineage cannot be resolved shows UNRESOLVED; nothing is inferred. */
static NSString *PCTasksPaneCanonicalStateName(NSString *historyRoot, NSDictionary *task)
{
    /* Rev5 closure S5 (W1-29-008): one presentation rule, shared with the history chooser (PCWorkspaceIdentity). */
    NSString *lineage = [task objectForKey:@"lineageIdentifier"];
    if (![historyRoot isKindOfClass:[NSString class]] || [historyRoot length] == 0U ||
        ![lineage isKindOfClass:[NSString class]] || [lineage length] == 0U)
        return @"UNRESOLVED";
    return PCWorkspaceLineageStateName(historyRoot, lineage);
}

static NSArray *PCTasksPaneTasksWithCanonicalState(NSString *workspaceRoot, NSArray *tasks)
{
    NSString *historyRoot = [PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:NULL];
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:[tasks count]];
    PCLineageOwner *owner=([historyRoot length]>0U ? [[[PCLineageOwner alloc] initWithHistoryRoot:historyRoot] autorelease] : nil);
    NSEnumerator *enumerator = [tasks objectEnumerator];
    NSDictionary *task = nil;
    while ((task = [enumerator nextObject]) != nil) {
        if (![task isKindOfClass:[NSDictionary class]])
            continue;
        NSMutableDictionary *row = [NSMutableDictionary dictionaryWithDictionary:task];
        NSString *lineage=[task objectForKey:@"lineageIdentifier"];
        NSDictionary *intent=([lineage isKindOfClass:[NSString class]] && [lineage length]>0U ? [owner intentForLineage:lineage revision:1UL] : nil);
        id objective=[intent objectForKey:@"objective"];
        [row setObject:PCTasksPaneCanonicalStateName(historyRoot, task) forKey:@"canonical_state"];
        /* Owner, 16 Dec: which view the row belongs to (its recorded kind) and its runs, read here, off the main thread. */
        if ([[intent objectForKey:@"task_class"] isKindOfClass:[NSString class]]) [row setObject:[intent objectForKey:@"task_class"] forKey:@"_w16_kind"];
        else if (intent!=nil) [row setObject:@"INVESTIGATION" forKey:@"_w16_kind"];   /* a commission without a class is an Investigation (as the Progress Report says) */
        if ([lineage isKindOfClass:[NSString class]] && [lineage length]>0U && [historyRoot length]>0U) {
            char directory[PC_LN_PATH_MAX];
            NSDictionary *journey=(pc_ln_lineage_subpath([historyRoot fileSystemRepresentation],[lineage UTF8String],"conductor",directory,sizeof(directory))==PC_LN_OK
                ? [PCTasksPane w16JourneyForLineageDirectory:[[NSString stringWithUTF8String:directory] stringByDeletingLastPathComponent]]
                : [NSDictionary dictionaryWithObject:@"its records could not be located" forKey:@"unavailable"]);
            [row setObject:journey forKey:@"_w16_journey"];
        }
        if ([lineage isKindOfClass:[NSString class]] || [[task objectForKey:@"history_unavailable"] boolValue])
            [row setObject:([objective isKindOfClass:[NSString class]] && [objective length]>0U ? objective : [NSString stringWithFormat:@"Objective unavailable (%@)",([lineage length]>0U ? lineage : [task objectForKey:@"taskIdentifier"])]) forKey:@"prompt"];
        [out addObject:row];
    }
    return out;
}

static BOOL PCW33RegularFile(NSString *path)
{
    struct stat info; return (lstat([path fileSystemRepresentation],&info)==0 && S_ISREG(info.st_mode));
}
static BOOL PCW33CaptureName(NSString *name)
{
    return ([name isKindOfClass:[NSString class]] && [name hasPrefix:@"request-"] && [name hasSuffix:@"-json"] && [name rangeOfString:@"/"].location==NSNotFound && ![name isEqual:@"."] && ![name isEqual:@".."]);
}
static BOOL PCW33RunBoolean(NSDictionary *run, NSString *key, BOOL expected)
{
    id value=[run objectForKey:key];
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() && [value boolValue]==expected);
}
static BOOL PCW33LauncherSucceeded(NSDictionary *run)
{
    NSArray *falseKeys=[NSArray arrayWithObjects:@"wait_status_lost",@"timed_out",@"cancelled",@"exec_failed",@"termination_failed",nil];
    if (!PCW33RunBoolean(run,@"launched",YES) || !PCW33RunBoolean(run,@"process_tree_terminated",YES)) return NO;
    for (NSString *key in falseKeys) if (!PCW33RunBoolean(run,key,NO)) return NO;
    id status=[run objectForKey:@"exit_status"], signal=[run objectForKey:@"signal"];
    return ([status isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)status)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)status) && [status longLongValue]==0 && [signal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signal)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)signal) && [signal longLongValue]==0);
}
static BOOL PCW33ConfirmCandidate(NSString *path)
{
    struct stat before, after; const char *name=[path fileSystemRepresentation];
    return (name!=NULL && lstat(name,&before)==0 && S_ISREG(before.st_mode) && before.st_size>0 && pc_df_sync_file(name)==0 && pc_df_sync_parent_directory(name)==0 && lstat(name,&after)==0 && S_ISREG(after.st_mode) && before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size);
}
static BOOL PCW33WriteExclusive(NSData *data, NSString *path)
{
    int fd=open([path fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600); if (fd<0) return NO;
    const unsigned char *bytes=[data bytes]; NSUInteger remaining=[data length]; BOOL ok=YES;
    while (remaining>0U) { ssize_t n=write(fd,bytes,remaining); if (n<0 && errno==EINTR) continue; if (n<=0) { ok=NO; break; } bytes+=n; remaining-=(NSUInteger)n; }
    if (ok && fsync(fd)!=0) ok=NO; if (close(fd)!=0) ok=NO; return ok;
}

@implementation PCTasksPane

+ (BOOL)w33FilterStagedRecordAtPath:(NSString *)staging error:(NSString **)error
{
    if (error!=NULL) *error=nil;
    NSString *indexPath=[staging stringByAppendingPathComponent:@"INDEX.json"], *statusPath=[staging stringByAppendingPathComponent:@"EXPORT-STATUS.txt"], *conductorPath=[staging stringByAppendingPathComponent:@"conductor"];
    if (!PCW33RegularFile(indexPath) || !PCW33RegularFile(statusPath)) { if(error)*error=@"The staged index or status is unavailable."; return NO; }
    NSData *indexData=[NSData dataWithContentsOfFile:indexPath]; NSString *parseError=nil; id raw=[PCJSON parseStrictJSONData:indexData error:&parseError];
    if (![raw isKindOfClass:[NSDictionary class]]) { if(error)*error=@"The staged index is invalid."; return NO; }
    NSMutableDictionary *index=[NSMutableDictionary dictionaryWithDictionary:raw]; id conductor=[index objectForKey:@"conductor"];
    NSUInteger omitted=0U;
    if ([conductor isKindOfClass:[NSDictionary class]]) {
        id captures=[conductor objectForKey:@"capture_records"]; if (![captures isKindOfClass:[NSArray class]]) { if(error)*error=@"The staged capture inventory is unavailable."; return NO; }
        NSMutableSet *listed=[NSMutableSet set];
        for (id name in captures) { if (!PCW33CaptureName(name) || [listed containsObject:name]) { if(error)*error=@"The staged capture inventory is invalid."; return NO; } [listed addObject:name]; }
        struct stat directoryInfo; BOOL directoryExists=(lstat([conductorPath fileSystemRepresentation],&directoryInfo)==0); int directoryError=errno;
        if (directoryExists && !S_ISDIR(directoryInfo.st_mode)) { if(error)*error=@"The staged conductor directory is invalid."; return NO; }
        NSArray *entries=(directoryExists ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:conductorPath error:NULL] : ([listed count]==0U && directoryError==ENOENT ? [NSArray array] : nil));
        if (entries==nil) { if(error)*error=@"The staged conductor directory is unavailable."; return NO; }
        NSMutableSet *found=[NSMutableSet set]; for (NSString *name in entries) if (PCW33CaptureName(name)) [found addObject:name];
        if (![listed isEqual:found]) { if(error)*error=@"The staged capture inventory does not match the files."; return NO; }
        for (NSString *name in listed) { NSString *path=[conductorPath stringByAppendingPathComponent:name]; if (!PCW33RegularFile(path)) { if(error)*error=@"A staged capture is not a regular file."; return NO; } }
        for (NSString *name in listed) { if (![[NSFileManager defaultManager] removeItemAtPath:[conductorPath stringByAppendingPathComponent:name] error:NULL]) { if(error)*error=@"A staged capture could not be omitted."; return NO; } }
        omitted=[listed count]; NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:conductor];
        [updated setObject:[NSArray array] forKey:@"capture_records"]; [updated setObject:[NSNumber numberWithUnsignedInteger:omitted] forKey:@"capture_records_omitted"];
        [index setObject:updated forKey:@"conductor"];
    }
    [index setObject:[NSNumber numberWithBool:YES] forKey:@"provider_captures_omitted"];
    NSString *json=[PCJSON stringify:index], *status=[NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:NULL];
    if ([json length]==0U || status==nil) { if(error)*error=@"The filtered index or status could not be encoded."; return NO; }
    NSMutableArray *lines=[NSMutableArray arrayWithArray:[status componentsSeparatedByString:@"\n"]];
    for (NSUInteger i=0U;i<[lines count];i++) if ([[lines objectAtIndex:i] hasPrefix:@"conductor_capture_records:"]) [lines replaceObjectAtIndex:i withObject:@"conductor_capture_records: 0"];
    [lines addObject:[NSString stringWithFormat:@"Provider request captures intentionally omitted: %lu",(unsigned long)omitted]];
    NSString *newStatus=[lines componentsJoinedByString:@"\n"];
    if (![json writeToFile:indexPath atomically:YES encoding:NSUTF8StringEncoding error:NULL] || ![newStatus writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:NULL]) { if(error)*error=@"The filtered index or status could not be written."; return NO; }
    id verified=[PCJSON parseStrictJSONData:[NSData dataWithContentsOfFile:indexPath] error:NULL];
    if (![verified isEqual:index]) { if(error)*error=@"The filtered index could not be verified."; return NO; }
    return YES;
}

+ (NSString *)w33ProgressReportForStagedRecord:(NSString *)staging error:(NSString **)error
{
    if(error)*error=nil; NSString *indexPath=[staging stringByAppendingPathComponent:@"INDEX.json"];
    if (!PCW33RegularFile(indexPath)) { if(error)*error=@"The staged index is unavailable."; return nil; }
    NSDictionary *index=[PCJSON parseStrictJSONData:[NSData dataWithContentsOfFile:indexPath] error:NULL];
    if (![index isKindOfClass:[NSDictionary class]]) { if(error)*error=@"The staged index is invalid."; return nil; }
    NSMutableString *report=[NSMutableString stringWithString:@"# Progress Report\n\n"];
    NSString *lineage=[index objectForKey:@"lineage"], *requested=[index objectForKey:@"requested_task"];
    if ([lineage isKindOfClass:[NSString class]]) [report appendFormat:@"Task: %@\n",lineage];
    NSString *intentPath=[staging stringByAppendingPathComponent:@"intent/000001"];
    NSData *intentData=(PCW33RegularFile(intentPath)?[NSData dataWithContentsOfFile:intentPath]:nil);
    NSString *intentText=(intentData!=nil?[[[NSString alloc] initWithData:intentData encoding:NSUTF8StringEncoding] autorelease]:nil);
    NSRange divider=(intentText!=nil ? [intentText rangeOfString:@"\n\n"] : NSMakeRange(NSNotFound,0U));
    if (divider.location!=NSNotFound && [lineage isKindOfClass:[NSString class]]) {
        NSString *header=[intentText substringToIndex:divider.location], *binding=[NSString stringWithFormat:@"lineage_id=%@",lineage];
        NSArray *headers=[header componentsSeparatedByString:@"\n"]; NSString *body=[intentText substringFromIndex:NSMaxRange(divider)], *lengthLine=nil;
        for (NSString *line in headers) if ([line hasPrefix:@"length="]) lengthLine=line;
        NSUInteger declared=(NSUInteger)[[lengthLine substringFromIndex:([lengthLine length]>=7U?7U:0U)] longLongValue];
        if ([headers containsObject:@"schema_id=pantheon.stage16.lineage-intent.v1"] && [headers containsObject:binding] && [headers containsObject:@"revision=1"] && [headers containsObject:@"state=COHERENT"] && lengthLine!=nil && declared==[[body dataUsingEncoding:NSUTF8StringEncoding] length]) {
            id intent=[PCJSON parseJSONString:body error:NULL];
            if ([intent isKindOfClass:[NSDictionary class]]) {
                id objective=[intent objectForKey:@"objective"], kind=[intent objectForKey:@"task_class"];
                if ([objective isKindOfClass:[NSString class]] && [objective length]>0U) [report appendFormat:@"\n## Objective\n%@\n",objective];
                if ([kind isEqual:@"CODING"]) [report appendString:@"\nKind: Development\n"];
                else if (kind==nil || [kind isEqual:@"INVESTIGATION"]) [report appendString:@"\nKind: Investigation\n"];
            }
        }
    }
    NSArray *tasks=[index objectForKey:@"tasks"];
    for (NSDictionary *row in tasks) {
        if (![row isKindOfClass:[NSDictionary class]] || ![[row objectForKey:@"task_identifier"] isEqual:requested]) continue;
        NSString *folder=[row objectForKey:@"folder"];
        if ([folder isKindOfClass:[NSString class]] && [folder rangeOfString:@"/"].location==NSNotFound && ![folder isEqual:@".."] && ![folder isEqual:@"."]) {
            NSString *taskPath=[[staging stringByAppendingPathComponent:folder] stringByAppendingPathComponent:@"task.plist"];
            NSDictionary *task=(PCW33RegularFile(taskPath)?[NSDictionary dictionaryWithContentsOfFile:taskPath]:nil); NSArray *runs=[self w33RunIntervalsForTask:task];
            if ([runs count]>0U) { [report appendString:@"\n## Recorded runs\n"]; NSUInteger n=0U; for (NSDictionary *run in runs) { n++; NSUInteger seconds=[[run objectForKey:@"duration"] unsignedIntegerValue]; [report appendFormat:@"Run %lu: %@ – %@, %lu h %02lu m %02lu s (RUNNING → %@)\n",(unsigned long)n,PCRegionalDateTime([NSDate dateWithTimeIntervalSince1970:[[run objectForKey:@"start"] doubleValue]]),PCRegionalDateTime([NSDate dateWithTimeIntervalSince1970:[[run objectForKey:@"end"] doubleValue]]),(unsigned long)(seconds/3600U),(unsigned long)((seconds%3600U)/60U),(unsigned long)(seconds%60U),[run objectForKey:@"end_state"]]; } }
        }
    }
    NSDictionary *conductor=[index objectForKey:@"conductor"];
    BOOL turnsVerified=([conductor isKindOfClass:[NSDictionary class]] && PCW33RunBoolean(conductor,@"store",YES) &&
        [[conductor objectForKey:@"cursor_start"] isKindOfClass:[NSNumber class]] && [[conductor objectForKey:@"cursor_end"] isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)[conductor objectForKey:@"cursor_start"])!=CFBooleanGetTypeID() && CFGetTypeID((CFTypeRef)[conductor objectForKey:@"cursor_end"])!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)[conductor objectForKey:@"cursor_start"]) && !CFNumberIsFloatType((CFNumberRef)[conductor objectForKey:@"cursor_end"]) && [[conductor objectForKey:@"cursor_start"] isEqual:[conductor objectForKey:@"cursor_end"]] &&
        [[conductor objectForKey:@"turn_records_missing"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"turn_records_missing"] count]==0U &&
        [[conductor objectForKey:@"turn_records_unverified"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"turn_records_unverified"] count]==0U);
    NSArray *reasons=[conductor objectForKey:@"reasons"];
    BOOL stateBound=(turnsVerified && [reasons isKindOfClass:[NSArray class]]);
    NSArray *stateRefusals=[NSArray arrayWithObjects:@"INVESTIGATION_BINDING_UNVERIFIED",@"INVESTIGATION_RECORD_CHANGED_OR_UNREADABLE",@"CONDUCTOR_ADVANCED_DURING_EXPORT",@"CONDUCTOR_STORE_CHANGED",@"OWNER_CHANGED_DURING_EXPORT",nil];
    for (id reason in reasons) if (![reason isKindOfClass:[NSString class]] || [stateRefusals containsObject:reason]) stateBound=NO;
    if (stateBound && [lineage isKindOfClass:[NSString class]]) {
        NSString *recordPath=[staging stringByAppendingPathComponent:@"conductor/investigation"], *objective=[NSString stringWithFormat:@"intent:%@#1",lineage];
        pc_cond_record *record=(pc_cond_record *)calloc(1U,sizeof(*record));
        if (record!=NULL && PCW33RegularFile(recordPath) && pc_cond_record_read([recordPath fileSystemRepresentation],record)==PC_IO_OK && record->investigation_id[0]!='\0' && strcmp(record->objective,[objective UTF8String])==0 && record->turns_used<=[[conductor objectForKey:@"cursor_end"] unsignedIntValue]) {
            NSString *state=nil; if (record->state==PC_ST_ENDED) state=@"ENDED"; else if (record->state==PC_ST_WAITING) state=@"WAITING"; else if (record->state==PC_ST_PAUSED) state=@"PAUSED"; else if (record->state==PC_ST_ACTIVE) state=@"ACTIVE (recorded; current liveness not established)";
            if (state!=nil) [report appendFormat:@"\nState: %@\n",state];
        }
        free(record);
    }
    BOOL resultsVerified=(turnsVerified &&
        [[conductor objectForKey:@"results_missing"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"results_missing"] count]==0U &&
        [[conductor objectForKey:@"results_digest_mismatch"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"results_digest_mismatch"] count]==0U &&
        [[conductor objectForKey:@"decisions_unverified"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"decisions_unverified"] count]==0U &&
        [[conductor objectForKey:@"decisions_missing"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"decisions_missing"] count]==0U &&
        [[conductor objectForKey:@"results_not_retained"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"results_not_retained"] count]==0U &&
        [[conductor objectForKey:@"turn_records_unverified"] isKindOfClass:[NSArray class]] && [[conductor objectForKey:@"turn_records_unverified"] count]==0U &&
        [[conductor objectForKey:@"results_unbound"] isKindOfClass:[NSNumber class]] && [[conductor objectForKey:@"results_unbound"] unsignedIntegerValue]==0U);
    if (resultsVerified) {
        NSString *directory=[staging stringByAppendingPathComponent:@"conductor"]; NSArray *names=[[[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:NULL] sortedArrayUsingSelector:@selector(compare:)]; NSMutableArray *findings=[NSMutableArray array];
        for (NSString *name in names) if ([name hasPrefix:@"result-"] && [name hasSuffix:@"-json"]) {
            NSString *path=[directory stringByAppendingPathComponent:name]; struct stat info;
            if (lstat([path fileSystemRepresentation],&info)!=0 || !S_ISREG(info.st_mode) || info.st_size<0 || info.st_size>1024*1024) continue;
            id result=[PCJSON parseStrictJSONData:[NSData dataWithContentsOfFile:path] error:NULL];
            if (![result isKindOfClass:[NSDictionary class]]) continue;
            id payload=[result objectForKey:@"result"], commit=[result objectForKey:@"scientific_commit"];
            if (![payload isKindOfClass:[NSDictionary class]] || ![commit isKindOfClass:[NSDictionary class]]) continue;
            id ok=[result objectForKey:@"ok"], terminal=[payload objectForKey:@"terminal"], committed=[commit objectForKey:@"committed"], ids=[commit objectForKey:@"record_ids"];
            NSString *ident=[payload objectForKey:@"conclusionIdentifier"], *summary=[payload objectForKey:@"summary"];
            if ([ok isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)ok)==CFBooleanGetTypeID() && [ok boolValue] && [[payload objectForKey:@"state"] isEqual:@"FINDING_RECORDED"] && [terminal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)terminal)==CFBooleanGetTypeID() && ![terminal boolValue] && [committed isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)committed)==CFBooleanGetTypeID() && [committed boolValue] && [ident isKindOfClass:[NSString class]] && [ids isKindOfClass:[NSArray class]] && [ids containsObject:ident] && [summary isKindOfClass:[NSString class]] && [summary length]>0U) [findings addObject:summary];
        }
        if ([findings count]>0U) [report appendFormat:@"\n## Recorded findings\n%@\n",[findings componentsJoinedByString:@"\n\n"]];
    }
    unsigned int turn=[[conductor objectForKey:@"turns_committed"] unsignedIntValue];
    if (turn>0U && turnsVerified) {
        NSString *turnPath=[[staging stringByAppendingPathComponent:@"conductor"] stringByAppendingPathComponent:[NSString stringWithFormat:@"turn-%06u-rec",turn]];
        NSString *contents=(PCW33RegularFile(turnPath)?[NSString stringWithContentsOfFile:turnPath encoding:NSUTF8StringEncoding error:NULL]:nil);
        for (NSString *line in [contents componentsSeparatedByString:@"\n"]) if ([line hasPrefix:@"MODEL_SAID_JSON "]) { id answer=[PCJSON parseJSONString:[line substringFromIndex:[@"MODEL_SAID_JSON " length]] error:NULL]; if ([answer isKindOfClass:[NSString class]] && [answer length]>0U) [report appendFormat:@"\n## Last recorded answer excerpt\n%@\n",answer]; break; }
    }
    return report;
}

+ (BOOL)w33ExportProduct:(NSString *)product taskIdentifier:(NSString *)identifier workspaceRoot:(NSString *)root owner:(id)owner toPath:(NSString *)path status:(NSDictionary **)status error:(NSString **)error
{
    if(status)*status=nil; if(error)*error=nil;
    if (![product isEqual:@"progress"] && ![product isEqual:@"record"] && ![product isEqual:@"diagnostics"]) { if(error)*error=@"Unknown export product."; return NO; }
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U || [identifier rangeOfString:@"/"].location!=NSNotFound || [identifier isEqual:@"."] || [identifier isEqual:@".."]) { if(error)*error=@"The task identifier is invalid."; return NO; }
    struct stat existing; if (lstat([path fileSystemRepresentation],&existing)==0 || errno!=ENOENT) { if(error)*error=@"The export candidate already exists or is unavailable."; return NO; }
    if ([product isEqual:@"diagnostics"]) { PCTaskHistoryStore *store=[[[PCTaskHistoryStore alloc] initWithWorkspaceRoot:root] autorelease]; [store setExportOwner:owner]; return [store exportInvestigationForTaskIdentifier:identifier toArchivePath:path status:status error:error]; }
    NSString *template=[NSTemporaryDirectory() stringByAppendingPathComponent:@"Pantheon-W33-XXXXXX"]; char work[PATH_MAX];
    if (snprintf(work,sizeof(work),"%s",[template fileSystemRepresentation]) >= (int)sizeof(work) || mkdtemp(work)==NULL) { if(error)*error=@"A private staging directory could not be created."; return NO; }
    NSString *workPath=[NSString stringWithUTF8String:work], *staging=[workPath stringByAppendingPathComponent:[NSString stringWithFormat:@"Pantheon-Investigation-%@",identifier]];
    PCTaskHistoryStore *store=[[[PCTaskHistoryStore alloc] initWithWorkspaceRoot:root] autorelease]; [store setExportOwner:owner];
    NSDictionary *stagedStatus=nil; NSString *failure=nil; BOOL ok=[store stageInvestigationExportForTaskIdentifier:identifier intoDirectory:staging status:&stagedStatus error:&failure];
    if (ok && [product isEqual:@"record"]) {
        ok=[self w33FilterStagedRecordAtPath:staging error:&failure];
        if (ok && stagedStatus!=nil) {
            NSMutableDictionary *adjusted=[NSMutableDictionary dictionaryWithDictionary:stagedStatus];
            NSString *text=[NSString stringWithContentsOfFile:[staging stringByAppendingPathComponent:@"EXPORT-STATUS.txt"] encoding:NSUTF8StringEncoding error:NULL];
            if (text==nil) { ok=NO; failure=@"The filtered status could not be read."; }
            else { [adjusted setObject:text forKey:@"text"]; [adjusted setObject:[NSNumber numberWithBool:YES] forKey:@"provider_captures_omitted"]; stagedStatus=adjusted; }
        }
    }
    if (ok && [product isEqual:@"progress"]) {
        NSString *base=[self w33ProgressReportForStagedRecord:staging error:&failure];
        NSMutableString *report=(base!=nil?[NSMutableString stringWithString:base]:nil);
        NSDictionary *stagedIndex=[PCJSON parseStrictJSONData:[NSData dataWithContentsOfFile:[staging stringByAppendingPathComponent:@"INDEX.json"]] error:NULL];
        NSString *reportLineage=[stagedIndex objectForKey:@"lineage"]; if (![reportLineage isKindOfClass:[NSString class]] || [reportLineage length]==0U) reportLineage=identifier;
        NSDictionary *snapshot=([owner respondsToSelector:@selector(taskPresentationSnapshot)] ? [owner taskPresentationSnapshot] : nil);
        if (report!=nil && [[snapshot objectForKey:@"task_identifier"] isEqual:reportLineage]) {
            NSDictionary *canonical=[snapshot objectForKey:@"_l16_canonical"], *action=[canonical objectForKey:@"user_action"];
            NSString *label=[action objectForKey:@"folderLabel"], *kind=[action objectForKey:@"kind"];
            if ([label isKindOfClass:[NSString class]] && [label length]>0U) [report appendFormat:@"\n## Outstanding action\n%@\n",label];
            else if ([kind isKindOfClass:[NSString class]] && [kind length]>0U) [report appendFormat:@"\n## Outstanding action\n%@\n",kind];
            NSMutableArray *requests=[NSMutableArray array];
            for (NSDictionary *dependency in [canonical objectForKey:@"dependencies"]) {
                NSInteger type=[[dependency objectForKey:@"kind"] integerValue], ownerState=[[dependency objectForKey:@"owner_state"] integerValue];
                NSString *reference=[dependency objectForKey:@"identifier"];
                if ((type==1 || type==2) && ownerState==0 && [reference isKindOfClass:[NSString class]] && [reference length]>0U)
                    [requests addObject:[NSString stringWithFormat:@"%@: %@",(type==1?@"Acquisition":@"User test"),reference]];
            }
            if ([requests count]>0U) [report appendFormat:@"\n## Outstanding requests\n%@\n",[requests componentsJoinedByString:@"\n"]];
            NSDictionary *build=[snapshot objectForKey:@"latest_build_result"];
            if ([[snapshot objectForKey:@"task_class"] isEqual:@"CODING"] && [build isKindOfClass:[NSDictionary class]] && [[build objectForKey:@"test_origin_lineage_id"] isEqual:reportLineage] && [stagedStatus objectForKey:@"conductor_turns_committed"]!=nil && [[build objectForKey:@"test_origin_turn"] unsignedIntValue]<=[[stagedStatus objectForKey:@"conductor_turns_committed"] unsignedIntValue] && [build objectForKey:@"build_succeeded"]!=nil)
                [report appendFormat:@"\n## Last build\n%@\n",([[build objectForKey:@"build_succeeded"] boolValue]?@"Succeeded":@"Not verified")];
        }
        if (report!=nil && [report rangeOfString:@"\n## Last build\n"].location==NSNotFound) {
            PCBuildHistoryStore *buildStore=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:root] autorelease]; NSString *buildFailure=nil; NSArray *builds=[buildStore recentBuildsWithLimit:0U failure:&buildFailure]; NSDictionary *latest=nil; unsigned int latestTurn=0U, latestIndex=0U;
            for (NSDictionary *build in builds) {
                NSString *call=[build objectForKey:@"test_origin_call_id"]; unsigned int parsedTurn=0U, callIndex=0U, turn=[[build objectForKey:@"test_origin_turn"] unsignedIntValue];
                if (![[build objectForKey:@"action"] isEqual:@"build"] || ![[build objectForKey:@"test_origin_lineage_id"] isEqual:reportLineage] || ![call isKindOfClass:[NSString class]] || sscanf([call UTF8String],"t%uc%u",&parsedTurn,&callIndex)!=2 || parsedTurn!=turn || [stagedStatus objectForKey:@"conductor_turns_committed"]==nil || turn>[[stagedStatus objectForKey:@"conductor_turns_committed"] unsignedIntValue] || [build objectForKey:@"build_succeeded"]==nil) continue;
                if (latest==nil || turn>latestTurn || (turn==latestTurn && callIndex>latestIndex)) { latest=build; latestTurn=turn; latestIndex=callIndex; }
            }
            if (latest!=nil) [report appendFormat:@"\n## Last build\n%@\n",([[latest objectForKey:@"build_succeeded"] boolValue]?@"Succeeded":@"Not verified")];
        }
        if (report!=nil) {
            PCChangeLedger *ledger=[[[PCChangeLedger alloc] initWithWorkspaceRoot:root] autorelease]; NSString *historyFailure=nil;
            NSArray *histories=[ledger workspaceChangeHistoriesWithFailure:&historyFailure]; NSMutableSet *files=[NSMutableSet set];
            for (NSDictionary *history in histories) if ([[history objectForKey:@"taskIdentifier"] isEqual:identifier]) for (NSDictionary *edit in [history objectForKey:@"edits"]) { id relative=[edit objectForKey:@"relativePath"]; if ([relative isKindOfClass:[NSString class]] && [relative length]>0U) [files addObject:relative]; }
            if ([files count]>0U) [report appendFormat:@"\n## Recorded changes\n%@\n",[[[files allObjects] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@"\n"]];
            else if (historyFailure!=nil) [report appendString:@"\nRecorded changes are unavailable.\n"];
        }
        NSData *data=[report dataUsingEncoding:NSUTF8StringEncoding];
        ok=(data!=nil && PCW33WriteExclusive(data,path)); if (!ok && failure==nil) failure=@"The progress report could not be written.";
    } else if (ok) {
        NSDictionary *run=[PCProcessLauncher runCapturedExecutable:@"/usr/bin/ditto" arguments:[NSArray arrayWithObjects:@"-c",@"-k",@"--sequesterRsrc",@"--keepParent",staging,path,nil] currentDirectory:@"/" options:[NSDictionary dictionaryWithObject:[NSNumber numberWithDouble:600.0] forKey:@"timeout_seconds"]];
        ok=PCW33LauncherSucceeded(run) && PCW33RegularFile(path); if (!ok) failure=@"The filtered task record could not be archived.";
    }
    if (ok && !PCW33ConfirmCandidate(path)) { ok=NO; failure=@"The completed export could not be confirmed durable."; }
    [[NSFileManager defaultManager] removeItemAtPath:workPath error:NULL]; if (ok && status!=NULL) *status=stagedStatus; if (!ok && error!=NULL) *error=failure; return ok;
}

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];

    if (self) {
        _tasks = [[NSArray alloc] init];
        _rootTasks = [[NSArray alloc] init];
        _collapsedLineages = [[NSMutableSet alloc] init];
        _workspaceRoot = nil;
        _historyStore = nil;
        _historySelectionDelegate = nil;
        _reloadInFlight = NO;
        _reloadPending = NO;

        const CGFloat actionBarHeight = 30.0;
        NSRect splitFrame = [self bounds];
        splitFrame.origin.y += actionBarHeight;
        splitFrame.size.height -= actionBarHeight;
        if (splitFrame.size.height < 0.0)
            splitFrame.size.height = 0.0;

        NSSplitView *split =
            [[[NSSplitView alloc]
                initWithFrame:splitFrame] autorelease];

        [split setVertical:NO];   /* owner, 15 Dec: the list on top, its details underneath, both full width */
        [split setDividerStyle:NSSplitViewDividerStyleThin];
        [split setDelegate:(id)self];   /* 21 Dec (owner): the details keep a usable height (see splitView:resizeSubviewsWithOldSize:) */
        [split setAutoresizingMask:
            NSViewWidthSizable | NSViewHeightSizable];

        NSScrollView *tableScroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(
                    0, 0, NSWidth(splitFrame), MAX((CGFloat)120.0, floor(NSHeight(splitFrame)*0.4)))]
                autorelease];

        [tableScroll setHasVerticalScroller:YES];
        [tableScroll setHasHorizontalScroller:YES];
        [tableScroll setAutohidesScrollers:YES];
        [tableScroll setBorderType:NSBezelBorder];

        _tableView =
            [[PCTasksTableView alloc]
                initWithFrame:[[tableScroll contentView] bounds]];

        [_tableView setRowHeight:20.0];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];

        NSTableColumn *state =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"state"] autorelease];

        [state setWidth:96.0];
        [[state headerCell] setStringValue:@"State"];
        {   PCTaskStateCell *stateCell=[[[PCTaskStateCell alloc] initTextCell:@""] autorelease];
            [stateCell setFont:[[state dataCell] font]]; [stateCell setLineBreakMode:NSLineBreakByTruncatingTail]; [state setDataCell:stateCell]; }
        [_tableView addTableColumn:state];

        NSTableColumn *date =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"date"] autorelease];

        [date setWidth:88.0];
        [[date headerCell] setStringValue:@"Date"];
        [_tableView addTableColumn:date];

        NSTableColumn *time =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"time"] autorelease];

        [time setWidth:62.0];
        [[time headerCell] setStringValue:@"Time"];
        [_tableView addTableColumn:time];

        NSTableColumn *request =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"request"] autorelease];

        [request setWidth:240.0];
        [[request headerCell] setStringValue:@"Request"];
        [_tableView addTableColumn:request];

        [tableScroll setDocumentView:_tableView]; PCW33ConfigureTable(_tableView,tableScroll,@"PantheonCode.Table.Tasks",@"request");
        [split addSubview:tableScroll];

        NSScrollView *detailScroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(
                    0, 0, NSWidth(splitFrame), MAX((CGFloat)80.0, NSHeight(splitFrame)-floor(NSHeight(splitFrame)*0.4)-1.0))]
                autorelease];

        [detailScroll setHasVerticalScroller:YES];
        [detailScroll setHasHorizontalScroller:NO];
        [detailScroll setAutohidesScrollers:YES];
        [detailScroll setBorderType:NSBezelBorder];

        _detailTextView =
            [[NSTextView alloc]
                initWithFrame:[[detailScroll contentView] bounds]];

        [_detailTextView setEditable:NO];
        [_detailTextView setSelectable:YES];
        [_detailTextView setRichText:YES];
        [_detailTextView setFont:[NSFont systemFontOfSize:10.0]];
        [_detailTextView setAutoresizingMask:
            NSViewWidthSizable | NSViewHeightSizable];

        [_detailTextView setString:
            (_w16Scope==1 ? @"No investigations have been recorded for this workspace." : @"No Pantheon tasks have been recorded for this workspace.")];

        [detailScroll setDocumentView:_detailTextView];
        [split addSubview:detailScroll];
        [split adjustSubviews];
        [split setPosition:MAX((CGFloat)120.0,floor(NSHeight(splitFrame)*0.45)) ofDividerAtIndex:0];   /* list a little under half */
        [_tableView sizeLastColumnToFit];

        [self addSubview:split];

        _exportButton = [[NSButton alloc] initWithFrame:NSMakeRect(8.0, 3.0, 110.0, 24.0)];
        [_exportButton setTitle:@"Export…"];
        [_exportButton setButtonType:NSMomentaryPushInButton];
        [_exportButton setBezelStyle:NSRoundedBezelStyle];
        [_exportButton setTarget:self];
        [_exportButton setAction:@selector(exportSelectedInvestigationLog:)];
        [_exportButton setAutoresizingMask:NSViewMaxXMargin | NSViewMaxYMargin];
        [_exportButton setEnabled:NO];
        [self addSubview:_exportButton];

        _selectTaskButton=[[NSButton alloc] initWithFrame:NSMakeRect(126.0,3.0,152.0,24.0)];   /* wide enough for "Select Investigation" */
        [_selectTaskButton setTitle:@"Select Task"]; [_selectTaskButton setButtonType:NSMomentaryPushInButton]; [_selectTaskButton setBezelStyle:NSRoundedBezelStyle]; [_selectTaskButton setTarget:self]; [_selectTaskButton setAction:@selector(useSelectedInvestigation:)]; [_selectTaskButton setAutoresizingMask:NSViewMaxXMargin | NSViewMaxYMargin]; [_selectTaskButton setEnabled:NO]; [self addSubview:_selectTaskButton];
        _exportStatusField=[[NSTextField alloc] initWithFrame:NSMakeRect(287.0,7.0,MAX(80.0,NSWidth(frame)-415.0),17.0)];
        [[_exportStatusField cell] setWraps:NO]; [[_exportStatusField cell] setLineBreakMode:NSLineBreakByTruncatingTail];   /* one line, never cut in half */
        [_exportStatusField setEditable:NO]; [_exportStatusField setSelectable:YES]; [_exportStatusField setBordered:NO]; [_exportStatusField setDrawsBackground:NO]; [_exportStatusField setFont:[NSFont systemFontOfSize:11.0]]; [_exportStatusField setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin]; [self addSubview:_exportStatusField];
        _exportRevealButton=[[NSButton alloc] initWithFrame:NSMakeRect(MAX(280.0,NSWidth(frame)-120.0),3.0,112.0,24.0)];
        [_exportRevealButton setTitle:@"Reveal in Finder"]; [_exportRevealButton setBezelStyle:NSRoundedBezelStyle]; [_exportRevealButton setTarget:self]; [_exportRevealButton setAction:@selector(revealLastExport:)]; [_exportRevealButton setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin]; [_exportRevealButton setHidden:YES]; [self addSubview:_exportRevealButton];


        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(historyDisplayPreferencesChanged:)
                   name:PCPreferencesDidChangeNotification
                 object:nil];
    }

    return self;
}

/* 21 Dec (owner): "clicking on individual runs ... why can I not see the detail just by clicking on it?"  The pane is built
 * 118 points tall, so the divider was placed below the bottom of its 88-point split and the details were laid out with no
 * height; as the window grew, the split kept that zero share and the details were never seen.  Each part now keeps a
 * minimum height: the list's share is kept as the pane resizes, and neither part can be dragged or resized to nothing. */
static const CGFloat PCTasksListMinimum = 100.0, PCTasksDetailMinimum = 120.0;

- (CGFloat)splitView:(NSSplitView *)splitView constrainMinCoordinate:(CGFloat)proposed ofSubviewAt:(NSInteger)index
{
    (void)splitView; (void)index;
    return MAX(proposed, PCTasksListMinimum);
}

- (CGFloat)splitView:(NSSplitView *)splitView constrainMaxCoordinate:(CGFloat)proposed ofSubviewAt:(NSInteger)index
{
    (void)index;
    return MIN(proposed, NSHeight([splitView bounds])-[splitView dividerThickness]-PCTasksDetailMinimum);
}

- (void)splitView:(NSSplitView *)splitView resizeSubviewsWithOldSize:(NSSize)oldSize
{
    NSArray *parts=[splitView subviews];
    NSView *list, *detail;
    CGFloat width=NSWidth([splitView bounds]), divider=[splitView dividerThickness];
    CGFloat total=MAX((CGFloat)0.0, NSHeight([splitView bounds])-divider), oldTotal=oldSize.height-divider, listHeight, detailMinimum, listMinimum;
    if ([parts count]!=2U) { [splitView adjustSubviews]; return; }
    list=[parts objectAtIndex:0]; detail=[parts objectAtIndex:1];
    /* the list keeps its share of the height; a pane too short for both minimums splits what there is */
    /* a part with no height (as built) starts again from the list a little under half */
    listHeight=(oldTotal>0.0 && NSHeight([list frame])>=1.0 && NSHeight([detail frame])>=1.0 ? floor(NSHeight([list frame])*total/oldTotal) : floor(total*0.45));
    detailMinimum=MIN(PCTasksDetailMinimum, floor(total*0.4)); listMinimum=MIN(PCTasksListMinimum, floor(total*0.4));
    if (listHeight>total-detailMinimum) listHeight=total-detailMinimum;
    if (listHeight<listMinimum) listHeight=listMinimum;
    if (listHeight>total) listHeight=total;
    [list setFrame:NSMakeRect(0.0, 0.0, width, listHeight)];
    [detail setFrame:NSMakeRect(0.0, listHeight+divider, width, total-listHeight)];
}

- (void)setHistorySelectionDelegate:(id <PCTasksPaneHistorySelectionDelegate>)delegate
{
    _historySelectionDelegate = delegate;
    [self refreshActionAvailability];
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    [_lastExportResult release]; _lastExportResult=nil; [_exportStatusField setStringValue:@""]; [_exportRevealButton setHidden:YES];
    NSString *newRoot=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![_workspaceRoot isEqual:newRoot]) { _tasksLoaded=NO; [self applyReloadedTasks:[NSArray array]]; }
    [_workspaceRoot release];

    _workspaceRoot =
        [[[[workspaceRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath] copy];

    [_historyStore release];

    _historyStore =
        [[PCTaskHistoryStore alloc]
            initWithWorkspaceRoot:_workspaceRoot];

    [self reloadTasks];
}

- (NSString *)shortPrompt:(NSString *)prompt
{
    if ([prompt length] == 0)
        return @"—";

    NSMutableString *single =
        [NSMutableString stringWithString:prompt];

    [single replaceOccurrencesOfString:@"\n"
                            withString:@" "
                               options:0
                                 range:NSMakeRange(0, [single length])];

    [single replaceOccurrencesOfString:@"\r"
                            withString:@" "
                               options:0
                                 range:NSMakeRange(0, [single length])];

    if ([single length] > 90) {
        return [[single substringToIndex:87]
            stringByAppendingString:@"…"];
    }

    return single;
}

- (NSString *)displayDateForDate:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalDate(date);
}

- (NSString *)displayTimeForDate:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalTime(date);
}

- (void)historyDisplayPreferencesChanged:(NSNotification *)notification
{
    [_tableView reloadData];
}


- (NSString *)historyChoiceTitle:(NSDictionary *)choice
{
    NSMutableArray *markers = [NSMutableArray array];
    if ([[choice objectForKey:@"isLatest"] boolValue])
        [markers addObject:@"LATEST"];
    if ([[choice objectForKey:@"isCurrent"] boolValue])
        [markers addObject:@"CURRENT"];

    NSString *marker =
        ([markers count] > 0
            ? [NSString stringWithFormat:@"%@ — ", [markers componentsJoinedByString:@" / "]]
            : @"");

    NSDate *date = [choice objectForKey:@"activityDate"];
    NSString *dateText =
        (date != nil
            ? [NSString stringWithFormat:@"%@ %@", [self displayDateForDate:date], [self displayTimeForDate:date]]
            : @"No dated task");

    NSString *state = [choice objectForKey:@"latestTaskState"];
    if ([state length] == 0)
        state = @"NO TASK STATE";

    NSNumber *count = [choice objectForKey:@"taskCount"];
    NSString *prompt = [choice objectForKey:@"latestTaskPrompt"];
    if ([prompt length] == 0)
        prompt = @"No retained task prompt";

    return [NSString stringWithFormat:
        @"%@%@ — %@ — %u tasks — %@",
        marker,
        dateText,
        state,
        (unsigned int)[count unsignedIntValue],
        [self shortPrompt:prompt]];
}

- (void)chooseHistory:(id)sender
{
    if ([_workspaceRoot length] == 0) {
        NSBeep();
        return;
    }

    NSError *error = nil;
    NSArray *choices =
        [PCWorkspaceIdentity
            retainedHistoryChoicesForWorkspaceRoot:_workspaceRoot
                                             error:&error];

    if (error != nil || [choices count] == 0U) {
        NSRunAlertPanel(
            @"Workspace History Unavailable",
            (error != nil
                ? [error localizedDescription]
                : @"Pantheon Code found no retained histories for this workspace."),
            @"OK",
            nil,
            nil);
        return;
    }

    if ([choices count] == 1U &&
        [[[choices objectAtIndex:0] objectForKey:@"isCurrent"] boolValue]) {
        NSRunAlertPanel(
            @"Workspace History",
            @"Only the current workspace history is retained.",
            @"OK",
            nil,
            nil);
        return;
    }

    NSPopUpButton *historyPopUp =
        [[[NSPopUpButton alloc]
            initWithFrame:NSMakeRect(0.0, 0.0, 520.0, 26.0)
                pullsDown:NO] autorelease];

    NSEnumerator *enumerator = [choices objectEnumerator];
    NSDictionary *choice = nil;
    while ((choice = [enumerator nextObject]) != nil)
        [historyPopUp addItemWithTitle:[self historyChoiceTitle:choice]];

    /* Choices are newest retained task activity first. */
    [historyPopUp selectItemAtIndex:0];

    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    [alert setMessageText:@"Choose Workspace History"];
    [alert setInformativeText:
        @"Select the investigation/history Pantheon Code should make current. Its retained payload is copied, while its lineages move to the destination; their source ownership is archived and cannot continue there. The selected lineages continue under the destination history. The existing current history is archived first."];
    [alert setAccessoryView:historyPopUp];
    [alert addButtonWithTitle:@"Use Selected History"];
    [alert addButtonWithTitle:@"Cancel"];

    NSInteger response = [alert runModal];
    if (response != NSAlertFirstButtonReturn)
        return;

    NSInteger selectedIndex = [historyPopUp indexOfSelectedItem];
    if (selectedIndex < 0 ||
        (NSUInteger)selectedIndex >= [choices count]) {
        NSBeep();
        return;
    }

    NSDictionary *selected =
        [choices objectAtIndex:(NSUInteger)selectedIndex];

    if ([[selected objectForKey:@"isCurrent"] boolValue]) {
        NSRunAlertPanel(
            @"Workspace History",
            @"That history is already current.",
            @"OK",
            nil,
            nil);
        return;
    }

    NSString *historyIdentifier =
        [selected objectForKey:@"historyIdentifier"];

    if ([_historySelectionDelegate respondsToSelector:
            @selector(tasksPane:didRequestHistoryIdentifier:)]) {
        [_historySelectionDelegate tasksPane:self
                 didRequestHistoryIdentifier:historyIdentifier];
    }
    else {
        NSRunAlertPanel(
            @"Workspace History Unavailable",
            @"Pantheon Code cannot switch workspace history in the current window.",
            @"OK",
            nil,
            nil);
    }
}

- (NSString *)displayDurationForTask:(NSDictionary *)task
{
    NSDate *started =
        [task objectForKey:@"startedAt"];

    NSDate *finished =
        [task objectForKey:@"finishedAt"];

    if (started == nil)
        return @"—";

    if (finished == nil)
        finished = [NSDate date];

    NSTimeInterval seconds =
        [finished timeIntervalSinceDate:started];

    if (seconds < 0.0)
        seconds = 0.0;

    if (seconds < 60.0) {
        return [NSString stringWithFormat:
            @"%.1f sec", seconds];
    }

    unsigned int minutes =
        (unsigned int)(seconds / 60.0);

    unsigned int remainder =
        (unsigned int)seconds % 60;

    return [NSString stringWithFormat:
        @"%u min %u sec", minutes, remainder];
}

- (NSPoint)detailScrollOrigin
{
    NSScrollView *scrollView = [_detailTextView enclosingScrollView];
    if (scrollView == nil)
        return NSZeroPoint;
    return [[scrollView contentView] bounds].origin;
}

- (void)restoreDetailScrollOrigin:(NSPoint)origin
{
    NSScrollView *scrollView = [_detailTextView enclosingScrollView];
    if (scrollView == nil)
        return;

    NSClipView *clipView = [scrollView contentView];
    NSPoint constrained = [clipView constrainScrollPoint:origin];
    [clipView scrollToPoint:constrained];
    [scrollView reflectScrolledClipView:clipView];
}

- (NSUInteger)taskCount { return [_rootTasks count]; }
- (BOOL)hasLoadedTasks { return _tasksLoaded; }

- (void)reloadTasks
{
    NSString *workspaceRoot = nil;
    NSDictionary *context = nil;

    /*
     * coalesce refresh requests and perform retained task-plist
     * discovery off the AppKit thread.  Agent live/activity updates do not request full refreshes; this protects the UI even for the remaining
     * state-transition/manual refresh points.
     */
    if (_reloadInFlight) {
        _reloadPending = YES;
        return;
    }

    _reloadInFlight = YES;
    _reloadPending = NO;
    workspaceRoot = [_workspaceRoot copy];

    if ([workspaceRoot length] == 0) {
        [self applyReloadedTasks:[NSArray array]];
        _reloadInFlight = NO;
        [workspaceRoot release];
        return;
    }

    context = [NSDictionary dictionaryWithObjectsAndKeys:workspaceRoot, @"workspaceRoot", _historyStore, @"historyStore", nil];
    [workspaceRoot release];

    [self performSelectorInBackground:@selector(loadTasksInBackground:)
                           withObject:context];
}

- (void)loadTasksInBackground:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSString *workspaceRoot = [context objectForKey:@"workspaceRoot"];
    NSArray *tasks = nil;
    NSString *failure = nil;

    @try {
        PCTaskHistoryStore *store = [context objectForKey:@"historyStore"];
        NSString *listFailure = nil;
        NSArray *listed = [store recentTasksWithLimit:100 failure:&listFailure];
        if (listed == nil) {   /* Rev5 closure S5 (W1-29-005): an unreadable history is reported, never shown as "no tasks" */
            failure = [[NSString alloc] initWithFormat:@"Tasks refresh failed: %@.",
                (listFailure != nil ? listFailure : @"the retained task history could not be read")];
            tasks = nil;
        } else {
            tasks = [PCTasksPaneTasksWithCanonicalState(workspaceRoot, listed) copy];
            if ([listFailure length]>0U) failure = [[NSString alloc] initWithFormat:@"Tasks history is incomplete: %@",listFailure];
        }
    }
    @catch (NSException *exception) {
        failure = [[NSString alloc] initWithFormat:
            @"Tasks refresh failed: %@", [exception reason]];
        tasks = nil;
    }

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        (workspaceRoot != nil ? workspaceRoot : @""), @"workspaceRoot",
        ([context objectForKey:@"historyStore"] ?: [NSNull null]), @"historyStore",
        nil];
    if (tasks != nil) [result setObject:tasks forKey:@"tasks"];
    if ([failure length] > 0)
        [result setObject:failure forKey:@"error"];

    [self performSelectorOnMainThread:@selector(finishTasksReload:)
                           withObject:result
                        waitUntilDone:YES];

    [failure release];
    [tasks release];
    [pool drain];
}

- (void)finishTasksReload:(NSDictionary *)result
{
    NSString *resultRoot = [result objectForKey:@"workspaceRoot"];
    NSArray *tasks = [result objectForKey:@"tasks"];

    if ([resultRoot isKindOfClass:[NSString class]] && !_reloadPending && [result objectForKey:@"historyStore"]==_historyStore &&
        [resultRoot isEqualToString:(_workspaceRoot != nil ? _workspaceRoot : @"")]) {
        NSString *failure = [result objectForKey:@"error"];
        NSMutableArray *qualified=[NSMutableArray array];
        NSDictionary *live=([_historySelectionDelegate respondsToSelector:@selector(tasksPaneCurrentPresentation:)] ? [_historySelectionDelegate tasksPaneCurrentPresentation:self] : nil);
        NSDictionary *binding=([[live objectForKey:@"_l16_history"] isKindOfClass:[NSDictionary class]] ? [live objectForKey:@"_l16_history"] : nil), *canonical=([[live objectForKey:@"_l16_canonical"] isKindOfClass:[NSDictionary class]] ? [live objectForKey:@"_l16_canonical"] : nil);
        NSString *history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
        struct stat st;
        BOOL bound=([history length]>0U && [[binding objectForKey:@"path"] isEqual:history] && lstat([history fileSystemRepresentation],&st)==0 && S_ISDIR(st.st_mode) && [[binding objectForKey:@"device"] unsignedLongLongValue]==(unsigned long long)st.st_dev && [[binding objectForKey:@"inode"] unsignedLongLongValue]==(unsigned long long)st.st_ino && [[live objectForKey:@"workspace_root"] isEqual:_workspaceRoot]);
        for (NSDictionary *task in ([tasks isKindOfClass:[NSArray class]] ? tasks : [NSArray array])) {
            NSMutableDictionary *row=[NSMutableDictionary dictionaryWithDictionary:task];
            if (bound && [[row objectForKey:@"lineageIdentifier"] isEqual:[live objectForKey:@"task_identifier"]]) {
                if (![[row objectForKey:@"history_unavailable"] boolValue] && [[row objectForKey:@"canonical_state"] isEqual:@"INTERRUPTED"] && [[canonical objectForKey:@"state_name"] isEqual:@"RUNNING"]) [row setObject:@"RUNNING" forKey:@"canonical_state"];
                if ([[canonical objectForKey:@"resources"] isKindOfClass:[NSDictionary class]]) [row setObject:[canonical objectForKey:@"resources"] forKey:@"resources"];
            }
            [qualified addObject:row];
        }
        _tasksLoaded=([tasks isKindOfClass:[NSArray class]] && !([failure isKindOfClass:[NSString class]] && [failure length]>0U));
        if ([tasks isKindOfClass:[NSArray class]]) [self applyReloadedTasks:qualified];
        else if ([_historySelectionDelegate respondsToSelector:@selector(tasksPaneDidReload:)]) [_historySelectionDelegate tasksPaneDidReload:self];   /* failed: the wording must not claim "none" */
        /* Rev5 closure S5 (F8-002): the failure is shown in place of "No Pantheon tasks have been recorded". */
        if ([failure isKindOfClass:[NSString class]] && [failure length] > 0U)
            [_detailTextView setString:failure];
    }

    _reloadInFlight = NO;

    if (_reloadPending) {
        _reloadPending = NO;
        [self reloadTasks];
    }
}

- (void)applyReloadedTasks:(NSArray *)tasks
{
    NSPoint savedDetailScrollOrigin = [self detailScrollOrigin];
    BOOL preserveDetailScroll = NO;
    NSString *selectedIdentifier = nil;
    NSString *selectedDisplayIdentity = nil;
    NSInteger selectedRow = [_tableView selectedRow];

    if (selectedRow >= 0 &&
        (NSUInteger)selectedRow < [_tasks count]) {
        selectedIdentifier =
            [[[_tasks objectAtIndex:(NSUInteger)selectedRow]
                objectForKey:@"taskIdentifier"] retain];
        selectedDisplayIdentity=[[[_tasks objectAtIndex:(NSUInteger)selectedRow] objectForKey:@"_w33_display_identity"] retain];
        preserveDetailScroll = ([selectedIdentifier length] > 0);
    }

    [_rootTasks release]; _rootTasks=[tasks copy];
    NSMutableArray *display=[NSMutableArray array];
    for (NSDictionary *parent in _rootTasks) {
        NSString *lineage=[parent objectForKey:@"lineageIdentifier"], *kind=[[self class] w16KindForTask:parent];
        /* Owner, 16 Dec: each view lists only its own kind.  A row whose kind is not recorded is shown in both: never hidden on a guess. */
        if (_w16Scope==1 && [kind isEqual:@"CODING"]) continue;
        if (_w16Scope==2 && kind!=nil && ![kind isEqual:@"CODING"]) continue;
        [display addObject:parent];
        if ([lineage isKindOfClass:[NSString class]] && ![_collapsedLineages containsObject:lineage]) {
            NSArray *runs=[[[self class] w16PlacementForTask:parent] objectForKey:@"runs"];
            for (NSDictionary *leg in runs) {   /* the existing Run rows, one per recorded running period */
                NSMutableDictionary *child=[NSMutableDictionary dictionaryWithDictionary:parent];
                [child setObject:leg forKey:@"_w16_run"]; [child setObject:[leg objectForKey:@"interval"] forKey:@"_w33_interval"];
                [child setObject:[NSString stringWithFormat:@"%@/%@/%@",lineage,[leg objectForKey:@"number"],[[leg objectForKey:@"interval"] objectForKey:@"start"]] forKey:@"_w33_display_identity"];
                [child setObject:[leg objectForKey:@"number"] forKey:@"_w33_run_number"]; [display addObject:child];
            }
        }
    }
    [_tasks release]; _tasks=[display copy];

    [_tableView reloadData];
    if ([_historySelectionDelegate respondsToSelector:@selector(tasksPaneDidReload:)]) [_historySelectionDelegate tasksPaneDidReload:self];

    NSInteger rowToSelect = -1;

    if ([selectedIdentifier length] > 0) {
        NSUInteger index;

        for (index = 0;
             index < [_tasks count];
             index++) {
            if ([[[_tasks objectAtIndex:index]
                    objectForKey:@"taskIdentifier"]
                    isEqualToString:selectedIdentifier] &&
                (selectedDisplayIdentity==nil ? [[_tasks objectAtIndex:index] objectForKey:@"_w33_display_identity"]==nil : [[[_tasks objectAtIndex:index] objectForKey:@"_w33_display_identity"] isEqual:selectedDisplayIdentity])) {
                rowToSelect = (NSInteger)index;
                break;
            }
        }
    }

    [selectedIdentifier release]; [selectedDisplayIdentity release];

    if (rowToSelect < 0 &&
        [_tasks count] > 0) {
        rowToSelect = 0;
    }

    if (rowToSelect >= 0) {
        [_tableView
            selectRowIndexes:
                [NSIndexSet indexSetWithIndex:
                    (NSUInteger)rowToSelect]
            byExtendingSelection:NO];

        [_tableView scrollRowToVisible:rowToSelect];
        [self showSelectedTask];
        if (preserveDetailScroll)
            [self restoreDetailScrollOrigin:savedDetailScrollOrigin];
    }
    else {
        [_detailTextView setString:
            (_w16Scope==1 ? @"No investigations have been recorded for this workspace." : @"No Pantheon tasks have been recorded for this workspace.")];
    }
    [self refreshActionAvailability];
}

- (void)w33ToggleRunRowsAtRow:(NSInteger)row
{
    if (row<0 || (NSUInteger)row>=[_tasks count]) return;
    NSDictionary *task=[_tasks objectAtIndex:(NSUInteger)row];
    if ([task objectForKey:@"_w33_interval"]!=nil) return;
    NSString *lineage=[task objectForKey:@"lineageIdentifier"];
    if (![lineage isKindOfClass:[NSString class]] || [[[self class] w15DisplayRunsForTask:task] count]==0U) return;
    if ([_collapsedLineages containsObject:lineage]) [_collapsedLineages removeObject:lineage]; else [_collapsedLineages addObject:lineage];
    NSArray *roots=[_rootTasks retain]; [self applyReloadedTasks:roots]; [roots release];
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_tasks count];
}

- (id)tableView:(NSTableView *)tableView
    objectValueForTableColumn:(NSTableColumn *)tableColumn
                          row:(NSInteger)row
{
    if (row < 0 ||
        (NSUInteger)row >= [_tasks count]) {
        return @"";
    }

    NSDictionary *task =
        [_tasks objectAtIndex:(NSUInteger)row];

    NSString *identifier = [tableColumn identifier];

    NSDictionary *leg=[task objectForKey:@"_w16_run"];
    NSDictionary *interval=[task objectForKey:@"_w33_interval"];
    if (interval!=nil) {
        if ([identifier isEqualToString:@"state"]) return [NSString stringWithFormat:@"Run %@",[task objectForKey:@"_w33_run_number"]];
        if ([identifier isEqualToString:@"date"]) return [self displayDateForDate:[NSDate dateWithTimeIntervalSince1970:[[interval objectForKey:@"start"] doubleValue]]];
        if ([identifier isEqualToString:@"time"]) return [self displayTimeForDate:[NSDate dateWithTimeIntervalSince1970:[[interval objectForKey:@"start"] doubleValue]]];
        if ([identifier isEqualToString:@"request"]) {
            double seconds=[[interval objectForKey:@"duration"] doubleValue];
            NSString *finish;
            if ([[interval objectForKey:@"open"] boolValue]) return @"Running now";
            finish=[self displayTimeForDate:[NSDate dateWithTimeIntervalSince1970:[[interval objectForKey:@"end"] doubleValue]]];
            return [NSString stringWithFormat:@"Until %@ · %@ · then %@ · %@",finish,[[self class] w15DurationText:seconds],[[self class] w15StoppedText:[interval objectForKey:@"end_state"]],[[self class] w16DecisionCountText:leg]];
        }
        return @"";
    }
    if ([identifier isEqualToString:@"state"]) {
        NSString *state = [task objectForKey:@"canonical_state"];
        return ([state length] > 0 ? state : @"UNRESOLVED");
    }

    if ([identifier isEqualToString:@"date"])
        return [self displayDateForDate:
            [task objectForKey:@"startedAt"]];

    if ([identifier isEqualToString:@"time"])
        return [self displayTimeForDate:
            [task objectForKey:@"startedAt"]];

    if ([identifier isEqualToString:@"authority"]) {
        NSString *mode = [task objectForKey:@"permissionMode"];
        return ([mode length] > 0 ? mode : @"NOT RECORDED");
    }

    if ([identifier isEqualToString:@"request"])
        return [self shortPrompt:
            [task objectForKey:@"prompt"]];

    return @"";
}

- (void)tableView:(NSTableView *)tableView
  willDisplayCell:(id)cell
   forTableColumn:(NSTableColumn *)tableColumn
              row:(NSInteger)row
{
    if (![[tableColumn identifier]
            isEqualToString:@"state"] ||
        row < 0 ||
        (NSUInteger)row >= [_tasks count]) {
        return;
    }
    if ([cell respondsToSelector:@selector(setDisclosure:)]) {
        NSDictionary *shown=[_tasks objectAtIndex:(NSUInteger)row]; NSString *lineage=[shown objectForKey:@"lineageIdentifier"];
        int disclosure=0;
        if ([shown objectForKey:@"_w33_interval"]!=nil) disclosure=3;
        else if ([lineage isKindOfClass:[NSString class]] && [[[self class] w15DisplayRunsForTask:shown] count]>0U) disclosure=([_collapsedLineages containsObject:lineage] ? 1 : 2);
        [(PCTaskStateCell *)cell setDisclosure:disclosure];
        if (disclosure==3) { [cell setTextColor:[NSColor colorWithCalibratedWhite:0.40 alpha:1.0]]; return; }
    }

    NSString *state =
        [[_tasks objectAtIndex:(NSUInteger)row]
            objectForKey:@"canonical_state"];

    NSColor *color = [NSColor controlTextColor];

    if ([state isEqualToString:@"ENDED"]) {
        color =
            [NSColor colorWithCalibratedRed:0.0
                                      green:(85.0 / 255.0)
                                       blue:0.0
                                      alpha:1.0];
    }
    else if ([state isEqualToString:@"PAUSED"] ||
             [state isEqualToString:@"INTERRUPTED"]) {
        color =
            [NSColor colorWithCalibratedRed:(107.0 / 255.0)
                                      green:(62.0 / 255.0)
                                       blue:0.0
                                      alpha:1.0];
    }
    else if ([state isEqualToString:@"RUNNING"]) {
        color =
            [NSColor colorWithCalibratedRed:0.0
                                      green:(51.0 / 255.0)
                                       blue:(102.0 / 255.0)
                                      alpha:1.0];
    }
    else if ([state isEqualToString:@"WAITING"]) {
        color =
            [NSColor colorWithCalibratedRed:(91.0 / 255.0)
                                      green:(44.0 / 255.0)
                                       blue:(111.0 / 255.0)
                                      alpha:1.0];
    }

    [cell setTextColor:color];
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification
{
    [self showSelectedTask];
    [self refreshActionAvailability];
}

- (NSDictionary *)taskRecordForLineage:(NSString *)lineage
{
    NSDictionary *found=nil;
    if (![lineage isKindOfClass:[NSString class]] || [lineage length]==0U) return nil;
    for (NSDictionary *task in _tasks) {
        /* Interval rows are display children of their parent, not additional
         * task records. Preserve the ambiguity check for distinct parents. */
        if ([task objectForKey:@"_w33_interval"]!=nil) continue;
        if ([[task objectForKey:@"taskIdentifier"] isEqual:lineage]) {
            if (found != nil) return nil;
            found=task;
        }
    }
    return found;
}

- (BOOL)selectTaskRecordForLineage:(NSString *)lineage
{
    NSDictionary *record=[self taskRecordForLineage:lineage];
    if (record==nil) return NO;
    NSUInteger index=[_tasks indexOfObjectIdenticalTo:record];
    if (index==NSNotFound) return NO;
    [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:index] byExtendingSelection:NO];
    [_tableView scrollRowToVisible:(NSInteger)index]; [self showSelectedTask]; return YES;
}

/* The recorded state history can be read as runs: well formed, times never going backwards, no RUNNING inside a run.  The
 * same rule w33RunIntervalsForTask applies; Astra RUN-01, 16 Dec: an open run is shown only when it holds, so a history the
 * finished runs refuse never yields an apparently reliable current run. */
static BOOL PCW15HistoryIsOrderly(NSArray *history)
{
    double previous=-1.0; BOOL open=NO;
    id entry, state, time;
    NSEnumerator *e;
    if (![history isKindOfClass:[NSArray class]]) return NO;
    e=[history objectEnumerator];
    while ((entry=[e nextObject])!=nil) {
        double value;
        if (![entry isKindOfClass:[NSDictionary class]]) return NO;
        state=[entry objectForKey:@"state"]; time=[entry objectForKey:@"timestamp"];
        if (![state isKindOfClass:[NSString class]] || ![time isKindOfClass:[NSNumber class]]) return NO;
        value=[time doubleValue];
        if (!isfinite(value) || value<0.0 || (previous>=0.0 && value<previous)) return NO;
        if ([state isEqual:@"RUNNING"]) { if (open) return NO; open=YES; } else open=NO;
        previous=value;
    }
    return YES;
}

+ (NSArray *)w33RunIntervalsForTask:(NSDictionary *)task
{
    NSArray *history=[task objectForKey:@"stateHistory"]; NSMutableArray *intervals=[NSMutableArray array];
    if (![history isKindOfClass:[NSArray class]]) return [NSArray array];
    double previous=-1.0, start=-1.0;
    for (id entry in history) {
        if (![entry isKindOfClass:[NSDictionary class]]) return [NSArray array];
        id state=[entry objectForKey:@"state"], time=[entry objectForKey:@"timestamp"];
        if (![state isKindOfClass:[NSString class]] || ![time isKindOfClass:[NSNumber class]]) return [NSArray array];
        double value=[time doubleValue]; if (!isfinite(value) || value<0.0 || (previous>=0.0 && value<previous)) return [NSArray array];
        if ([state isEqual:@"RUNNING"]) { if (start>=0.0) return [NSArray array]; start=value; }
        else if (start>=0.0) { [intervals addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithDouble:start],@"start",time,@"end",[NSNumber numberWithDouble:value-start],@"duration",state,@"end_state",nil]]; start=-1.0; }
        previous=value;
    }
    return intervals;
}

/* Owner, 15 Dec: the runs shown under a task: each finished run, then the one in progress (if any). */
+ (NSArray *)w15DisplayRunsForTask:(NSDictionary *)task
{
    NSMutableArray *runs=[NSMutableArray arrayWithArray:[self w33RunIntervalsForTask:task]];
    NSArray *history=[task objectForKey:@"stateHistory"];
    id last=([history isKindOfClass:[NSArray class]] ? [history lastObject] : nil);
    if (!PCW15HistoryIsOrderly(history)) return [NSArray array];
    if ([last isKindOfClass:[NSDictionary class]] && [[last objectForKey:@"state"] isEqual:@"RUNNING"] && [[last objectForKey:@"timestamp"] isKindOfClass:[NSNumber class]] &&
        ([runs count]>0U || [history count]>0U))
        [runs addObject:[NSDictionary dictionaryWithObjectsAndKeys:[last objectForKey:@"timestamp"],@"start",[NSNumber numberWithBool:YES],@"open",nil]];
    return runs;
}

+ (NSString *)w15DurationText:(double)seconds
{
    unsigned long total=(seconds>0.0 && isfinite(seconds) ? (unsigned long)seconds : 0UL);
    if (total>=3600UL) return [NSString stringWithFormat:@"%lu h %02lu min",total/3600UL,(total%3600UL)/60UL];
    if (total>=60UL) return [NSString stringWithFormat:@"%lu min %02lu s",total/60UL,total%60UL];
    return [NSString stringWithFormat:@"%lu s",total];
}

+ (NSString *)w15StoppedText:(id)state
{
    if ([state isEqual:@"WAITING"]) return @"waiting for you";
    if ([state isEqual:@"PAUSED"]) return @"paused";
    if ([state isEqual:@"INTERRUPTED"]) return @"interrupted";
    if ([state isEqual:@"ENDED"]) return @"ended";
    return ([state isKindOfClass:[NSString class]] && [state length]>0U ? [state lowercaseString] : @"stopped");
}

/* ---- Owner, 16 Dec: the investigation is the journey; its runs are the legs. ------------------------------------------------
 * Read only, from records that already exist; nothing is written, stored or proved for presentation.
 *   - the runs are the existing Run rows: each running period of the task's recorded state history (start and stop times);
 *   - the model decisions are the committed turns: what the model said and the outcome of each call (turn records);
 *   - each decision's time is the start of its provider attempt in the resource ledger (C05/resources/A-*: turn, started_ms,
 *     wall clock).  A decision retried after a failed or interrupted attempt has several attempts: the latest is the one that
 *     produced the committed decision, so it alone gives the time and the decision is listed once;
 *   - a decision belongs to the run whose period contains its time.  The state times are whole seconds (rounded down), so a
 *     period is taken to its stop second inclusive.  A decision with no recorded time, or whose time falls in no period or in
 *     two (a stop and the next start in the same second), is not placed: it stays in the whole journey, marked as such. */
static NSString *PCW16Line(NSString *text, NSUInteger limit)
{
    NSString *flat=[[[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] componentsJoinedByString:@" "]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    return ([flat length]>limit ? [[flat substringToIndex:limit] stringByAppendingString:@"…"] : flat);
}

/* The latest provider attempt start (seconds) for each turn, from the resource ledger's attempt records. */
static NSDictionary *PCW16AttemptTimes(NSString *resources)
{
    NSMutableDictionary *times=[NSMutableDictionary dictionary];
    NSArray *names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:resources error:NULL];
    NSUInteger seen=0U;
    for (NSString *name in names) {
        NSString *body; long long turn=-1LL, started=-1LL; NSNumber *key, *previous;
        if (![name hasPrefix:@"A-"]) continue;
        if (++seen>200000U) break;
        body=[NSString stringWithContentsOfFile:[resources stringByAppendingPathComponent:name] encoding:NSUTF8StringEncoding error:NULL];
        for (NSString *line in [body componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"turn="]) turn=[[line substringFromIndex:5U] longLongValue];
            else if ([line hasPrefix:@"started_ms="]) started=[[line substringFromIndex:11U] longLongValue];
        }
        if (turn<=0LL || started<=0LL) continue;
        key=[NSNumber numberWithLongLong:turn]; previous=[times objectForKey:key];
        if (previous==nil || [previous doubleValue]<(double)started/1000.0) [times setObject:[NSNumber numberWithDouble:(double)started/1000.0] forKey:key];
    }
    return times;
}

+ (NSDictionary *)w16JourneyForLineageDirectory:(NSString *)directory
{
    NSString *conductor=[directory stringByAppendingPathComponent:@"conductor"];
    pc_cond_record *record=(pc_cond_record *)calloc(1U,sizeof(*record));
    NSMutableArray *decisions=[NSMutableArray array]; NSDictionary *times; unsigned int turns, turn;
    if (record==NULL) return [NSDictionary dictionaryWithObject:@"memory is short" forKey:@"unavailable"];
    if (pc_cond_record_read([[conductor stringByAppendingPathComponent:@"investigation"] fileSystemRepresentation],record)!=PC_IO_OK) {
        free(record); return [NSDictionary dictionaryWithObject:@"the investigation record could not be read" forKey:@"unavailable"];
    }
    turns=record->turns_used; free(record);
    if (turns>100000U) return [NSDictionary dictionaryWithObject:@"the investigation record is out of range" forKey:@"unavailable"];
    times=PCW16AttemptTimes([[directory stringByAppendingPathComponent:@"C05"] stringByAppendingPathComponent:@"resources"]);
    for (turn=1U; turn<=turns; turn++) {
        NSString *body=[NSString stringWithContentsOfFile:[conductor stringByAppendingPathComponent:[NSString stringWithFormat:@"turn-%06u-rec",turn]] encoding:NSUTF8StringEncoding error:NULL];
        NSMutableArray *calls=[NSMutableArray array]; NSString *said=nil; NSMutableDictionary *pending=nil, *decision;
        if (body==nil) return [NSDictionary dictionaryWithObject:[NSString stringWithFormat:@"the record of model decision %u could not be read",turn] forKey:@"unavailable"];
        for (NSString *line in [body componentsSeparatedByString:@"\n"]) {
            if (said==nil && [line hasPrefix:@"MODEL_SAID_JSON "]) {
                id text=[PCJSON parseJSONString:[line substringFromIndex:16U] error:NULL];
                if ([text isKindOfClass:[NSString class]]) said=text;
            } else if ([line hasPrefix:@"CALL "]) {
                NSRange open=[line rangeOfString:@" NAME_JSON \""], close;
                if (open.location==NSNotFound) continue;
                close=[line rangeOfString:@"\"" options:0 range:NSMakeRange(NSMaxRange(open),[line length]-NSMaxRange(open))];
                if (close.location==NSNotFound) continue;
                pending=[NSMutableDictionary dictionaryWithObject:[line substringWithRange:NSMakeRange(NSMaxRange(open),close.location-NSMaxRange(open))] forKey:@"name"];
                [calls addObject:pending];
            } else if ([line hasPrefix:@"RESULT {"] && pending!=nil && [pending objectForKey:@"ok"]==nil) {
                id result=[PCJSON parseJSONString:[line substringFromIndex:7U] error:NULL];
                id ok=([result isKindOfClass:[NSDictionary class]] ? [[result objectForKey:@"status"] objectForKey:@"ok"] : nil);
                if ([ok isKindOfClass:[NSNumber class]]) [pending setObject:ok forKey:@"ok"];
            }
        }
        decision=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:turn],@"turn",(said!=nil ? said : @""),@"said",calls,@"calls",nil];
        if ([times objectForKey:[NSNumber numberWithUnsignedInt:turn]]!=nil) [decision setObject:[times objectForKey:[NSNumber numberWithUnsignedInt:turn]] forKey:@"time"];
        [decisions addObject:decision];
    }
    return [NSDictionary dictionaryWithObject:decisions forKey:@"decisions"];
}

+ (NSString *)w16KindForTask:(NSDictionary *)task
{
    id kind=[task objectForKey:@"_w16_kind"];
    return ([kind isKindOfClass:[NSString class]] ? kind : nil);
}

/* {runs: [{interval, number, decisions}], unplaced: [decision]}: the existing Run rows, each with the decisions whose time it holds. */
+ (NSDictionary *)w16PlacementForTask:(NSDictionary *)task
{
    NSArray *intervals=[self w15DisplayRunsForTask:task], *decisions=[[task objectForKey:@"_w16_journey"] objectForKey:@"decisions"];
    NSMutableArray *runs=[NSMutableArray array], *unplaced=[NSMutableArray array];
    NSUInteger i;
    for (i=0U; i<[intervals count]; i++)
        [runs addObject:[NSDictionary dictionaryWithObjectsAndKeys:[intervals objectAtIndex:i],@"interval",[NSNumber numberWithUnsignedInteger:i+1U],@"number",[NSMutableArray array],@"decisions",nil]];
    for (NSDictionary *decision in ([decisions isKindOfClass:[NSArray class]] ? decisions : [NSArray array])) {
        NSNumber *time=[decision objectForKey:@"time"]; NSDictionary *home=nil; NSUInteger matches=0U;
        for (NSDictionary *run in runs) {
            NSDictionary *interval=[run objectForKey:@"interval"];
            double start=[[interval objectForKey:@"start"] doubleValue], t=[time doubleValue];
            BOOL open=[[interval objectForKey:@"open"] boolValue];
            if (time!=nil && t>=start && (open || t<[[interval objectForKey:@"end"] doubleValue]+1.0)) { matches++; home=run; }
        }
        if (matches==1U) [[home objectForKey:@"decisions"] addObject:decision]; else [unplaced addObject:decision];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:runs,@"runs",unplaced,@"unplaced",nil];
}

+ (NSString *)w16DecisionCountText:(NSDictionary *)run
{
    NSArray *decisions=[run objectForKey:@"decisions"];
    NSUInteger n=[decisions count];
    if (n==0U) return @"no model decisions placed";
    if (n==1U) return [NSString stringWithFormat:@"1 model decision (turn %@)",[[decisions objectAtIndex:0U] objectForKey:@"turn"]];
    return [NSString stringWithFormat:@"%lu model decisions (turns %@–%@)",(unsigned long)n,[[decisions objectAtIndex:0U] objectForKey:@"turn"],[[decisions lastObject] objectForKey:@"turn"]];
}

static void PCW16Add(NSMutableArray *lines, NSString *style, NSString *text)
{
    [lines addObject:[NSArray arrayWithObjects:style,(text!=nil ? text : @""),nil]];
}

static void PCW16AddDecisions(NSMutableArray *lines, NSArray *decisions)
{
    for (NSDictionary *decision in decisions) {
        NSString *said=PCW16Line([decision objectForKey:@"said"],600U);
        PCW16Add(lines,@"body",[NSString stringWithFormat:@"Turn %@ — %@",[decision objectForKey:@"turn"],([said length]>0U ? [NSString stringWithFormat:@"“%@”",said] : @"(the model said nothing)")]);
        for (NSDictionary *call in [decision objectForKey:@"calls"]) {
            NSString *name=[call objectForKey:@"name"]; id ok=[call objectForKey:@"ok"];
            if ([name hasPrefix:@"binary_lab_"]) name=[name substringFromIndex:11U];
            name=[name stringByReplacingOccurrencesOfString:@"_" withString:@" "];
            PCW16Add(lines,@"quiet",[NSString stringWithFormat:@"   › %@ — %@",name,(ok==nil ? @"outcome not recorded" : ([ok boolValue] ? @"done" : @"refused"))]);
        }
    }
}

static NSString *PCW16IntervalText(NSDictionary *interval)
{
    NSDate *start=[NSDate dateWithTimeIntervalSince1970:[[interval objectForKey:@"start"] doubleValue]];
    if ([[interval objectForKey:@"open"] boolValue]) return [NSString stringWithFormat:@"Started %@ %@ · running now",PCRegionalDate(start),PCRegionalTime(start)];
    return [NSString stringWithFormat:@"Started %@ %@ · until %@ · %@ · then %@",PCRegionalDate(start),PCRegionalTime(start),
        PCRegionalTime([NSDate dateWithTimeIntervalSince1970:[[interval objectForKey:@"end"] doubleValue]]),
        [PCTasksPane w15DurationText:[[interval objectForKey:@"duration"] doubleValue]],[PCTasksPane w15StoppedText:[interval objectForKey:@"end_state"]]];
}

static NSString *PCW16UnplacedNote(NSUInteger count)
{
    return [NSString stringWithFormat:@"%lu model decision%@ could not be placed in a run (%@ recorded time is missing or falls on the boundary between two runs, or the run times themselves are out of order). %@ shown only in the whole journey, under NOT PLACED IN A RUN.",
        (unsigned long)count,(count==1U?@"":@"s"),(count==1U?@"its":@"their"),(count==1U?@"It is":@"They are")];
}

/* The one account of the journey (run nil) or of one run, as styled lines: the detail draws it, and the Run Summary is the same
 * lines as text, so the two always agree. */
+ (NSArray *)w16LinesForTask:(NSDictionary *)task run:(NSDictionary *)run
{
    NSMutableArray *lines=[NSMutableArray array];
    NSDictionary *journey=[task objectForKey:@"_w16_journey"], *placement;
    NSArray *runs, *unplaced;
    NSUInteger index, total;
    if ([journey objectForKey:@"unavailable"]!=nil || [journey objectForKey:@"decisions"]==nil) {
        NSString *why=([journey objectForKey:@"unavailable"]!=nil ? [NSString stringWithFormat:@"The model decisions cannot be shown: %@.",[journey objectForKey:@"unavailable"]] : @"No model decisions are recorded.");
        if (run!=nil) {
            PCW16Add(lines,@"bold",[NSString stringWithFormat:@"RUN %@",[run objectForKey:@"number"]]);
            PCW16Add(lines,@"quiet",PCW16IntervalText([run objectForKey:@"interval"]));
        } else PCW16Add(lines,@"bold",@"JOURNEY");
        PCW16Add(lines,@"quiet",why);
        return lines;
    }
    placement=[self w16PlacementForTask:task]; runs=[placement objectForKey:@"runs"]; unplaced=[placement objectForKey:@"unplaced"]; total=[runs count];
    if (run!=nil) {
        NSDictionary *mine=nil;
        for (NSDictionary *candidate in runs) if ([[candidate objectForKey:@"number"] isEqual:[run objectForKey:@"number"]]) mine=candidate;
        if (mine==nil) mine=run;
        PCW16Add(lines,@"bold",[NSString stringWithFormat:@"RUN %@ OF %lu",[mine objectForKey:@"number"],(unsigned long)total]);
        PCW16Add(lines,@"quiet",PCW16IntervalText([mine objectForKey:@"interval"]));
        PCW16Add(lines,@"quiet",[self w16DecisionCountText:mine]);
        PCW16Add(lines,@"blank",nil);
        if ([[mine objectForKey:@"decisions"] count]==0U) PCW16Add(lines,@"quiet",@"No model decisions are placed in this run.");
        PCW16AddDecisions(lines,[mine objectForKey:@"decisions"]);
        PCW16Add(lines,@"blank",nil);
        if ([unplaced count]>0U) PCW16Add(lines,@"quiet",PCW16UnplacedNote([unplaced count]));
        PCW16Add(lines,@"quiet",@"Select the investigation (the row above its runs) to see the whole journey.");
        return lines;
    }
    PCW16Add(lines,@"bold",@"JOURNEY");
    if ([[task objectForKey:@"stateHistory"] isKindOfClass:[NSArray class]] && [[task objectForKey:@"stateHistory"] count]>0U && !PCW15HistoryIsOrderly([task objectForKey:@"stateHistory"]))
        PCW16Add(lines,@"quiet",@"The recorded run times are out of order (the Mac's clock may have been changed), so no run is shown and no decision is placed in a run.");
    if (total==0U && [unplaced count]==0U) PCW16Add(lines,@"quiet",@"No model decisions have been made yet.");
    for (index=0U; index<total; index++) {
        NSDictionary *leg=[runs objectAtIndex:index];
        PCW16Add(lines,@"bold",[NSString stringWithFormat:@"Run %lu of %lu — %@ · %@",(unsigned long)(index+1U),(unsigned long)total,[self w16DecisionCountText:leg],PCW16IntervalText([leg objectForKey:@"interval"])]);
        PCW16AddDecisions(lines,[leg objectForKey:@"decisions"]);
    }
    if ([unplaced count]>0U) {
        PCW16Add(lines,@"bold",@"NOT PLACED IN A RUN");
        PCW16Add(lines,@"quiet",PCW16UnplacedNote([unplaced count]));
        PCW16AddDecisions(lines,unplaced);
    }
    return lines;
}

+ (NSString *)w16TextForTask:(NSDictionary *)task run:(NSDictionary *)run
{
    NSMutableString *text=[NSMutableString string];
    for (NSArray *line in [self w16LinesForTask:task run:run]) [text appendFormat:@"%@\n",[line objectAtIndex:1U]];
    return text;
}

/* 13 Dec (owner): the cost worked out from the prices in Preferences, e.g. "USD 0.0213".  The ledger gives each total as a
 * decimal string.  "at least" (and rounding down) when some provider attempts had no price or usage report, or the
 * resource history is incomplete; a positive amount below 0.0001 is "under USD 0.0001", never zero.  nil when nothing
 * was priced. */
+ (NSString *)w39CostTextForResources:(NSDictionary *)resources
{
    NSDictionary *totals; id unknown; BOOL bound; NSMutableArray *parts; NSString *currency; NSEnumerator *e;
    NSDecimalNumber *least=[NSDecimalNumber decimalNumberWithString:@"0.0001"];
    NSDecimalNumberHandler *round;
    if (![resources isKindOfClass:[NSDictionary class]]) return nil;
    totals=[resources objectForKey:@"calculated_expenditure"]; unknown=[resources objectForKey:@"expenditure_unmeasured_attempts"];
    if (![totals isKindOfClass:[NSDictionary class]] || [totals count]==0U) return nil;
    bound=(![unknown isKindOfClass:[NSNumber class]] || [unknown unsignedLongLongValue]>0ULL || [[resources objectForKey:@"resource_observation_unknown"] boolValue]);
    round=[NSDecimalNumberHandler decimalNumberHandlerWithRoundingMode:(bound ? NSRoundDown : NSRoundPlain) scale:4 raiseOnExactness:NO raiseOnOverflow:NO raiseOnUnderflow:NO raiseOnDivideByZero:NO];
    parts=[NSMutableArray array];
    e=[[[totals allKeys] sortedArrayUsingSelector:@selector(compare:)] objectEnumerator];
    while ((currency=[e nextObject])!=nil) {
        id raw=[totals objectForKey:currency]; NSDecimalNumber *amount=nil;
        if ([raw isKindOfClass:[NSDecimalNumber class]]) amount=raw;
        else if ([raw isKindOfClass:[NSString class]] && [raw length]>0U) amount=[NSDecimalNumber decimalNumberWithString:raw locale:nil];
        if (amount==nil || [amount isEqualToNumber:[NSDecimalNumber notANumber]] || [amount compare:[NSDecimalNumber zero]]==NSOrderedAscending) continue;
        if ([amount compare:[NSDecimalNumber zero]]==NSOrderedDescending && [amount compare:least]==NSOrderedAscending)
            [parts addObject:(bound ? [NSString stringWithFormat:@"more than %@ 0",currency] : [NSString stringWithFormat:@"under %@ 0.0001",currency])];
        else [parts addObject:[NSString stringWithFormat:@"%@%@ %@",(bound ? @"at least " : @""),currency,[[amount decimalNumberByRoundingAccordingToBehavior:round] stringValue]]];
    }
    if ([parts count]==0U) return nil;
    return [parts componentsJoinedByString:@" + "];
}

+ (NSDictionary *)w33RunSummaryForTask:(NSDictionary *)task
{
    NSArray *history=[task objectForKey:@"stateHistory"];
    if (![history isKindOfClass:[NSArray class]]) return nil;
    NSTimeInterval previous=-1.0, start=-1.0, total=0.0;
    NSUInteger count=0U;
    for (id entry in history) {
        if (![entry isKindOfClass:[NSDictionary class]]) return nil;
        id state=[entry objectForKey:@"state"], number=[entry objectForKey:@"timestamp"];
        if (![state isKindOfClass:[NSString class]] || ![number isKindOfClass:[NSNumber class]]) return nil;
        NSTimeInterval t=[number doubleValue];
        if (!isfinite(t) || t<0.0 || (previous>=0.0 && t<previous)) return nil;
        if ([state isEqual:@"RUNNING"]) { if (start>=0.0) return nil; start=t; count++; }
        else if (start>=0.0) { total+=t-start; start=-1.0; }
        previous=t;
    }
    if (!isfinite(total) || total>(double)ULONG_MAX) return nil;
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithUnsignedInteger:count],@"run_count",[NSNumber numberWithDouble:total],@"recorded_seconds",
        [NSNumber numberWithBool:(start>=0.0)],@"open_run",nil];
    id started=[task objectForKey:@"startedAt"];
    if ([started isKindOfClass:[NSDate class]]) [result setObject:started forKey:@"started_at"];
    return result;
}

- (void)refreshActionAvailability
{
    NSInteger row = [_tableView selectedRow];
    NSDictionary *task = (row >= 0 && (NSUInteger)row < [_tasks count] ? [_tasks objectAtIndex:(NSUInteger)row] : nil);
    id lineage = [task objectForKey:@"lineageIdentifier"];
    BOOL available = (task != nil && ![[task objectForKey:@"history_unavailable"] boolValue]);
    BOOL allowed = ([_historySelectionDelegate respondsToSelector:@selector(tasksPaneCanSelectTask:)] && [_historySelectionDelegate tasksPaneCanSelectTask:self]);
    [_selectTaskButton setEnabled:(available && allowed && [lineage isKindOfClass:[NSString class]] && [lineage length] > 0U)];
    [_exportButton setEnabled:(available && [[self selectedTaskIdentifier] length] > 0U && [[self selectedTaskDirectory] length] > 0U)];
}

- (void)useSelectedInvestigation:(id)sender
{
    (void)sender; NSInteger row=[_tableView selectedRow];
    if(row<0 || (NSUInteger)row>=[_tasks count]) { NSBeep(); return; }
    if ([[[_tasks objectAtIndex:(NSUInteger)row] objectForKey:@"history_unavailable"] boolValue]) { NSBeep(); return; }
    id identifier=[[_tasks objectAtIndex:(NSUInteger)row] objectForKey:@"lineageIdentifier"];
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U) { NSBeep(); return; }
    if ([_historySelectionDelegate respondsToSelector:@selector(tasksPane:didRequestInvestigationIdentifier:)]) [_historySelectionDelegate tasksPane:self didRequestInvestigationIdentifier:identifier];
}

- (NSString *)selectedTaskIdentifier
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_tasks count])
        return nil;

    if ([[[_tasks objectAtIndex:(NSUInteger)row] objectForKey:@"history_unavailable"] boolValue]) return nil;
    NSString *identifier =
        [[_tasks objectAtIndex:(NSUInteger)row]
            objectForKey:@"taskIdentifier"];

    if (![identifier isKindOfClass:[NSString class]] ||
        [identifier length] == 0U ||
        [identifier rangeOfString:@"/"].location != NSNotFound ||
        [identifier isEqualToString:@"."] ||
        [identifier isEqualToString:@".."]) {
        return nil;
    }

    return identifier;
}

- (NSString *)selectedTaskDirectory
{
    NSString *identifier = [self selectedTaskIdentifier];
    if ([identifier length] == 0U || [_workspaceRoot length] == 0U)
        return nil;

    PCTaskHistoryStore *store =
        [[[PCTaskHistoryStore alloc]
            initWithWorkspaceRoot:_workspaceRoot] autorelease];
    return [store ownedRetainedTaskDirectoryForIdentifier:identifier];
}

- (void)chooseExportProduct:(id)sender
{
    (void)sender; NSAlert *alert=[[[NSAlert alloc] init] autorelease];
    NSInteger row=[_tableView selectedRow];
    NSDictionary *shown=(row>=0 && (NSUInteger)row<[_tasks count] ? [_tasks objectAtIndex:(NSUInteger)row] : nil);
    BOOL investigation=(_w16Scope==1), runRow=([shown objectForKey:@"_w16_run"]!=nil);
    /* Owner, 16 Dec: both scopes are named.  The whole-investigation exports are always offered and always cover every run, whichever
     * row is selected; a run row adds that run's Run Summary. */
    [alert setMessageText:(investigation ? @"Export investigation" : @"Export task")];
    [alert setInformativeText:(investigation
        ? [NSString stringWithFormat:@"Whole investigation, every run, whichever row is selected:\n• Progress Report: a readable summary.\n• Full Investigation Record: the whole history from its start, every run, with each tool call and answer.%@\n\nRaw provider requests are only in Help > Diagnostics > Export Developer Diagnostics.",
            (runRow ? [NSString stringWithFormat:@"\n\nThis run only (Run %@):\n• Run Summary: a readable account of this run, in order.",[shown objectForKey:@"_w33_run_number"]] : @"")]
        : @"Progress Report: a readable summary.\n\nFull Task Record: the task's whole history from its start, every run, with each tool call and answer. Raw provider requests are only in Help > Diagnostics > Export Developer Diagnostics.")];   /* 13 Dec (owner): say that the record is the whole history */
    [alert addButtonWithTitle:@"Progress Report…"]; [alert addButtonWithTitle:(investigation ? @"Full Investigation Record…" : @"Full Task Record…")];
    if (runRow) [alert addButtonWithTitle:@"Run Summary…"];
    [alert addButtonWithTitle:@"Cancel"];
    NSInteger response=[alert runModal];
    if (response==NSAlertFirstButtonReturn) [self exportProduct:@"progress"];
    else if (response==NSAlertSecondButtonReturn) [self exportProduct:@"record"];
    else if (runRow && response==NSAlertThirdButtonReturn) [self exportRunSummary];
}
- (void)exportSelectedTaskLog:(id)sender { (void)sender; [self exportProduct:@"record"]; }

/* Owner, 16 Dec: the selected run's Run Summary: the same account the detail shows for the run, as text.  It reads only what the list
 * already holds and writes only the chosen file; the full record export and its machinery are untouched. */
- (void)exportRunSummary
{
    NSInteger row=[_tableView selectedRow];
    NSDictionary *shown=(row>=0 && (NSUInteger)row<[_tasks count] ? [_tasks objectAtIndex:(NSUInteger)row] : nil), *leg=[shown objectForKey:@"_w16_run"];
    NSString *text, *destination, *failure=nil; NSSavePanel *panel; NSError *error=nil;
    if (leg==nil) return;
    text=[NSString stringWithFormat:@"Pantheon Code — Run Summary\n\nInvestigation: %@\nExported: %@\n\n%@",
        ([shown objectForKey:@"prompt"]!=nil ? [shown objectForKey:@"prompt"] : @"—"),PCRegionalDateTime([NSDate date]),[[self class] w16TextForTask:shown run:leg]];
    panel=[NSSavePanel savePanel]; [panel setCanCreateDirectories:YES]; [panel setRequiredFileType:@"txt"];
    if ([panel runModalForDirectory:NSHomeDirectory() file:[NSString stringWithFormat:@"Run-Summary-Run-%@.txt",[shown objectForKey:@"_w33_run_number"]]]!=NSOKButton) return;
    destination=[panel filename];
    if ([destination length]==0U) return;
    if ([[NSFileManager defaultManager] fileExistsAtPath:destination]) {   /* as every export: never written over an existing file */
        NSRunAlertPanel(@"Unable to Export Run Summary",@"A file with that name already exists. Choose another name.",@"OK",nil,nil); return;
    }
    if (![text writeToFile:destination atomically:YES encoding:NSUTF8StringEncoding error:&error]) failure=([error localizedDescription]!=nil ? [error localizedDescription] : @"The file could not be written.");
    [_lastExportResult release]; _lastExportResult=nil;
    if (failure!=nil) { NSRunAlertPanel(@"Unable to Export Run Summary",@"%@",@"OK",nil,nil,failure); return; }
    {   NSDictionary *observation=PCTasksExportObservation(destination);   /* Reveal in Finder checks the file is still the one written */
        if (observation!=nil) _lastExportResult=[[NSDictionary alloc] initWithObjectsAndKeys:destination,@"destination",observation,@"destinationObservation",nil]; }
    [_exportStatusField setStringValue:[NSString stringWithFormat:@"Run Summary saved: %@",[destination lastPathComponent]]];
    [_exportRevealButton setHidden:(_lastExportResult==nil)];
}

- (void)setInvestigationScope:(BOOL)investigation
{
    int scope=(investigation ? 1 : 2);
    if (_w16Scope==scope) return;
    _w16Scope=scope;
    [_selectTaskButton setTitle:(investigation ? @"Select Investigation" : @"Select Task")];
    if (_rootTasks!=nil) [self applyReloadedTasks:[[_rootTasks retain] autorelease]];
}
- (void)exportSelectedInvestigationLog:(id)sender { [self chooseExportProduct:sender]; }
- (void)exportSelectedLog:(BOOL)investigation { (void)investigation; [self exportProduct:@"record"]; }


static BOOL PCTasksExportWorkspaceMatches(NSDictionary *context)
{
    struct stat root, task;
    NSString *rootPath=[context objectForKey:@"workspaceRoot"];
    NSString *taskPath=[context objectForKey:@"taskDirectory"];
    if (rootPath==nil || taskPath==nil || lstat([rootPath fileSystemRepresentation],&root)!=0 ||
        lstat([taskPath fileSystemRepresentation],&task)!=0 || !S_ISDIR(root.st_mode) || !S_ISDIR(task.st_mode)) return NO;
    return [context objectForKey:@"rootDevice"]!=nil && [context objectForKey:@"rootInode"]!=nil &&
        [context objectForKey:@"taskDevice"]!=nil && [context objectForKey:@"taskInode"]!=nil &&
        root.st_dev==[[context objectForKey:@"rootDevice"] unsignedLongLongValue] &&
        root.st_ino==[[context objectForKey:@"rootInode"] unsignedLongLongValue] &&
        task.st_dev==[[context objectForKey:@"taskDevice"] unsignedLongLongValue] &&
        task.st_ino==[[context objectForKey:@"taskInode"] unsignedLongLongValue];
}

- (void)exportProduct:(NSString *)product
{
    NSString *identifier = [self selectedTaskIdentifier];
    NSString *taskDirectory = [self selectedTaskDirectory];
    NSString *admittedWorkspace=[[_workspaceRoot copy] autorelease];
    PCTaskHistoryStore *admittedStore=[[_historyStore retain] autorelease];
    struct stat admittedRoot, currentRoot, admittedTask, currentTask;
    NSDictionary *observation, *live;
    NSMutableDictionary *context;

    if ([identifier length] == 0U || [taskDirectory length] == 0U) {
        NSRunAlertPanel(
            @"Unable to Export Task Log",
            @"Select a retained Pantheon task whose task data is still available on disk.",
            @"OK", nil, nil);
        return;
    }

    if (lstat([admittedWorkspace fileSystemRepresentation],&admittedRoot)!=0 || !S_ISDIR(admittedRoot.st_mode) ||
        lstat([taskDirectory fileSystemRepresentation],&admittedTask)!=0 || !S_ISDIR(admittedTask.st_mode)) {
        NSRunAlertPanel(@"Unable to Export Task Log",@"The workspace or task is unavailable.",@"OK",nil,nil); return;
    }

    BOOL progress=[product isEqual:@"progress"];
    if (!progress && ![product isEqual:@"record"] && ![product isEqual:@"diagnostics"]) return;
    NSString *defaultName=[NSString stringWithFormat:(progress?@"Progress-Report-%@.txt":([product isEqual:@"record"]?(_w16Scope==1?@"Full-Investigation-Record-%@.zip":@"Full-Task-Record-%@.zip"):@"Developer-Diagnostics-%@.zip")),identifier];
    NSSavePanel *panel = [NSSavePanel savePanel];
    [panel setCanCreateDirectories:YES];
    [panel setRequiredFileType:(progress?@"txt":@"zip")];

    NSInteger response =
        [panel runModalForDirectory:NSHomeDirectory()
                               file:defaultName];
    if (response != NSOKButton)
        return;

    NSString *destination = [panel filename];
    if ([destination length] == 0U)
        return;
    if (_historyStore!=admittedStore || ![_workspaceRoot isEqual:admittedWorkspace] || ![[self selectedTaskIdentifier] isEqual:identifier] || ![[self selectedTaskDirectory] isEqual:taskDirectory] ||
        lstat([admittedWorkspace fileSystemRepresentation],&currentRoot)!=0 || !S_ISDIR(currentRoot.st_mode) || admittedRoot.st_dev!=currentRoot.st_dev || admittedRoot.st_ino!=currentRoot.st_ino ||
        lstat([taskDirectory fileSystemRepresentation],&currentTask)!=0 || !S_ISDIR(currentTask.st_mode) || admittedTask.st_dev!=currentTask.st_dev || admittedTask.st_ino!=currentTask.st_ino) {
        NSRunAlertPanel(@"Unable to Export Task Log",@"The selected task or workspace changed. Select it again.",@"OK",nil,nil); return;
    }

    observation=PCTasksExportMetadata(destination);
    if (observation==nil) { NSRunAlertPanel(@"Unable to Export Task Log",@"The selected destination could not be verified.",@"OK",nil,nil); return; }

    context = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        admittedWorkspace, @"workspaceRoot", taskDirectory, @"taskDirectory",
        [NSNumber numberWithUnsignedLongLong:admittedRoot.st_dev], @"rootDevice", [NSNumber numberWithUnsignedLongLong:admittedRoot.st_ino], @"rootInode",
        [NSNumber numberWithUnsignedLongLong:admittedTask.st_dev], @"taskDevice", [NSNumber numberWithUnsignedLongLong:admittedTask.st_ino], @"taskInode",
        destination, @"destination", observation, @"destinationMetadata",
        identifier, @"taskIdentifier", [NSNumber numberWithBool:YES], @"investigation", product,@"product", nil];
    live=([_historySelectionDelegate respondsToSelector:@selector(tasksPaneCurrentPresentation:)] ? [_historySelectionDelegate tasksPaneCurrentPresentation:self] : nil);
    if ([live objectForKey:@"_export_owner"]!=nil) [context setObject:[live objectForKey:@"_export_owner"] forKey:@"exportOwner"];
    [self performSelectorInBackground:@selector(exportTaskLogInBackground:) withObject:context];
}

- (void)exportTaskLogInBackground:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSString *workspaceRoot = [context objectForKey:@"workspaceRoot"];
    NSString *destination = [context objectForKey:@"destination"];
    NSString *identifier = [context objectForKey:@"taskIdentifier"];
    BOOL ok = NO;
    NSString *errorText = nil;

    PCTaskHistoryStore *store =
        [[[PCTaskHistoryStore alloc]
            initWithWorkspaceRoot:workspaceRoot] autorelease];
    [store setExportOwner:[context objectForKey:@"exportOwner"]];
    BOOL investigation = [[context objectForKey:@"investigation"] boolValue];   /* RC582 X2 */
    NSDictionary *exportStatus = nil;
    NSDictionary *observation=PCTasksExportObservation(destination);
    NSDictionary *metadata=[context objectForKey:@"destinationMetadata"];
    NSString *product=[context objectForKey:@"product"];
    NSString *candidate=[[destination stringByDeletingLastPathComponent] stringByAppendingPathComponent:[NSString stringWithFormat:@".pantheon-export-%@.%@",[[NSProcessInfo processInfo] globallyUniqueString],([product isEqual:@"progress"]?@"txt":@"zip")]];
    NSString *predecessor=nil;
    NSDictionary *candidateObservation=nil, *finalObservation=nil;
    /* D18-14: the canonical exporter.  RC582 X2: or the investigation-wide export. */
    if (!PCTasksExportObservationMatchesMetadata(observation,metadata))
        errorText=@"The selected destination changed or could not be verified.";
    else if (!PCTasksExportWorkspaceMatches(context))
        errorText=@"The selected task or workspace changed. Select it again.";
    else if ([product isKindOfClass:[NSString class]])
        ok = [[self class] w33ExportProduct:product taskIdentifier:identifier workspaceRoot:workspaceRoot owner:[context objectForKey:@"exportOwner"] toPath:candidate status:&exportStatus error:&errorText];
    else if (investigation)
        ok = [store exportInvestigationForTaskIdentifier:identifier toArchivePath:candidate status:&exportStatus error:&errorText];
    else
        ok = [store exportRetainedTaskWithIdentifier:identifier toArchivePath:candidate status:&exportStatus error:&errorText];

    if (!ok && [[PCTasksExportObservation(candidate) objectForKey:@"exists"] boolValue])
        errorText=[NSString stringWithFormat:@"%@ Candidate retained at %@.",(errorText ?: @"Archive creation did not complete."),candidate];
    if (ok) {
        candidateObservation=PCTasksExportObservation(candidate);
        if (![[candidateObservation objectForKey:@"exists"] boolValue]) { ok=NO; errorText=[NSString stringWithFormat:@"The completed archive is unavailable at %@.",candidate]; }
    }
    if (ok && ![observation isEqual:PCTasksExportObservation(destination)]) {
        ok=NO; errorText=[NSString stringWithFormat:@"The destination changed. The completed archive remains at %@.",candidate];
    }
    if (ok && !PCTasksExportWorkspaceMatches(context)) {
        ok=NO; errorText=[NSString stringWithFormat:@"The selected task or workspace changed. The completed archive remains at %@.",candidate];
    }
    if (ok && [[observation objectForKey:@"exists"] boolValue]) {
        NSError *copyError=nil;
        predecessor=[PCSourceDocument retainPredecessorAtPath:destination admittedSHA:[observation objectForKey:@"sha"] workspaceRoot:workspaceRoot error:&copyError];
        if (predecessor==nil) { ok=NO; errorText=[NSString stringWithFormat:@"%@ Completed archive: %@.",([copyError localizedDescription] ?: @"The predecessor could not be retained."),candidate]; }
    }
    if (ok && ![candidateObservation isEqual:PCTasksExportObservation(candidate)]) {
        ok=NO; errorText=[NSString stringWithFormat:@"The completed candidate changed at %@.%@",candidate,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    }
    if (ok && !PCTasksExportWorkspaceMatches(context)) {
        ok=NO; errorText=[NSString stringWithFormat:@"The selected task or workspace changed. The completed archive remains at %@.%@",candidate,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    }
    if (ok && ![observation isEqual:PCTasksExportObservation(destination)]) {
        ok=NO; errorText=[NSString stringWithFormat:@"The destination changed. The completed archive remains at %@.%@",candidate,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    }
    if (ok && rename([candidate fileSystemRepresentation],[destination fileSystemRepresentation])!=0) {
        ok=NO; errorText=[NSString stringWithFormat:@"Archive installation failed. The completed archive remains at %@.%@",candidate,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    } else if (ok && pc_df_sync_parent_directory([destination fileSystemRepresentation])!=0) {
        ok=NO; errorText=[NSString stringWithFormat:@"The archive is visible at %@ but its durability is unconfirmed.%@",destination,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    }

    finalObservation=(ok ? PCTasksExportObservation(destination) : nil);
    if (ok && (![[finalObservation objectForKey:@"exists"] boolValue] ||
        ![[finalObservation objectForKey:@"device"] isEqual:[candidateObservation objectForKey:@"device"]] ||
        ![[finalObservation objectForKey:@"inode"] isEqual:[candidateObservation objectForKey:@"inode"]] ||
        ![[finalObservation objectForKey:@"sha"] isEqual:[candidateObservation objectForKey:@"sha"]])) {
        ok=NO; errorText=[NSString stringWithFormat:@"The visible archive at %@ could not be confirmed after installation.%@",destination,(predecessor ? [@" Predecessor: " stringByAppendingString:predecessor] : @"")];
    }
    NSDictionary *result =
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:ok], @"ok",
            ((id)finalObservation ?: [NSNull null]), @"destinationObservation",
            (destination != nil ? destination : @""), @"destination",
            (identifier != nil ? identifier : @""), @"taskIdentifier",
            (errorText != nil ? errorText : @""), @"error",
            [NSNumber numberWithBool:investigation], @"investigation",                       /* RC582 X2 */
            [NSNumber numberWithBool:(exportStatus != nil)], @"hasStatus",
            [NSNumber numberWithBool:[[exportStatus objectForKey:@"complete"] boolValue]], @"complete",
            [NSNumber numberWithBool:[[exportStatus objectForKey:@"at_rest"] boolValue]], @"at_rest",
            (ok ? [NSDate date] : (id)[NSNull null]), @"completedAt",
            nil];

    [self performSelectorOnMainThread:@selector(finishTaskLogExport:)
                           withObject:result
                        waitUntilDone:NO];
    [pool drain];
}

- (void)finishTaskLogExport:(NSDictionary *)result
{
    if (![[result objectForKey:@"ok"] boolValue]) {
        NSString *message = [result objectForKey:@"error"];
        NSRunAlertPanel(
            @"Unable to Export Task Log",
            @"%@",
            @"OK", nil, nil,
            ([message length] > 0U
                ? message
                : @"Pantheon Code could not create the selected task archive."));
        return;
    }

    [_lastExportResult release]; _lastExportResult=[result copy];
    /* 13 Dec (owner): "Exported · Incomplete · Not at rest" was cut off and read as a failed export.  Plain words on one line;
     * the full detail is in the tooltip and in EXPORT-STATUS.txt inside the export. */
    BOOL complete=[[result objectForKey:@"complete"] boolValue], rest=[[result objectForKey:@"at_rest"] boolValue];
    /* (Sol review 8) "not at rest" means Pantheon could not confirm the task had settled, not that it was open; and an
     * incomplete record is said whichever way that went.  No file is named: a Progress Report has no EXPORT-STATUS.txt. */
    NSString *message=(![[result objectForKey:@"hasStatus"] boolValue] ? @"Exported."
        : (complete && rest ? @"Exported in full."
        : (complete ? @"Exported. Pantheon could not confirm the task had settled; it may still change."
        : (rest ? @"Exported, but some records could not be confirmed."
        : @"Exported, but some records could not be confirmed and the task may still change."))));
    [_exportStatusField setStringValue:message];
    [_exportStatusField setToolTip:([[result objectForKey:@"hasStatus"] boolValue] ? [NSString stringWithFormat:@"%@ Records complete: %@. Task at rest: %@.",message,(complete?@"yes":@"no"),(rest?@"yes":@"no")] : message)];
    [_exportRevealButton setHidden:NO];
}

- (void)revealLastExport:(id)sender
{
    (void)sender; if (_lastExportResult!=nil) [self performSelectorInBackground:@selector(verifyExportForRevealInBackground:) withObject:_lastExportResult];
}

- (void)verifyExportForRevealInBackground:(NSDictionary *)result
{
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSString *destination=[result objectForKey:@"destination"];
    BOOL verified=[[result objectForKey:@"destinationObservation"] isEqual:PCTasksExportObservation(destination)];
    NSDictionary *outcome=[NSDictionary dictionaryWithObjectsAndKeys:destination,@"destination",[NSNumber numberWithBool:verified],@"verified",nil];
    [self performSelectorOnMainThread:@selector(finishExportReveal:) withObject:outcome waitUntilDone:NO];
    [pool drain];
}

- (void)finishExportReveal:(NSDictionary *)result
{
    if (![[result objectForKey:@"verified"] boolValue]) {
        NSRunAlertPanel(@"Export Changed",@"The archive at the exported path has changed or is unavailable.",@"OK",nil,nil); return;
    }
    NSString *destination=[result objectForKey:@"destination"];
    [[NSWorkspace sharedWorkspace]
        selectFile:destination
        inFileViewerRootedAtPath:[destination stringByDeletingLastPathComponent]];
}

- (void)appendLine:(NSString *)line
              font:(NSFont *)font
             color:(NSColor *)color
          toString:(NSMutableAttributedString *)output
{
    if (line == nil)
        line = @"";

    NSDictionary *attributes =
        [NSDictionary dictionaryWithObjectsAndKeys:
            (font != nil ? font : [NSFont systemFontOfSize:10.0]),
                NSFontAttributeName,
            (color != nil ? color : [NSColor controlTextColor]),
                NSForegroundColorAttributeName,
            nil];

    [output appendAttributedString:
        [[[NSAttributedString alloc]
            initWithString:
                [NSString stringWithFormat:@"%@\n", line]
                attributes:attributes]
            autorelease]];
}

- (void)showSelectedTask
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 ||
        (NSUInteger)row >= [_tasks count]) {
        return;
    }

    NSDictionary *task =
        [_tasks objectAtIndex:(NSUInteger)row];

    NSFont *body =
        [NSFont systemFontOfSize:10.0];

    NSFont *bold =
        [NSFont boldSystemFontOfSize:10.0];

    /*
     * #3F3F3F retains strong AAA contrast while visually separating
     * lifecycle/audit metadata from the task request itself.
     */
    NSColor *quiet =
        [NSColor colorWithCalibratedWhite:(63.0 / 255.0)
                                    alpha:1.0];

    NSMutableAttributedString *output =
        [[[NSMutableAttributedString alloc] init] autorelease];

    /* Owner, 16 Dec: a run row shows that run only; the investigation row (below) shows the whole journey. */
    if ([task objectForKey:@"_w16_run"]!=nil) {
        [self appendLine:(_w16Scope==2 ? @"REQUEST" : @"INVESTIGATION") font:bold color:[NSColor controlTextColor] toString:output];
        [self appendLine:([task objectForKey:@"prompt"]!=nil ? [task objectForKey:@"prompt"] : @"—") font:body color:[NSColor controlTextColor] toString:output];
        [self appendLine:@"" font:body color:nil toString:output];
        [self w16AppendLines:[[self class] w16LinesForTask:task run:[task objectForKey:@"_w16_run"]] toString:output body:body bold:bold quiet:quiet];
        [[_detailTextView textStorage] setAttributedString:output];
        [_detailTextView scrollRangeToVisible:NSMakeRange(0, 0)];
        return;
    }

    if ([[task objectForKey:@"history_unavailable"] boolValue]) {
        id reason=[task objectForKey:@"history_unavailable_reason"];
        [self appendLine:[NSString stringWithFormat:@"Task history unavailable: %@.",([reason isKindOfClass:[NSString class]] ? reason : @"the retained task could not be verified")]
                    font:body color:quiet toString:output];
    }

    [self appendLine:@"REQUEST"
                font:bold
               color:[NSColor controlTextColor]
            toString:output];

    [self appendLine:
        ([task objectForKey:@"prompt"] != nil
            ? [task objectForKey:@"prompt"]
            : @"—")
                font:body
               color:[NSColor controlTextColor]
            toString:output];

    [self appendLine:@""
                font:body
               color:nil
            toString:output];

    NSString *state =
        [task objectForKey:@"canonical_state"];

    [self appendLine:
        [NSString stringWithFormat:
            @"State: %@   •   Elapsed since started: %@",
            ([state length] > 0 ? state : @"UNRESOLVED"),
            [self displayDurationForTask:task]]
                font:bold
               color:[NSColor controlTextColor]
            toString:output];

    {
        NSDictionary *resources=([[task objectForKey:@"resources"] isKindOfClass:[NSDictionary class]] ? [task objectForKey:@"resources"] : nil);
        NSDictionary *usage=([[resources objectForKey:@"usage"] isKindOfClass:[NSDictionary class]] ? [resources objectForKey:@"usage"] : nil);
        id tokens=[usage objectForKey:@"tokens"], turns=[usage objectForKey:@"committed_turns"];
        NSString *usageText=([tokens isKindOfClass:[NSNumber class]] && [turns isKindOfClass:[NSNumber class]]
            ? [NSString stringWithFormat:@"Resource usage: at least %@ tokens; at least %@ committed turns.",tokens,turns]
            : @"Resource usage unavailable.");
        [self appendLine:usageText font:body color:quiet toString:output];
        {
            NSString *cost=[PCTasksPane w39CostTextForResources:resources];
            NSString *none=(resources==nil ? @"Cost: not available for this task."
                                           : @"Cost: unknown (no price in Preferences for the model used, or no usage reported).");
            [self appendLine:(cost!=nil ? [NSString stringWithFormat:@"Cost: %@ (from the prices in Preferences).",cost] : none) font:body color:quiet toString:output];
        }
    }

    NSString *permissionMode =
        [task objectForKey:@"permissionMode"];

    [self appendLine:
        [NSString stringWithFormat:
            @"Authority: %@",
            ([permissionMode length] > 0
                ? permissionMode
                : @"not recorded")]
                font:bold
               color:quiet
            toString:output];

    NSString *approval = [task objectForKey:@"taskApproval"];
    if ([approval length] > 0 && ![approval isEqualToString:@"NOT_REQUIRED"]) {
        [self appendLine:
            [NSString stringWithFormat:@"Task approval: %@", approval]
                    font:body
                   color:quiet
                toString:output];
    }

    NSString *identifier =
        [task objectForKey:@"taskIdentifier"];

    if ([identifier length] > 0) {
        [self appendLine:
            [NSString stringWithFormat:@"Task ID: %@", identifier]
                    font:body
                   color:quiet
                toString:output];
    }

    NSDictionary *liveProgress = [task objectForKey:@"liveProgress"];
    NSString *liveText = ([liveProgress isKindOfClass:[NSDictionary class]]
        ? [liveProgress objectForKey:@"text"] : nil);
    if ([liveText length] > 0) {
        [self appendLine:@""
                    font:body
                   color:nil
                toString:output];
        /* Rev5 closure S5 (W1-29-006): this is the snapshot the task journal held when it was last written (live heartbeats are
         * deliberately not persisted), so it is labelled as recorded, with its time, never as live. */
        id stamp = [liveProgress objectForKey:@"timestamp"];
        NSString *when = ([stamp respondsToSelector:@selector(doubleValue)]
            ? [self displayTimeForDate:[NSDate dateWithTimeIntervalSinceReferenceDate:[stamp doubleValue]]] : nil);
        [self appendLine:([when length] > 0
                ? [NSString stringWithFormat:@"LAST RECORDED ACTIVITY (as of %@; the Agent pane shows live progress)", when]
                : @"LAST RECORDED ACTIVITY (the Agent pane shows live progress)")
                    font:bold
                   color:[NSColor controlTextColor]
                toString:output];
        [self appendLine:liveText
                    font:body
                   color:quiet
                toString:output];
    }

    [self appendLine:@""
                font:body
               color:nil
            toString:output];

    if ([task objectForKey:@"lineageIdentifier"]!=nil) {
        [self w16AppendLines:[[self class] w16LinesForTask:task run:nil] toString:output body:body bold:bold quiet:quiet];
        [self appendLine:@"" font:body color:nil toString:output];
    }

    [self appendLine:@"ACTIVITY"
                font:bold
               color:[NSColor controlTextColor]
            toString:output];

    NSMutableArray *events =
        [NSMutableArray array];

    NSArray *stateHistory =
        [task objectForKey:@"stateHistory"];

    NSEnumerator *stateEnumerator =
        [(stateHistory != nil ? stateHistory : [NSArray array])
            objectEnumerator];

    NSDictionary *entry = nil;

    while ((entry = [stateEnumerator nextObject]) != nil) {
        NSMutableDictionary *event =
            [NSMutableDictionary dictionaryWithDictionary:entry];

        [event setObject:@"state" forKey:@"kind"];
        [events addObject:event];
    }

    NSArray *activityHistory =
        [task objectForKey:@"activityHistory"];

    NSEnumerator *activityEnumerator =
        [(activityHistory != nil
            ? activityHistory
            : [NSArray array]) objectEnumerator];

    while ((entry = [activityEnumerator nextObject]) != nil) {
        NSMutableDictionary *event =
            [NSMutableDictionary dictionaryWithDictionary:entry];

        [event setObject:@"activity" forKey:@"kind"];
        [events addObject:event];
    }

    [events sortUsingFunction:PCTaskEventCompare
                      context:NULL];

    if ([events count] == 0) {
        [self appendLine:
            @"No detailed activity was retained for this task."
                    font:body
                   color:quiet
                toString:output];
    }
    else {
        NSEnumerator *eventEnumerator =
            [events objectEnumerator];

        NSDictionary *event = nil;

        while ((event = [eventEnumerator nextObject]) != nil) {
            NSString *kind = [event objectForKey:@"kind"];

            if ([kind isEqualToString:@"state"]) {
                NSString *eventState =
                    [event objectForKey:@"state"];
                id stamp=[event objectForKey:@"timestamp"];
                NSString *when=([stamp isKindOfClass:[NSNumber class]]
                    ? [NSString stringWithFormat:@"%@ %@ — ",[self displayDateForDate:[NSDate dateWithTimeIntervalSince1970:[stamp doubleValue]]],
                                                              [self displayTimeForDate:[NSDate dateWithTimeIntervalSince1970:[stamp doubleValue]]]] : @"");
                /* Owner, 15 Dec: each start and stop with its time, so the runs can be read off. */
                NSString *said=([eventState isEqual:@"RUNNING"] ? @"Started running"
                    : [@"Stopped: " stringByAppendingString:[[self class] w15StoppedText:eventState]]);

                [self appendLine:
                    [NSString stringWithFormat:
                        @"• %@%@", when, said]
                            font:([eventState isEqual:@"RUNNING"] ? bold : body)
                           color:quiet
                        toString:output];
            }
            else {
                NSString *activity =
                    [event objectForKey:@"activity"];

                [self appendLine:
                    [NSString stringWithFormat:
                        @"› %@", activity]
                            font:body
                           color:quiet
                        toString:output];
            }
        }
    }

    [[_detailTextView textStorage]
        setAttributedString:output];

    [_detailTextView scrollRangeToVisible:
        NSMakeRange(0, 0)];
}

- (void)w16AppendLines:(NSArray *)lines toString:(NSMutableAttributedString *)output body:(NSFont *)body bold:(NSFont *)bold quiet:(NSColor *)quiet
{
    for (NSArray *line in lines) {
        NSString *style=[line objectAtIndex:0U];
        if ([style isEqual:@"blank"]) [self appendLine:@"" font:body color:nil toString:output];
        else if ([style isEqual:@"bold"]) [self appendLine:[line objectAtIndex:1U] font:bold color:[NSColor controlTextColor] toString:output];
        else [self appendLine:[line objectAtIndex:1U] font:body color:([style isEqual:@"quiet"] ? quiet : [NSColor controlTextColor]) toString:output];
    }
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_tableView release];
    [_lastExportResult release]; [_exportStatusField release]; [_exportRevealButton release];
    [_exportButton release];
    [_selectTaskButton release];
    [_detailTextView release];
    [_rootTasks release]; [_collapsedLineages release];
    [_tasks release];
    [_workspaceRoot release];
    [_historyStore release];

    [super dealloc];
}

@end
