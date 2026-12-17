#import "PCChangeLedger.h"
#import "../Stage16/PCIdentityBridge.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#include "../Workspace/PCTextStreamCore.h"
#import "../Stage16/PCLineageOwner.h"
#include "../Stage16/PCLineageCore.h"
#include "../Stage16/PCMutationJournal.h"
#include "../Conductor/PCConductorBinding.h"
@interface NSObject (PCLedgerBirthOwner)
- (PCLineageOwner *)lineageOwner;
- (NSString *)boundLedgerTaskState:(pc_s12_state *)state;
@end
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>
#include "PCDurableFile.h"   /* IR1 R-04: composes pc_ln_durable_sync; no second durability policy */

static NSData *PCLedgerReadBoundRegularFileLimited(NSString *path, NSUInteger maximumBytes)
{
    struct stat before, opened, after, named;
    int descriptor;
    NSMutableData *data;
    unsigned long long targetBytes, totalRead = 0ULL;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax ||
        (maximumBytes>0U && (unsigned long long)opened.st_size>(unsigned long long)maximumBytes)) {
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
        opened.st_size != after.st_size || totalRead != targetBytes ||
        (maximumBytes>0U && (opened.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
         opened.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
         lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
         named.st_dev!=after.st_dev || named.st_ino!=after.st_ino || named.st_size!=after.st_size ||
         named.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || named.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
         named.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || named.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec))) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSData dataWithData:data];
}

static NSData *PCLedgerReadBoundRegularFile(NSString *path)
{
    return PCLedgerReadBoundRegularFileLimited(path,0U);
}

static id PCLedgerReadBoundPropertyList(NSString *path)
{
    NSData *data = PCLedgerReadBoundRegularFile(path);
    if (data == nil) return nil;
    return [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
}

static NSDictionary *PCLedgerReadBoundDictionaryPropertyList(NSString *path)
{
    id propertyList = PCLedgerReadBoundPropertyList(path);
    return ([propertyList isKindOfClass:[NSDictionary class]] ? propertyList : nil);
}

static NSArray *PCLedgerReadBoundArrayPropertyList(NSString *path)
{
    id propertyList = PCLedgerReadBoundPropertyList(path);
    return ([propertyList isKindOfClass:[NSArray class]] ? propertyList : nil);
}

static NSString *PCChangeLedgerErrorDomain = @"PantheonCode.ChangeLedger";

static NSError *PCLedgerError(NSInteger code, NSString *message)
{
    return [NSError errorWithDomain:PCChangeLedgerErrorDomain
                               code:code
                           userInfo:[NSDictionary dictionaryWithObject:
                               (message != nil ? message : @"Change ledger error.")
                                                                  forKey:NSLocalizedDescriptionKey]];
}

static NSError *PCLedgerDivergenceError(NSInteger code,
                                         NSString *message,
                                         BOOL workspaceMutated,
                                         BOOL rebuildRequired)
{
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        (message != nil ? message : @"Change Ledger partial commit requires reconciliation."),
            NSLocalizedDescriptionKey,
        [NSNumber numberWithBool:workspaceMutated], @"workspace_mutated",
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        [NSNumber numberWithBool:rebuildRequired], @"rebuild_required",
        (rebuildRequired
            ? @"PARTIAL_COMMIT_REBUILD_REQUIRED"
            : @"PARTIAL_COMMIT_RECONCILIATION_REQUIRED"),
            @"change_ledger_truth_state",
        nil];

    return [NSError errorWithDomain:PCChangeLedgerErrorDomain
                               code:code
                           userInfo:info];
}

static NSError *PCLedgerPartialCommitError(NSInteger code,
                                            NSString *message,
                                            BOOL workspaceMutated)
{
    return PCLedgerDivergenceError(code, message, workspaceMutated, YES);
}

/* A visible removal is settled only after its source parent is synced. */
static BOOL PCLedgerRemoveAndConfirm(NSString *path, NSError **error, BOOL *didRemove)
{
    struct stat st; BOOL removed=NO;
    if (didRemove!=NULL) *didRemove=NO;
    if (lstat([path fileSystemRepresentation],&st)==0) {
        if (!S_ISREG(st.st_mode) || unlink([path fileSystemRepresentation])!=0) goto unavailable;
        removed=YES; pc_mj_note(PC_MJ_WRITE,[path fileSystemRepresentation]); if (didRemove!=NULL) *didRemove=YES;
    } else if (errno!=ENOENT) goto unavailable;
    if (pc_df_confirm_parent_directory([path fileSystemRepresentation])!=0 ||
        lstat([path fileSystemRepresentation],&st)==0 || errno!=ENOENT) goto unavailable;
    return YES;
unavailable:
    if (error!=NULL) *error=PCLedgerDivergenceError(128,@"The file's removal or parent durability could not be confirmed; the revert intent and rollback copy were retained.",removed,removed);
    return NO;
}

/* Rev5 closure S5 (W1-18-002): a revert intent's commit point is the active-edit journal write.  Both journals must be readable
 * arrays and differ for the intent to count as committed; anything else leaves the existing recovery rules in charge.
 * W4LIN-02 / I-03: a journal that merely DIFFERS from the original is not proof (a failed in-process rollback can leave a
 * journal that was neither the original nor the commit's).  When the intent recorded the journal its commit point writes
 * (expectedActiveEdits), the current journal must EQUAL it.  An intent that recorded none keeps the W1-18-002 rule. */
static BOOL PCLedgerIntentPassedCommitPoint(id recordedJournal, id expectedJournal, NSArray *currentJournal)
{
    if (![recordedJournal isKindOfClass:[NSArray class]] || ![currentJournal isKindOfClass:[NSArray class]]) return NO;
    if ([(NSArray *)recordedJournal isEqual:currentJournal]) return NO;
    if ([expectedJournal isKindOfClass:[NSArray class]]) return [(NSArray *)expectedJournal isEqual:currentJournal];
    return YES;
}

/* the journal that remains when `removed` leave `journal` (order kept) */
static NSArray *PCLedgerJournalWithoutIdentifiers(NSArray *journal, NSArray *removed)
{
    NSMutableArray *remaining = [NSMutableArray array];
    NSEnumerator *enumerator = [journal objectEnumerator];
    id identifier = nil;
    while ((identifier = [enumerator nextObject]) != nil)
        if (![removed containsObject:identifier]) [remaining addObject:identifier];
    return remaining;
}

/* Rev5 closure S5 (W1-18-001): did a failed restore leave new bytes in the workspace (the durable writer's -2)? */
static BOOL PCLedgerErrorMutatedWorkspace(NSError *error)
{
    return [[[error userInfo] objectForKey:@"workspace_mutated"] boolValue];
}

/* Rev5 closure S5 (W1-18-001): once the pre-operation workspace HAS been restored, a "restored but not durable" source error no
 * longer describes the workspace; the caller learns that the revert did not happen. */
static NSError *PCLedgerErrorAfterRollback(NSError *sourceError)
{
    if (PCLedgerErrorMutatedWorkspace(sourceError))
        return PCLedgerError(11, @"The revert's restored file could not be made durable, so the revert was rolled back: the workspace is as it was before the revert and the edit remains active.");
    return sourceError;
}

/* G5C16 F37-06 (amend-provenance §10, §8 finding 27): ledger error 126 EDIT_WITHDRAWAL_ANNOTATION_NOT_DURABLE.  The
 * active-edit journal (the authority) has already withdrawn the edit; only its informational metadata annotation
 * (reverted/abandoned) failed to become durable.  authority_committed=YES: the change-error table maps it to
 * PATCH_PARTIAL_COMMIT / REVERT_PARTIAL_COMMIT (HOST, 2, DECLARED with the withdrawn edit ids). */
static NSError *PCLedgerWithdrawalAnnotationError(NSString *editIdentifier, NSArray *withdrawnIdentifiers, NSString *journalPath)
{
    NSMutableArray *mutationRecords=[NSMutableArray arrayWithArray:(withdrawnIdentifiers?:[NSArray array])];
    if (journalPath!=nil && ![mutationRecords containsObject:journalPath]) [mutationRecords addObject:journalPath];
    NSDictionary *info = [NSDictionary dictionaryWithObjectsAndKeys:
        @"The edit was withdrawn from the active-edit journal, but its metadata annotation (reverted/abandoned) could not be made durable. Reconciliation is required before the task's change history is presented.",
            NSLocalizedDescriptionKey,
        [NSNumber numberWithBool:YES], @"authority_committed",
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        [NSNumber numberWithBool:NO], @"workspace_mutated",
        [NSNumber numberWithBool:NO], @"rebuild_required",
        @"EDIT_WITHDRAWAL_ANNOTATION_NOT_DURABLE", @"change_ledger_truth_state",
        (editIdentifier != nil ? editIdentifier : @""), @"edit_identifier",
        mutationRecords, @"mutation_records",
        (withdrawnIdentifiers != nil ? withdrawnIdentifiers : [NSArray array]), @"withdrawn",
        nil];
    return [NSError errorWithDomain:PCChangeLedgerErrorDomain code:126 userInfo:info];
}

/* Preserve only effects positively confirmed earlier in this invocation. */
static NSError *PCLedgerErrorWithEffects(NSError *error, NSArray *landed, NSArray *withdrawn, NSArray *records)
{
    if (error==nil) return nil;
    NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[error userInfo]];
    NSMutableArray *all=[NSMutableArray array]; id existing=[info objectForKey:@"mutation_records"];
    if ([existing isKindOfClass:[NSArray class]]) [all addObjectsFromArray:existing];
    for (id value in records) if (![all containsObject:value]) [all addObject:value];
    [info setObject:all forKey:@"mutation_records"];
    NSString *message=[info objectForKey:NSLocalizedDescriptionKey];
    if ([all count]>0U && [message isKindOfClass:[NSString class]] && [message rangeOfString:@"Confirmed retained records in this call:"].location==NSNotFound) {
        NSMutableArray *shown=[NSMutableArray array];
        for (id value in all) {
            if ([shown count]>=8U) break;
            if (![value isKindOfClass:[NSString class]]) continue;
            NSUInteger end=[value length]; if (end>256U) end=[value rangeOfComposedCharacterSequenceAtIndex:256U].location;
            [shown addObject:(end<[value length] ? [[value substringToIndex:end] stringByAppendingString:@"..."] : value)];
        }
        [info setObject:[message stringByAppendingFormat:@" Confirmed retained records in this call: %@%@",[shown componentsJoinedByString:@", "],([all count]>[shown count] ? @" (additional records are in the error facts)." : @".")] forKey:NSLocalizedDescriptionKey];
    }
    for (NSString *key in [NSArray arrayWithObjects:@"landed",@"withdrawn",nil]) {
        id prior=[info objectForKey:key]; NSMutableArray *combined=[NSMutableArray array];
        if ([prior isKindOfClass:[NSArray class]]) [combined addObjectsFromArray:prior];
        for (id value in ([key isEqual:@"landed"] ? landed : withdrawn)) if (![combined containsObject:value]) [combined addObject:value];
        [info setObject:combined forKey:key];
    }
    return [NSError errorWithDomain:[error domain] code:[error code] userInfo:info];
}

static NSString *PCLedgerSHA256ForData(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;

    if (data == nil)
        return nil;

    CC_SHA256([data bytes], (CC_LONG)[data length], digest);

    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);

    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

/* Presentation admission only; mutation/recovery retain their own stricter readers. */
static BOOL PCLedgerPresentationFields(NSDictionary *row, NSArray *strings, NSArray *dates, NSArray *numbers)
{
    if (![row isKindOfClass:[NSDictionary class]]) return NO;
    for (NSString *key in strings) { id value=[row objectForKey:key]; if (value!=nil && ![value isKindOfClass:[NSString class]]) return NO; }
    for (NSString *key in dates) { id value=[row objectForKey:key]; if (value!=nil && ![value isKindOfClass:[NSDate class]]) return NO; }
    for (NSString *key in numbers) { id value=[row objectForKey:key]; if (value!=nil && ![value isKindOfClass:[NSNumber class]]) return NO; }
    return YES;
}

/* The audit is a non-authority display of already retained summaries. */
static NSDictionary *PCLedgerPresentationOperation(id raw)
{
    NSMutableDictionary *row;
    id paths, date;
    if (!PCLedgerPresentationFields(raw,[NSArray arrayWithObjects:@"type",@"operationIdentifier",@"checkpointIdentifier",@"buildIdentifier",nil],
        [NSArray arrayWithObject:@"createdAt"],[NSArray array])) return nil;
    paths=[raw objectForKey:@"affectedPaths"]; date=[raw objectForKey:@"createdAt"];
    if (paths!=nil && ![paths isKindOfClass:[NSArray class]]) return nil;
    for (id path in paths) if (![path isKindOfClass:[NSString class]]) return nil;
    row=[NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"type",@"operationIdentifier",@"checkpointIdentifier",@"buildIdentifier",@"affectedPaths",nil])
        if ([raw objectForKey:key]!=nil) [row setObject:[raw objectForKey:key] forKey:key];
    if (date!=nil) [row setObject:[date description] forKey:@"createdAt"];
    [row setObject:@"RETAINED_SUMMARY" forKey:@"completionQualification"];
    return row;
}

static BOOL PCLedgerPresentationEdit(NSDictionary *row, NSString *identifier)
{
    return ([[row objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] && [[row objectForKey:@"editIdentifier"] isEqual:identifier] &&
        PCLedgerPresentationFields(row,[NSArray arrayWithObjects:@"editIdentifier",@"relativePath",@"originalSHA256",@"resultSHA256",@"diff",nil],
            [NSArray arrayWithObjects:@"retainedAt",@"completedAt",@"revertedAt",nil],
            [NSArray arrayWithObjects:@"reverted",@"abandoned",@"fileExisted",@"diffTruncated",@"metadataUnreadable",nil]));
}

static BOOL PCLedgerPresentationCheckpoint(NSDictionary *row, NSString *identifier)
{
    id edits=[row objectForKey:@"editIdentifiers"], files=[row objectForKey:@"files"];
    if (![[row objectForKey:@"checkpointIdentifier"] isKindOfClass:[NSString class]] || ![[row objectForKey:@"checkpointIdentifier"] isEqual:identifier] ||
        !PCLedgerPresentationFields(row,[NSArray arrayWithObjects:@"checkpointIdentifier",@"taskIdentifier",@"reason",@"buildIdentifier",nil],
            [NSArray arrayWithObject:@"createdAt"],[NSArray arrayWithObjects:@"fileCount",@"editCount",@"retentionAvailable",@"atCurrentState",@"restorable",@"metadataUnreadable",nil]) ||
        (edits!=nil && ![edits isKindOfClass:[NSArray class]]) || (files!=nil && ![files isKindOfClass:[NSArray class]])) return NO;
    for (id value in edits) if (![value isKindOfClass:[NSString class]]) return NO;
    for (id file in files) if (![file isKindOfClass:[NSDictionary class]] ||
        ![[file objectForKey:@"relativePath"] isKindOfClass:[NSString class]] || ![[file objectForKey:@"sha256"] isKindOfClass:[NSString class]] ||
        !PCLedgerPresentationFields(file,[NSArray arrayWithObjects:@"relativePath",@"sha256",nil],[NSArray array],[NSArray array])) return NO;
    return YES;
}

static NSInteger PCLedgerCompareEditMetadata(id left, id right, void *context)
{
    NSDate *leftDate = [left objectForKey:@"completedAt"];
    NSDate *rightDate = [right objectForKey:@"completedAt"];

    if (leftDate == nil)
        leftDate = [left objectForKey:@"retainedAt"];
    if (rightDate == nil)
        rightDate = [right objectForKey:@"retainedAt"];

    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedAscending;
    if (rightDate == nil) return NSOrderedDescending;
    return [leftDate compare:rightDate];
}

static NSInteger PCLedgerCompareCheckpointMetadata(id left,
                                                    id right,
                                                    void *context)
{
    NSDate *leftDate = [left objectForKey:@"createdAt"];
    NSDate *rightDate = [right objectForKey:@"createdAt"];

    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedAscending;
    if (rightDate == nil) return NSOrderedDescending;
    return [leftDate compare:rightDate];
}

static NSInteger PCLedgerCompareTaskHistory(id left,
                                             id right,
                                             void *context)
{
    NSDictionary *leftManifest = [left objectForKey:@"manifest"];
    NSDictionary *rightManifest = [right objectForKey:@"manifest"];

    NSDate *leftDate = [leftManifest objectForKey:@"created"];
    NSDate *rightDate = [rightManifest objectForKey:@"created"];

    if (leftDate == nil)
        leftDate = [leftManifest objectForKey:@"startedAt"];
    if (rightDate == nil)
        rightDate = [rightManifest objectForKey:@"startedAt"];

    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedAscending;
    if (rightDate == nil) return NSOrderedDescending;
    return [leftDate compare:rightDate];
}


/* R2R authority helpers. Persisted identity/path values are authority,
 * not hints. The Change Ledger carries no execution-lifecycle state.
 * Keep the predicates deliberately small and Leopard-compatible. */
static BOOL PCLedgerSafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *identifier = (NSString *)value;
    if ([identifier length] == 0 || [identifier length] > 200U) return NO;
    if ([identifier isEqualToString:@"."] || [identifier isEqualToString:@".."]) return NO;
    if (![[identifier lastPathComponent] isEqualToString:identifier]) return NO;
    if ([identifier rangeOfString:@"/"].location != NSNotFound) return NO;
    return YES;
}

/* Presentation activity comes from the journal, independently of optional edit annotations. */
static NSArray *PCLedgerPresentationJournal(NSString *taskPath, NSArray *expected)
{
    NSArray *rows=PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"]);
    NSMutableSet *seen=[NSMutableSet set];
    if (rows==nil || (expected!=nil && ![rows isEqual:expected])) return nil;
    for (id identifier in rows) { if (!PCLedgerSafeIdentifier(identifier) || [seen containsObject:identifier]) return nil; [seen addObject:identifier]; }
    return rows;
}

/* G5C16 B-17: exported (PCChangeLedger.h) so the executor's revert_file precheck applies this exact predicate, not a copy. */
BOOL PCLedgerRelativePathLexicallySafe(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *relative = (NSString *)value;
    if ([relative length] == 0 || [relative hasPrefix:@"/"]) return NO;
    NSArray *components = [relative pathComponents];
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@"."] ||
            [component isEqualToString:@".."] ||
            [component length] == 0)
            return NO;
    }
    return YES;
}

/* G5C16 B-18: the one symlink-resolving workspace containment test (exported, PCChangeLedger.h).  The ledger's own
 * -canonicalWorkspacePathForRelativePath:error: and the executor's caller-supplied revert_file precheck both use it. */
NSString *PCLedgerResolvedWorkspacePath(NSString *workspaceRoot, NSString *relativePath)
{
    char rootBytes[PATH_MAX], resolvedBytes[PATH_MAX];
    NSString *root, *probe, *candidate, *prefix;
    NSMutableArray *missing=[NSMutableArray array];
    struct stat st;
    if (![workspaceRoot isKindOfClass:[NSString class]] || ![workspaceRoot isAbsolutePath] ||
        !PCLedgerRelativePathLexicallySafe(relativePath) || [workspaceRoot fileSystemRepresentation]==NULL ||
        realpath([workspaceRoot fileSystemRepresentation],rootBytes)==NULL) return nil;
    root=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:rootBytes length:strlen(rootBytes)];
    if (![root isKindOfClass:[NSString class]]) return nil;
    probe=[root stringByAppendingPathComponent:relativePath];
    /* Resolve the nearest existing ancestor, so a missing final path cannot
     * hide a symlink that escapes the workspace. A dangling link is unknown. */
    while (lstat([probe fileSystemRepresentation],&st)!=0) {
        if (errno!=ENOENT || [probe isEqualToString:root] || [probe isEqualToString:@"/"]) return nil;
        [missing insertObject:[probe lastPathComponent] atIndex:0U];
        probe=[probe stringByDeletingLastPathComponent];
    }
    if (realpath([probe fileSystemRepresentation],resolvedBytes)==NULL) return nil;
    candidate=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolvedBytes length:strlen(resolvedBytes)];
    for (NSString *component in missing) candidate=[candidate stringByAppendingPathComponent:component];
    prefix=([root isEqualToString:@"/"] ? @"/" : [root stringByAppendingString:@"/"]);
    return ([candidate hasPrefix:prefix] ? candidate : nil);
}

BOOL PCLedgerRelativePathResolvesInsideWorkspace(NSString *workspaceRoot, NSString *relativePath)
{
    return PCLedgerResolvedWorkspacePath(workspaceRoot, relativePath) != nil;
}

/* RETAINED_STATE_IDENTITY.
 * File state as a comparable token: the SHA-256 of a bound regular file,
 * @"ABSENT" when nothing exists at the path, or nil when the state cannot be
 * established (unreadable, non-regular, raced).  nil is never equal to any
 * expected state, so an unknown state always fails closed. */
static NSString *const PCLedgerAbsentFileState = @"ABSENT";

static NSString *PCLedgerFileStateToken(NSString *path)
{
    struct stat st;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &st) != 0)
        return (errno == ENOENT ? PCLedgerAbsentFileState : nil);
    if (!S_ISREG(st.st_mode)) return nil;
    return PCLedgerSHA256ForData(PCLedgerReadBoundRegularFile(path));
}

static BOOL PCLedgerStateTokenMatches(NSString *token, NSString *expected)
{
    if (![token isKindOfClass:[NSString class]] || ![expected isKindOfClass:[NSString class]] || [expected length]==0U) return NO;
    if ([token caseInsensitiveCompare:PCLedgerAbsentFileState]==NSOrderedSame ||
        [expected caseInsensitiveCompare:PCLedgerAbsentFileState]==NSOrderedSame)
        return [token isEqual:PCLedgerAbsentFileState] && [expected isEqual:PCLedgerAbsentFileState];
    return [token caseInsensitiveCompare:expected]==NSOrderedSame;
}

/* Confirm an already-published regular file without declaring a new write. */
static BOOL PCLedgerConfirmExistingFile(NSString *path)
{
    struct stat before,opened,after,named; int fd;
    if (lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return NO;
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return NO;
    BOOL ok=(fstat(fd,&opened)==0 && S_ISREG(opened.st_mode) && before.st_dev==opened.st_dev && before.st_ino==opened.st_ino && before.st_size==opened.st_size);
    pc_mj_labelled_enter(); if (ok && pc_ln_durable_sync(fd)!=0) ok=NO; pc_mj_labelled_leave();
    if (ok && (fstat(fd,&after)!=0 || lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size ||
        after.st_dev!=named.st_dev || after.st_ino!=named.st_ino || after.st_size!=named.st_size)) ok=NO;
    if (close(fd)!=0) ok=NO;
    return ok;
}

/* Transient witness: bind the admitted bytes to the named regular file generation. */
static BOOL PCLedgerSameStat(const struct stat *a, const struct stat *b)
{
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
        a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec &&
        a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}
/* A staged candidate is measured without loading the retained file into memory. */
static NSString *PCLedgerBoundFileDigest(NSString *path, struct stat *witness)
{
    struct stat before,opened,after,named; unsigned char buffer[16384],digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx; unsigned long long total=0; int fd; ssize_t n;
    if (lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return nil;
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return nil;
    if (fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || opened.st_size<0 || !PCLedgerSameStat(&before,&opened)) { close(fd); return nil; }
    CC_SHA256_Init(&ctx);
    while (total<(unsigned long long)opened.st_size) {
        size_t wanted=sizeof(buffer); unsigned long long left=(unsigned long long)opened.st_size-total;
        if (left<wanted) wanted=(size_t)left;
        n=read(fd,buffer,wanted);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { close(fd); return nil; }
        CC_SHA256_Update(&ctx,buffer,(CC_LONG)n); total+=(unsigned long long)n;
    }
    BOOL ok=(fstat(fd,&after)==0 && lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(named.st_mode) &&
        PCLedgerSameStat(&opened,&after) && PCLedgerSameStat(&after,&named));
    if (close(fd)!=0) ok=NO;
    if (!ok) return nil;
    CC_SHA256_Final(digest,&ctx);
    NSMutableString *hex=[NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH*2U];
    unsigned int i; for(i=0;i<CC_SHA256_DIGEST_LENGTH;i++) [hex appendFormat:@"%02x",digest[i]];
    if (witness!=NULL) *witness=named;
    return hex;
}

static BOOL PCLedgerSnapshotParent(NSString *taskPath, NSString *parent, BOOL create, NSError **error)
{
    NSString *prefix=[taskPath stringByAppendingString:@"/"]; struct stat root;
    if (![parent hasPrefix:prefix] || lstat([taskPath fileSystemRepresentation],&root)!=0 || !S_ISDIR(root.st_mode)) goto unavailable;
    NSString *cursor=taskPath;
    for (NSString *component in [[parent substringFromIndex:[prefix length]] pathComponents]) {
        struct stat st; cursor=[cursor stringByAppendingPathComponent:component];
        if (lstat([cursor fileSystemRepresentation],&st)!=0) {
            if (errno!=ENOENT) goto unavailable;
            if (!create) return YES;
            if (![[NSFileManager defaultManager] createDirectoryAtPath:cursor withIntermediateDirectories:NO attributes:nil error:error] || lstat([cursor fileSystemRepresentation],&st)!=0) goto unavailable;
        }
        if (!S_ISDIR(st.st_mode)) goto unavailable;
    }
    return YES;
unavailable:
    if(error && *error==nil) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: the task-start directory is unavailable or aliased.");
    return NO;
}

static NSDictionary *PCLedgerGeneration(NSString *path)
{
    struct stat before,after;
    if (![path isKindOfClass:[NSString class]]) return nil;
    if (lstat([path fileSystemRepresentation],&before)!=0)
        return (errno==ENOENT ? [NSDictionary dictionaryWithObject:PCLedgerAbsentFileState forKey:@"state"] : nil);
    if (!S_ISREG(before.st_mode)) return nil;
    NSString *state=PCLedgerFileStateToken(path);
    if (state==nil || [state isEqual:PCLedgerAbsentFileState] || lstat([path fileSystemRepresentation],&after)!=0 || !S_ISREG(after.st_mode) || !PCLedgerSameStat(&before,&after)) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:state,@"state",[NSData dataWithBytes:&before length:sizeof(before)],@"stat",nil];
}
static BOOL PCLedgerGenerationMatches(NSString *path, NSDictionary *expected)
{
    NSDictionary *current=PCLedgerGeneration(path); NSData *a=[expected objectForKey:@"stat"], *b=[current objectForKey:@"stat"];
    if (current==nil || !PCLedgerStateTokenMatches([current objectForKey:@"state"],[expected objectForKey:@"state"])) return NO;
    if (a==nil || b==nil) return a==nil && b==nil;
    if ([a length]!=sizeof(struct stat) || [b length]!=sizeof(struct stat)) return NO;
    struct stat sa,sb; memcpy(&sa,[a bytes],sizeof(sa)); memcpy(&sb,[b bytes],sizeof(sb));
    return PCLedgerSameStat(&sa,&sb);
}

/* Existing preState is authority; old suffix markers are only accepted when unambiguous. */
static BOOL PCLedgerRollbackEntryMatches(NSDictionary *entry, NSArray *entries, NSString *root)
{
    NSString *relative=[entry objectForKey:@"relativePath"], *state=[entry objectForKey:@"preState"];
    if (!PCLedgerRelativePathLexicallySafe(relative) || ![state isKindOfClass:[NSString class]] || [state length]==0U) return NO;
    NSString *copy=[root stringByAppendingPathComponent:relative], *copyState=PCLedgerFileStateToken(copy);
    NSString *markerRelative=[relative stringByAppendingString:@".pantheon-code-missing-file"];
    NSString *marker=[root stringByAppendingPathComponent:markerRelative], *markerState=PCLedgerFileStateToken(marker);
    if (!PCLedgerStateTokenMatches(copyState,state) || markerState==nil) return NO;
    if ([markerState isEqual:PCLedgerAbsentFileState]) return YES;
    NSDictionary *owner=nil;
    for (id other in entries) if ([other isKindOfClass:[NSDictionary class]] && [[other objectForKey:@"relativePath"] isEqual:markerRelative]) {
        if (owner!=nil) return NO; owner=other;
    }
    if (owner!=nil) {
        NSString *ownerState=[owner objectForKey:@"preState"];
        return ![ownerState isEqual:PCLedgerAbsentFileState] && PCLedgerStateTokenMatches(markerState,ownerState);
    }
    return [state isEqual:PCLedgerAbsentFileState] &&
        [PCLedgerReadBoundRegularFile(marker) isEqualToData:[@"missing" dataUsingEncoding:NSUTF8StringEncoding]];
}

/* Verify the complete retained original before any restore or inference. */
static NSString *PCLedgerOriginalStateForEdit(NSDictionary *metadata, NSString *editPath)
{
    id existed=[metadata objectForKey:@"fileExisted"], original=[metadata objectForKey:@"originalSHA256"];
    if (editPath==nil || (existed!=nil && (![existed isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)existed)!=CFBooleanGetTypeID())) ||
        (original!=nil && ![original isKindOfClass:[NSString class]])) return nil;
    NSString *marker=[editPath stringByAppendingPathComponent:@"created.marker"];
    NSString *before=[editPath stringByAppendingPathComponent:@"before.data"];
    NSString *markerState=PCLedgerFileStateToken(marker), *beforeState=PCLedgerFileStateToken(before);
    if (markerState==nil || beforeState==nil) return nil;
    if (![markerState isEqual:PCLedgerAbsentFileState]) {
        if (![existed isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)existed)!=CFBooleanGetTypeID() || [existed boolValue] ||
            ![beforeState isEqual:PCLedgerAbsentFileState] || [original length]>0U ||
            ![PCLedgerReadBoundRegularFile(marker) isEqualToData:[@"created" dataUsingEncoding:NSUTF8StringEncoding]]) return nil;
        return PCLedgerAbsentFileState;
    }
    if ((existed!=nil && ![existed boolValue]) || [beforeState isEqual:PCLedgerAbsentFileState] ||
        ![original isKindOfClass:[NSString class]] || [original length]==0U ||
        !PCLedgerStateTokenMatches(beforeState,original)) return nil;
    return beforeState;
}

/* REVERT_OPERATION_RECOVERY.
 * A revert-operation intent is owned by the process that wrote it.  Intents
 * owned by this process are in-flight (another ledger instance may be mid
 * operation) and are never recovered here; intents from any other process
 * incarnation belong to an operation that was interrupted by process death. */
static NSString *PCLedgerProcessIncarnationToken(void)
{
    static NSString *token = nil;
    @synchronized([NSProcessInfo class]) {
        if (token == nil)
            token = [[[NSProcessInfo processInfo] globallyUniqueString] copy];
    }
    return token;
}

static BOOL PCLedgerIntentOwnedByThisProcess(NSDictionary *intent)
{
    id pidValue = [intent objectForKey:@"ownerProcessIdentifier"];
    id incarnation = [intent objectForKey:@"ownerProcessIncarnation"];
    return ([pidValue isKindOfClass:[NSNumber class]] && [pidValue intValue] == (int)getpid() &&
            [incarnation isKindOfClass:[NSString class]] &&
            [incarnation isEqualToString:PCLedgerProcessIncarnationToken()]);
}

@interface PCChangeLedger (Private)
- (NSString *)taskBeforeRoot;
- (NSString *)editsRoot;
- (NSString *)checkpointsRoot;
- (NSString *)checkpointPathForIdentifier:(NSString *)identifier;
- (NSString *)editPathForIdentifier:(NSString *)identifier;
- (BOOL)writeActiveEditManifest:(NSError **)error;
- (BOOL)revalidateCurrentTaskAuthority:(NSError **)error;
- (NSArray *)validatedActiveEditIdentifiersForTaskPath:(NSString *)taskPath
                                             expected:(NSArray *)expected
                                                error:(NSError **)error;
- (NSString *)canonicalWorkspacePathForRelativePath:(NSString *)relativePath
                                               error:(NSError **)error;
- (BOOL)retainWorkspaceStateForRelativePaths:(NSArray *)relativePaths
                                      atRoot:(NSString *)root
                                 generations:(NSDictionary *)generations
                                       error:(NSError **)error;
- (BOOL)restoreWorkspaceStateForRelativePaths:(NSArray *)relativePaths
                                      fromRoot:(NSString *)root
                                  generations:(NSDictionary *)generations
                                     admitted:(NSDictionary *)admitted
                              mutationRecords:(NSMutableArray *)effects
                                         error:(NSError **)error;
- (NSString *)workspaceTasksRoot;
- (BOOL)confirmCheckpoint:(NSDictionary *)metadata atPath:(NSString *)checkpointPath taskIdentifier:(NSString *)taskID;
- (BOOL)taskPathIsIncompleteBirth:(NSString *)taskPath identifier:(NSString *)identifier journalPresent:(BOOL)journalPresent;
- (BOOL)restoreSnapshotData:(NSData *)data
                     toPath:(NSString *)path
                      error:(NSError **)error;
- (BOOL)restoreSnapshotData:(NSData *)data toPath:(NSString *)path generation:(NSDictionary *)generation error:(NSError **)error;
- (NSString *)sha256ForFileAtPath:(NSString *)path;
- (NSDictionary *)metadataForEditIdentifier:(NSString *)identifier;
- (NSDictionary *)latestActiveEditMetadataForRelativePath:(NSString *)relativePath;
- (BOOL)preflightRevertOfRelativePath:(NSString *)relativePath
                         snapshotPath:(NSString *)snapshotPath
                           generation:(NSDictionary **)generation
                                error:(NSError **)error;
- (BOOL)markActiveEditsForRelativePath:(NSString *)relativePath
                             revertedAt:(NSDate *)date
                       mutationRecords:(NSMutableArray *)effects
                                  error:(NSError **)error;
- (BOOL)markAllActiveEditsRevertedAt:(NSDate *)date
                  mutationRecords:(NSMutableArray *)effects
                               error:(NSError **)error;
- (BOOL)markEditIdentifiers:(NSArray *)identifiers
                  revertedAt:(NSDate *)date
             mutationRecords:(NSMutableArray *)effects
                       error:(NSError **)error;
- (BOOL)appendTaskOperationSummary:(NSDictionary *)summary
                             error:(NSError **)error;
- (BOOL)appendTaskOperationSummary:(NSDictionary *)summary written:(BOOL *)written error:(NSError **)error;
- (NSString *)createCheckpointForSuccessfulBuildResult:(NSDictionary *)buildResult created:(BOOL *)created mutationRecords:(NSMutableArray *)effects error:(NSError **)error;
- (NSDictionary *)validatedTaskManifestAtPath:(NSString *)manifestPath
                           expectedIdentifier:(NSString *)identifier
                                        error:(NSError **)error;
- (NSString *)snapshotIntegrityPath;
- (NSDictionary *)snapshotIntegrityMap;
- (BOOL)recordSnapshotIntegrityHash:(NSString *)hash
                    forRelativePath:(NSString *)relativePath
                              error:(NSError **)error;
- (BOOL)taskHasEditMetadataForRelativePath:(NSString *)relativePath;
- (BOOL)verifyTaskStartSnapshotForRelativePath:(NSString *)relativePath
                                  snapshotPath:(NSString *)snapshotPath
                                         error:(NSError **)error;
- (NSDictionary *)pendingEditAcceptableStatesForMetadata:(NSDictionary *)metadata;
- (BOOL)abandonUnappliedEditIdentifier:(NSString *)identifier knownUnapplied:(BOOL)knownUnapplied error:(NSError **)error;
- (BOOL)abandonUnappliedEditIdentifier:(NSString *)identifier knownUnapplied:(BOOL)knownUnapplied requireOriginal:(BOOL)requireOriginal error:(NSError **)error;
- (id)recoveryRecord:(id)embedded forKey:(NSString *)key reboundAtTaskPath:(NSString *)taskPath;
- (NSString *)originalStateForEditMetadata:(NSDictionary *)metadata;
- (BOOL)snapshotFileAtPath:(NSString *)path admittedHash:(NSString *)hash error:(NSError **)error;
- (BOOL)writeRevertIntentWithKind:(NSString *)kind
                    operationPath:(NSString *)operationPath
                     rollbackRoot:(NSString *)rollbackRoot
                    affectedPaths:(NSArray *)affectedPaths
                      generations:(NSDictionary *)generations
                     targetStates:(NSDictionary *)targetStates
          originalLedgerRecords:(NSDictionary *)originalLedgerRecords
         expectedActiveEdits:(NSArray *)expectedActiveEdits
                            error:(NSError **)error;
- (BOOL)retireSettledRevertIntentAtOperationPath:(NSString *)operationPath error:(NSError **)error;
- (void)finishCompensatedRevertAtOperationPath:(NSString *)operationPath error:(NSError **)error;
- (BOOL)commitRevertIntentAtOperationPath:(NSString *)operationPath
                            sourceChanged:(BOOL)sourceChanged
                                    error:(NSError **)error;
- (NSArray *)recoverInterruptedRevertOperationsAtTaskPath:(NSString *)taskPath conflictPath:(NSString **)conflictPath mutationRecords:(NSMutableArray *)effects;
- (BOOL)recoverInterruptedRevertOperationsForCurrentTask:(NSError **)error mutationRecords:(NSMutableArray *)effects;
- (BOOL)revertIntentEntriesAreAtTarget:(NSDictionary *)intent unconfirmed:(BOOL *)unconfirmed;
- (BOOL)settledRevertIntentsPermitMutationAtTaskPath:(NSString *)taskPath error:(NSError **)error;
- (BOOL)revertIntentHasValidStructure:(NSDictionary *)intent taskPath:(NSString *)taskPath;
- (BOOL)revertIntentHasProvenSuccessor:(NSDictionary *)intent operationPath:(NSString *)operationPath taskPath:(NSString *)taskPath journal:(NSArray *)journal;
@end


/* the single stale-epoch gate for every ledger
 * mutation. It rejects; it never arbitrates lifecycle. */
static const NSInteger PCChangeLedgerStaleExecutionEpochCode = 124;
/* the revert commit-marker failure has its own code; 124 identifies the stale-epoch fence rejection alone. */
static const NSInteger PCChangeLedgerRevertCommitMarkerCode = 125;
/* an interrupted revert whose operation cannot be rolled back safely.  G5C16: renumbered from 126, which amend-provenance
 * §8 (finding 27) / §10 F37-06 assign to EDIT_WITHDRAWAL_ANNOTATION_NOT_DURABLE ("126 is unused today": it was used only
 * through this constant, which the spec's literal grep did not see).  Nothing reads the number: the Session keys on
 * change_ledger_truth_state REVERT_INTENT_UNRECOVERABLE, and the change-error table has a row for 128. */
static const NSInteger PCChangeLedgerRevertIntentUnrecoverableCode = 128;

static NSError *PCLedgerRecoveryFailure(NSArray *operations, NSString *conflictPath)
{
    NSString *message=(conflictPath!=nil ? [NSString stringWithFormat:@"A revert interrupted by process death could not be rolled back safely: the workspace state for %@ cannot be attributed to that operation. The intent and rollback copy are preserved; nothing further was changed for it. Reconcile the workspace, then retry.",conflictPath] : @"A revert interrupted by process death could not be settled safely: workspace state, retained authority, or required secondary audit detail is unavailable or inconsistent. The operation's intent and rollback copy are preserved. Reconcile the workspace, then retry.");
    NSDictionary *info=[NSDictionary dictionaryWithObjectsAndKeys:message,NSLocalizedDescriptionKey,
        [NSNumber numberWithBool:NO],@"workspace_mutated",[NSNumber numberWithBool:YES],@"reconciliation_required",
        [NSNumber numberWithBool:NO],@"rebuild_required",@"REVERT_INTENT_UNRECOVERABLE",@"change_ledger_truth_state",
        [NSArray arrayWithArray:operations],@"unrecoverable_operations",nil];
    return [NSError errorWithDomain:PCChangeLedgerErrorDomain code:PCChangeLedgerRevertIntentUnrecoverableCode userInfo:info];
}

/* Rev6 GCC40: forward declaration. The first call (beginTaskWithName) precedes the definition; GCC 4.0 otherwise takes an
 * implicit int declaration and then rejects the static BOOL definition as conflicting types (Rev5 G5 Release build failure). */
static BOOL PCLedgerTaskPathIsCreationResidue(NSFileManager *fm, NSString *taskPath);
static BOOL PCLedgerRecoverableRecordKey(id key);

static BOOL PCLedgerRevertGenerationMatches(PCChangeLedger *ledger, NSString *path, NSDictionary *generation)
{
    NSString *relative=[generation objectForKey:@"relative"];
    NSString *resolved=[ledger canonicalWorkspacePathForRelativePath:relative error:NULL];
    return ([ledger requireCurrentExecutionEpoch:NULL] && [resolved isEqual:path] && PCLedgerGenerationMatches(path,generation));
}

/* Capture only a completed write by this invocation; never persist this witness. */
static BOOL PCLedgerRememberRevertWrite(PCChangeLedger *ledger, NSString *path, NSString *relative, NSString *target, NSMutableDictionary *touched, NSMutableArray *effects)
{
    NSDictionary *sample=PCLedgerGeneration(path);
    if (sample==nil || !PCLedgerStateTokenMatches([sample objectForKey:@"state"],target)) return NO;
    NSMutableDictionary *generation=[NSMutableDictionary dictionaryWithDictionary:sample];
    [generation setObject:relative forKey:@"relative"];
    if (!PCLedgerRevertGenerationMatches(ledger,path,generation)) return NO;
    [touched setObject:generation forKey:relative];
    if (effects!=nil && ![effects containsObject:path]) [effects addObject:path];
    return YES;
}

/* The durable writer calls this immediately before replacement. */
static int PCLedgerBeforeRevertRename(const char *path, void *opaque)
{
    NSDictionary *context=(NSDictionary *)opaque;
    NSString *expectedPath=[context objectForKey:@"path"];
    PCChangeLedger *ledger=[context objectForKey:@"ledger"];
    if (path==NULL || expectedPath==nil || strcmp(path,[expectedPath fileSystemRepresentation])!=0 ||
        !PCLedgerRevertGenerationMatches(ledger,expectedPath,[context objectForKey:@"generation"])) { errno=ESTALE; return -1; }
    return 0;
}

@implementation PCChangeLedger

- (void)setExecutionFenceLockPath:(NSString *)lockPath
                            epoch:(unsigned long long)epoch
                lineageIdentifier:(NSString *)lineageIdentifier
                segmentIdentifier:(NSString *)segmentIdentifier
{
    @synchronized(self) {
        [_executionFenceLockPath release];
        _executionFenceLockPath = [lockPath copy];
        _executionFenceEpoch = epoch;
        [_executionFenceLineageIdentifier release];
        _executionFenceLineageIdentifier =
            ([lineageIdentifier isKindOfClass:[NSString class]] && [lineageIdentifier length] > 0U
                ? [lineageIdentifier copy] : nil);
        [_executionFenceSegmentIdentifier release];
        _executionFenceSegmentIdentifier =
            ([segmentIdentifier isKindOfClass:[NSString class]] && [segmentIdentifier length] > 0U
                ? [segmentIdentifier copy] : nil);
    }
}

- (void)clearExecutionFence
{
    @synchronized(self) {
        [_executionFenceLockPath release];
        _executionFenceLockPath = nil;
        _executionFenceEpoch = 0ULL;
        [_executionFenceLineageIdentifier release];
        _executionFenceLineageIdentifier = nil;
        [_executionFenceSegmentIdentifier release];
        _executionFenceSegmentIdentifier = nil;
    }
}

- (BOOL)requireCurrentExecutionEpoch:(NSError **)error
{
    NSString *lockPath = nil;
    unsigned long long epoch = 0ULL;
    BOOL current;
    @synchronized(self) {
        lockPath = [[_executionFenceLockPath retain] autorelease];
        epoch = _executionFenceEpoch;
    }
    current = [PCLineageOwner epoch:epoch isCurrentForLockPath:lockPath];
    if (!current && error != NULL)
        *error = PCLedgerError(PCChangeLedgerStaleExecutionEpochCode,
            @"Change Ledger mutation rejected: it does not carry the current workspace execution-lease epoch. No workspace change was recorded or applied.");
    return current;
}

- (BOOL)retainWorkspaceStateForRelativePaths:(NSArray *)relativePaths
                                      atRoot:(NSString *)root
                                 generations:(NSDictionary *)generations
                                       error:(NSError **)error
{
    if (![relativePaths isKindOfClass:[NSArray class]] ||
        ![root isKindOfClass:[NSString class]] || [root length] == 0) {
        if (error != NULL)
            *error = PCLedgerError(57, @"A valid rollback root and path set are required.");
        return NO;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm createDirectoryAtPath:root
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error])
        return NO;

    NSEnumerator *enumerator = [relativePaths objectEnumerator];
    NSString *relative = nil;
    while ((relative = [enumerator nextObject]) != nil) {
        NSString *source = [self canonicalWorkspacePathForRelativePath:relative error:error];
        if (source == nil) return NO;

        NSString *snapshot = [root stringByAppendingPathComponent:relative];
        NSString *parent = [snapshot stringByDeletingLastPathComponent];
        if (![fm createDirectoryAtPath:parent
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:error])
            return NO;

        NSDictionary *generation=[generations objectForKey:relative];
        NSString *state=[generation objectForKey:@"state"];
        if (state==nil || !PCLedgerGenerationMatches(source,generation)) { if(error)*error=PCLedgerError(20,@"REVERT_CONFLICT: workspace generation changed before retention."); return NO; }
        if (![state isEqual:PCLedgerAbsentFileState]) {
            if (![fm copyItemAtPath:source toPath:snapshot error:error]) return NO;
            if (!PCLedgerStateTokenMatches(PCLedgerFileStateToken(snapshot),state) || !PCLedgerGenerationMatches(source,generation)) {
                if(error)*error=PCLedgerError(20,@"REVERT_CONFLICT: rollback copy or admitted workspace generation changed."); return NO;
            }
        }
    }
    /* IR1 R-04: the retained rollback state is durable (every file, then every directory, then the root's entry)
     * before any workspace byte is changed under it. */
    if (pc_df_sync_tree([root fileSystemRepresentation]) != 0 ||
        pc_df_sync_parent_directory([root fileSystemRepresentation]) != 0) {
        if (error != NULL)
            *error = PCLedgerError(125, @"The retained rollback state could not be made durable; no workspace change was applied.");
        return NO;
    }
    return YES;
}

- (BOOL)restoreWorkspaceStateForRelativePaths:(NSArray *)relativePaths
                                      fromRoot:(NSString *)root
                                  generations:(NSDictionary *)generations
                                     admitted:(NSDictionary *)admitted
                              mutationRecords:(NSMutableArray *)effects
                                         error:(NSError **)error
{
    if (![relativePaths isKindOfClass:[NSArray class]] ||
        ![root isKindOfClass:[NSString class]] || [root length] == 0) {
        if (error != NULL)
            *error = PCLedgerError(58, @"A valid rollback root and path set are required.");
        return NO;
    }

    NSString *intentPath=[[root stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"intent.plist"];
    NSDictionary *intent=PCLedgerReadBoundDictionaryPropertyList(intentPath);
    NSArray *entries=[intent objectForKey:@"entries"];
    NSMutableDictionary *byPath=[NSMutableDictionary dictionary];
    if (![entries isKindOfClass:[NSArray class]] || [entries count]!=[relativePaths count]) return NO;
    for (id entry in entries) {
        NSString *relative=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"relativePath"] : nil);
        if (!PCLedgerRelativePathLexicallySafe(relative) || [byPath objectForKey:relative]!=nil || ![relativePaths containsObject:relative] ||
            [self canonicalWorkspacePathForRelativePath:relative error:NULL]==nil || !PCLedgerRollbackEntryMatches(entry,entries,root)) return NO;
        [byPath setObject:entry forKey:relative];
    }
    for (NSString *relative in relativePaths) {
        NSDictionary *entry=[byPath objectForKey:relative];
        NSString *destination=[self canonicalWorkspacePathForRelativePath:relative error:error];
        NSDictionary *generation=[generations objectForKey:relative];
        if (entry==nil || destination==nil) return NO;
        if (generation!=nil) { if (!PCLedgerRevertGenerationMatches(self,destination,generation)) return NO; }
        else if ([admitted objectForKey:relative]!=nil) {
            if (!PCLedgerRevertGenerationMatches(self,destination,[admitted objectForKey:relative])) return NO;
        } else if (!PCLedgerStateTokenMatches(PCLedgerFileStateToken(destination),[entry objectForKey:@"preState"])) return NO;
    }
    for (NSString *relative in relativePaths) {
        NSDictionary *generation=[generations objectForKey:relative], *entry=[byPath objectForKey:relative];
        if (generation==nil) continue;
        NSString *destination=[self canonicalWorkspacePathForRelativePath:relative error:error], *pre=[entry objectForKey:@"preState"];
        if (destination==nil || !PCLedgerRevertGenerationMatches(self,destination,generation)) return NO;
        if (PCLedgerStateTokenMatches([generation objectForKey:@"state"],pre)) continue;
        if ([pre isEqual:PCLedgerAbsentFileState]) {
            BOOL removed=NO;
            if (!PCLedgerRemoveAndConfirm(destination,error,&removed)) return NO;
            if (removed && effects!=nil && ![effects containsObject:destination]) [effects addObject:destination];
        } else {
            NSData *data=PCLedgerReadBoundRegularFile([root stringByAppendingPathComponent:relative]);
            if (data==nil || !PCLedgerStateTokenMatches(PCLedgerSHA256ForData(data),pre) ||
                ![self restoreSnapshotData:data toPath:destination generation:generation error:error] ||
                !PCLedgerStateTokenMatches(PCLedgerFileStateToken(destination),pre)) return NO;
            if (effects!=nil && ![effects containsObject:destination]) [effects addObject:destination];
        }
    }
    return YES;
}


- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot =
            [[[[workspaceRoot stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath] copy];

        /*
         * the canonical path identifies the logical location while
         * filesystem identity separates replacement folders at that path.
         */
        _workspaceIdentifier =
            [[PCWorkspaceIdentity
                incarnationIdentifierForWorkspaceRoot:_workspaceRoot
                                                 error:NULL] copy];

        _activeEditIdentifiers = [[NSMutableArray alloc] init];
    }
    return self;
}

- (NSString *)workspaceRoot
{
    return _workspaceRoot;
}

- (NSString *)currentTaskPath
{
    return _currentTaskPath;
}

- (NSArray *)taskCreationMutationRecords
{
    if ([_currentTaskPath length]==0U || [_currentTaskIdentifier length]==0U) return nil;
    return _taskBindingRecords;
}

- (void)setTaskBindingDelegate:(id)delegate
{
    _taskBindingDelegate = delegate;   /* assign: the owner clears this before it releases the ledger */
}

- (NSString *)currentTaskIdentifier
{
    return _currentTaskIdentifier;
}

- (NSString *)workspaceTasksRoot
{
    NSString *workspaceFolder =
        [PCWorkspaceIdentity
            historyRootForWorkspaceRoot:_workspaceRoot
                                  error:NULL];

    return ([workspaceFolder length] > 0
        ? [workspaceFolder stringByAppendingPathComponent:@"Tasks"]
        : nil);
}

- (NSString *)taskBeforeRoot
{
    return (_currentTaskPath != nil
        ? [_currentTaskPath stringByAppendingPathComponent:@"before"]
        : nil);
}

- (NSString *)editsRoot
{
    return (_currentTaskPath != nil
        ? [_currentTaskPath stringByAppendingPathComponent:@"edits"]
        : nil);
}

- (NSString *)checkpointsRoot
{
    return (_currentTaskPath != nil
        ? [_currentTaskPath stringByAppendingPathComponent:@"checkpoints"]
        : nil);
}

/* Durable identities for task-owned edit/checkpoint/revert records.
 * Operational scratch copies and process incarnations are not records. */
- (NSString *)reserveTaskRecordIdentifierOfKind:(NSString *)kind error:(NSError **)error
{
    NSString *identity=(_currentTaskPath!=nil ? PCIdentityMintAtRoot(kind,_currentTaskPath) : nil);
    if (identity==nil && error!=NULL)
        /* Rev5 closure S5 (W1-18-008): 130, not 126.  126 is EDIT_WITHDRAWAL_ANNOTATION_NOT_DURABLE (authority committed, a
         * partial commit); a reservation failure happens before any mutation and is a plain host failure. */
        *error=PCLedgerError(130,@"A Change Ledger record identifier could not be durably reserved; nothing was changed.");
    return identity;
}

- (NSString *)checkpointPathForIdentifier:(NSString *)identifier
{
    if (!PCLedgerSafeIdentifier(identifier) || _currentTaskPath == nil)
        return nil;

    return [[self checkpointsRoot]
        stringByAppendingPathComponent:identifier];
}

- (NSString *)editPathForIdentifier:(NSString *)identifier
{
    if (!PCLedgerSafeIdentifier(identifier) || _currentTaskPath == nil)
        return nil;

    return [[self editsRoot] stringByAppendingPathComponent:identifier];
}

- (NSDictionary *)metadataForEditIdentifier:(NSString *)identifier
{
    NSString *editPath = [self editPathForIdentifier:identifier];

    if (editPath == nil)
        return nil;

    return PCLedgerReadBoundDictionaryPropertyList(
        [editPath stringByAppendingPathComponent:@"edit.plist"]);
}

- (NSDictionary *)latestActiveEditMetadataForRelativePath:(NSString *)relativePath
{
    if (relativePath == nil)
        return nil;

    NSInteger index =
        (NSInteger)[_activeEditIdentifiers count] - 1;

    while (index >= 0) {
        NSString *identifier =
            [_activeEditIdentifiers objectAtIndex:(NSUInteger)index];

        NSDictionary *metadata =
            [self metadataForEditIdentifier:identifier];

        if ([[metadata objectForKey:@"relativePath"]
                isEqualToString:relativePath]) {
            return metadata;
        }

        index--;
    }

    return nil;
}

- (NSString *)canonicalWorkspacePathForRelativePath:(NSString *)relativePath
                                               error:(NSError **)error
{
    if (!PCLedgerRelativePathLexicallySafe(relativePath)) {
        if (error != NULL)
            *error = PCLedgerError(36,
                @"A safe workspace-relative path is required.");
        return nil;
    }

    NSString *candidate = PCLedgerResolvedWorkspacePath(_workspaceRoot, relativePath);
    if (candidate == nil) {
        if (error != NULL)
            *error = PCLedgerError(37,
                @"The retained path resolves outside the active workspace.");
        return nil;
    }

    return candidate;
}

- (NSArray *)validatedActiveEditIdentifiersForTaskPath:(NSString *)taskPath
                                             expected:(NSArray *)expected
                                                error:(NSError **)error
{
    if (![taskPath isKindOfClass:[NSString class]] || [taskPath length] == 0) {
        if (error != NULL)
            *error = PCLedgerError(38, @"No retained task path is available.");
        return nil;
    }

    NSString *journalPath =
        [taskPath stringByAppendingPathComponent:@"active-edits.plist"];
    NSArray *active = PCLedgerReadBoundArrayPropertyList(journalPath);
    if (![active isKindOfClass:[NSArray class]]) {
        if (error != NULL)
            *error = PCLedgerError(39,
                @"The retained active-edit journal is missing or malformed.");
        return nil;
    }

    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *enumerator = [active objectEnumerator];
    id rawIdentifier = nil;
    while ((rawIdentifier = [enumerator nextObject]) != nil) {
        if (!PCLedgerSafeIdentifier(rawIdentifier) || [seen containsObject:rawIdentifier]) {
            if (error != NULL)
                *error = PCLedgerError(40,
                    @"The retained active-edit journal contains an invalid or duplicate edit identifier.");
            return nil;
        }
        [seen addObject:rawIdentifier];

        NSString *editPath =
            [[taskPath stringByAppendingPathComponent:@"edits"]
                stringByAppendingPathComponent:(NSString *)rawIdentifier];
        NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(
            [editPath stringByAppendingPathComponent:@"edit.plist"]);
        if (![metadata isKindOfClass:[NSDictionary class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isEqualToString:rawIdentifier] ||
            !PCLedgerRelativePathLexicallySafe([metadata objectForKey:@"relativePath"]) ||
            [self canonicalWorkspacePathForRelativePath:
                [metadata objectForKey:@"relativePath"] error:NULL] == nil ||
            ([metadata objectForKey:@"originalSHA256"] != nil &&
             ![[metadata objectForKey:@"originalSHA256"] isKindOfClass:[NSString class]]) ||
            ([metadata objectForKey:@"resultSHA256"] != nil &&
             ![[metadata objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]]) ||
            ([metadata objectForKey:@"reverted"] != nil &&
             ![[metadata objectForKey:@"reverted"] isKindOfClass:[NSNumber class]]) ||
            [[metadata objectForKey:@"reverted"] boolValue]) {
            if (error != NULL)
                *error = PCLedgerError(41,
                    @"The retained active-edit journal references malformed or inconsistent edit authority.");
            return nil;
        }
    }

    if (expected != nil && ![active isEqualToArray:expected]) {
        if (error != NULL)
            *error = PCLedgerError(42,
                @"Cached active-edit state no longer matches the durable active-edit journal.");
        return nil;
    }

    return active;
}

- (BOOL)revalidateCurrentTaskAuthority:(NSError **)error
{
    if (_currentTaskPath == nil || !PCLedgerSafeIdentifier(_currentTaskIdentifier)) {
        if (error != NULL)
            *error = PCLedgerError(43, @"No valid current Change Ledger task authority is available.");
        return NO;
    }

    NSString *expectedTaskPath =
        [[self workspaceTasksRoot] stringByAppendingPathComponent:_currentTaskIdentifier];
    NSString *canonicalExpected = [[[expectedTaskPath stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *canonicalCached = [[[_currentTaskPath stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![canonicalExpected isEqualToString:canonicalCached]) {
        if (error != NULL)
            *error = PCLedgerError(44,
                @"Cached Change Ledger task path no longer matches current workspace authority.");
        return NO;
    }

    NSDictionary *manifest = [self validatedTaskManifestAtPath:
        [_currentTaskPath stringByAppendingPathComponent:@"task.plist"]
        expectedIdentifier:_currentTaskIdentifier error:error];
    if (manifest == nil) return NO;

    if ([self validatedActiveEditIdentifiersForTaskPath:_currentTaskPath
                                                   expected:_activeEditIdentifiers
                                                      error:error] == nil) return NO;
    return [self settledRevertIntentsPermitMutationAtTaskPath:_currentTaskPath error:error];
}

/* Check the same intent envelope and recoverable paths before admission or
 * recovery can treat a marker as settled. */
- (BOOL)revertIntentHasValidStructure:(NSDictionary *)intent taskPath:(NSString *)taskPath
{
    if (![intent isKindOfClass:[NSDictionary class]] ||
        ![[intent objectForKey:@"schema_id"] isEqual:@"pantheon.changeledger.revert-intent.v1"] ||
        (![[intent objectForKey:@"state"] isEqual:@"STARTED"] && ![[intent objectForKey:@"state"] isEqual:@"COMMITTED"]) ||
        ![[intent objectForKey:@"taskIdentifier"] isEqual:[taskPath lastPathComponent]] ||
        ![[intent objectForKey:@"ownerProcessIdentifier"] isKindOfClass:[NSNumber class]] ||
        [[intent objectForKey:@"ownerProcessIdentifier"] intValue] <= 0 ||
        ![[intent objectForKey:@"ownerProcessIncarnation"] isKindOfClass:[NSString class]] ||
        [[intent objectForKey:@"ownerProcessIncarnation"] length] == 0U ||
        ![[NSArray arrayWithObjects:@"revert_last_edit", @"revert_file", @"revert_task", @"revert_checkpoint", nil] containsObject:[intent objectForKey:@"kind"]] ||
        ![[intent objectForKey:@"entries"] isKindOfClass:[NSArray class]] ||
        ![[intent objectForKey:@"originalLedgerRecords"] isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *records = [intent objectForKey:@"originalLedgerRecords"];
    id original = [records objectForKey:@"active-edits.plist"], expected = [intent objectForKey:@"expectedActiveEdits"];
    if (![original isKindOfClass:[NSArray class]] || (expected != nil && ![expected isKindOfClass:[NSArray class]])) return NO;
    NSArray *journals = (expected != nil ? [NSArray arrayWithObjects:original,expected,nil] : [NSArray arrayWithObject:original]);
    NSEnumerator *je = [journals objectEnumerator]; NSArray *journal = nil;
    while ((journal = [je nextObject]) != nil) {
        NSMutableSet *ids = [NSMutableSet set]; NSEnumerator *ie = [journal objectEnumerator]; id identifier = nil;
        while ((identifier = [ie nextObject]) != nil) {
            if (!PCLedgerSafeIdentifier(identifier) || [ids containsObject:identifier]) return NO;
            [ids addObject:identifier];
        }
    }
    NSEnumerator *ke = [records keyEnumerator]; id key = nil;
    while ((key = [ke nextObject]) != nil) {
        id value = [records objectForKey:key];
        if (!PCLedgerRecoverableRecordKey(key) ||
            ([key isEqual:@"active-edits.plist"] ? ![value isKindOfClass:[NSArray class]] : ![value isKindOfClass:[NSDictionary class]])) return NO;
    }
    NSEnumerator *ee = [[intent objectForKey:@"entries"] objectEnumerator]; id entry = nil;
    NSMutableSet *paths = [NSMutableSet set];
    while ((entry = [ee nextObject]) != nil) {
        if (![entry isKindOfClass:[NSDictionary class]]) return NO;
        id relative = [entry objectForKey:@"relativePath"], pre = [entry objectForKey:@"preState"], target = [entry objectForKey:@"targetState"];
        if (!PCLedgerRelativePathLexicallySafe(relative) || [paths containsObject:relative] ||
            [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil ||
            ![pre isKindOfClass:[NSString class]] || [pre length] == 0U ||
            ![target isKindOfClass:[NSString class]] || [target length] == 0U) return NO;
        [paths addObject:relative];
    }
    return YES;
}

/* A same-process intent is still an unresolved authority, even though recovery
 * deliberately leaves live operations alone.  Confirm visible settlements. */
- (BOOL)settledRevertIntentsPermitMutationAtTaskPath:(NSString *)taskPath error:(NSError **)error
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *containers = [NSArray arrayWithObjects:@"revert-operations", @"checkpoint-reverts", nil];
    NSEnumerator *ce = [containers objectEnumerator]; NSString *container = nil;
    while ((container = [ce nextObject]) != nil) {
        NSString *root = [taskPath stringByAppendingPathComponent:container]; struct stat st;
        if (lstat([root fileSystemRepresentation], &st) != 0) { if (errno == ENOENT) continue; goto unsettled; }
        if (!S_ISDIR(st.st_mode)) goto unsettled;
        NSArray *operations = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (operations == nil) goto unsettled;
        NSEnumerator *oe = [operations objectEnumerator]; NSString *name = nil;
        while ((name = [oe nextObject]) != nil) {
            int issued=PCIdentityIssuedAtRoot(@"REVERTOP",taskPath,name);
            if (issued<0) goto unsettled;
            if (issued==0) continue;
            NSString *operation = [root stringByAppendingPathComponent:name];
            if (lstat([operation fileSystemRepresentation], &st) != 0 || !S_ISDIR(st.st_mode)) goto unsettled;
            NSString *path = [operation stringByAppendingPathComponent:@"intent.plist"];
            if (lstat([path fileSystemRepresentation], &st) != 0) {
                if (errno != ENOENT || pc_df_confirm_parent_directory([path fileSystemRepresentation]) != 0 ||
                    lstat([path fileSystemRepresentation], &st) == 0 || errno != ENOENT) goto unsettled;
                continue;
            }
            NSData *before = PCLedgerReadBoundRegularFile(path);
            id intent = (before != nil ? [NSPropertyListSerialization propertyListFromData:before
                mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            if (![self revertIntentHasValidStructure:intent taskPath:taskPath] ||
                ![[intent objectForKey:@"state"] isEqual:@"COMMITTED"]) goto unsettled;
            if (pc_df_sync_file([path fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([path fileSystemRepresentation]) != 0 ||
                ![before isEqualToData:PCLedgerReadBoundRegularFile(path)]) goto unsettled;
        }
    }
    return YES;
unsettled:
    if (error != NULL) {
        NSMutableDictionary *info = [NSMutableDictionary dictionaryWithDictionary:
            [PCLedgerDivergenceError(PCChangeLedgerRevertIntentUnrecoverableCode,
                @"A revert intent is not durably settled; reconciliation is required before further mutation.", NO, NO) userInfo]];
        [info setObject:@"REVERT_INTENT_UNRECOVERABLE" forKey:@"change_ledger_truth_state"];
        *error = [NSError errorWithDomain:PCChangeLedgerErrorDomain code:PCChangeLedgerRevertIntentUnrecoverableCode userInfo:info];
    }
    return NO;
}

- (BOOL)preflightRevertOfRelativePath:(NSString *)relativePath
                         snapshotPath:(NSString *)snapshotPath
                           generation:(NSDictionary **)generation
                                error:(NSError **)error
{
    if (relativePath == nil || [relativePath length] == 0) {
        if (error != NULL)
            *error = PCLedgerError(18,
                @"REVERT_CONFLICT: no workspace-relative path is available.");
        return NO;
    }

    NSString *destination =
        [self canonicalWorkspacePathForRelativePath:relativePath error:error];
    if (destination == nil)
        return NO;

    NSDictionary *sample=PCLedgerGeneration(destination);
    if (sample==nil) { if (error) *error=PCLedgerError(20,@"REVERT_CONFLICT: the workspace generation is unavailable."); return NO; }
    NSMutableDictionary *admitted=[NSMutableDictionary dictionaryWithDictionary:sample];
    [admitted setObject:relativePath forKey:@"relative"];
    if (generation) *generation=admitted;

    NSDictionary *latest =
        [self latestActiveEditMetadataForRelativePath:relativePath];

    /* PENDING_EDIT_POINT_OF_USE: when the latest active edit for
     * this path never recorded its outcome, the file may legitimately be at
     * that edit's retained original (not applied) or its intended result
     * (applied, unrecorded) - never compare it with the task-start copy. */
    NSDictionary *pendingStates = [self pendingEditAcceptableStatesForMetadata:latest];
    if (latest!=nil && pendingStates==nil && !([[latest objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]] && [[latest objectForKey:@"resultSHA256"] length]>0U)) {
        if (error!=NULL) *error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: the pending edit original cannot be established.");
        return NO;
    }
    if (latest != nil && pendingStates != nil) {
        NSString *currentState = PCLedgerFileStateToken(destination);
        if (PCLedgerStateTokenMatches(currentState, [pendingStates objectForKey:@"original"]) ||
            PCLedgerStateTokenMatches(currentState, [pendingStates objectForKey:@"intended"]))
        {
            if (PCLedgerGenerationMatches(destination,admitted)) return YES;
            if (error) *error=PCLedgerError(20,@"REVERT_CONFLICT: workspace generation changed during admission.");
            return NO;
        }
        if (error != NULL)
            *error = PCLedgerError(20,
                [NSString stringWithFormat:
                    @"REVERT_CONFLICT: refusing to revert %@ because its most recent agent edit never recorded an outcome and the file is neither that edit's retained original nor its intended result.",
                    relativePath]);
        return NO;
    }

    NSString *expectedHash =
        [latest objectForKey:@"resultSHA256"];

    /* Rev5 closure S5 (W1-18-004): no active agent edit explains this path and its retained target state is ABSENCE (a file the
     * task created, every edit of it already reverted - or a checkpoint before it existed).  Then it should already be absent;
     * a file present there now holds bytes Pantheon Code did not write, and the revert would delete them unchecked. */
    if (latest == nil && snapshotPath == nil && PCLedgerStateTokenMatches(PCLedgerFileStateToken(destination), PCLedgerAbsentFileState) == NO) {
        if (error != NULL)
            *error = PCLedgerError(20,
                [NSString stringWithFormat:
                    @"REVERT_CONFLICT: refusing to remove %@: no active agent edit explains its current contents (its retained state is that it did not exist), so it may hold external changes. Reconcile the file manually.",
                    relativePath]);
        return NO;
    }

    if ((expectedHash == nil || [expectedHash length] == 0) &&
        snapshotPath != nil &&
        [[NSFileManager defaultManager]
            fileExistsAtPath:snapshotPath]) {
        expectedHash = [self sha256ForFileAtPath:snapshotPath];
    }

    if (expectedHash != nil && [expectedHash length] > 0) {
        if (![[NSFileManager defaultManager]
                fileExistsAtPath:destination]) {
            if (error != NULL)
                *error = PCLedgerError(19,
                    [NSString stringWithFormat:
                        @"REVERT_CONFLICT: refusing to revert %@ because "
                         "the workspace file is no longer present.",
                         relativePath]);
            return NO;
        }

        NSString *currentHash =
            [self sha256ForFileAtPath:destination];

        if (currentHash == nil ||
            [currentHash caseInsensitiveCompare:expectedHash] !=
                NSOrderedSame) {
            if (error != NULL)
                *error = PCLedgerError(20,
                    [NSString stringWithFormat:
                        @"REVERT_CONFLICT: refusing to revert %@ because "
                         "it changed after Pantheon Code's retained state. "
                         "Current SHA-256 is %@; expected %@.",
                         relativePath,
                         (currentHash != nil ? currentHash : @"<unreadable>"),
                         expectedHash]);
            return NO;
        }
    }

    if (!PCLedgerGenerationMatches(destination,admitted)) { if (error) *error=PCLedgerError(20,@"REVERT_CONFLICT: the workspace generation changed during admission."); return NO; }
    return YES;
}

- (BOOL)markActiveEditsForRelativePath:(NSString *)relativePath
                             revertedAt:(NSDate *)date
                       mutationRecords:(NSMutableArray *)effects
                                  error:(NSError **)error
{
    if (!PCLedgerRelativePathLexicallySafe(relativePath)) {
        if (error != NULL)
            *error = PCLedgerError(47,
                @"Cannot update active-edit authority for an invalid relative path.");
        return NO;
    }

    NSArray *identifiers = [NSArray arrayWithArray:_activeEditIdentifiers];
    NSMutableArray *targets = [NSMutableArray array];
    NSMutableDictionary *originals = [NSMutableDictionary dictionary];
    NSEnumerator *enumerator = [identifiers objectEnumerator];
    NSString *identifier = nil;

    while ((identifier = [enumerator nextObject]) != nil) {
        if (!PCLedgerSafeIdentifier(identifier)) {
            if (error != NULL)
                *error = PCLedgerError(48,
                    @"Active-edit authority contains an invalid edit identifier.");
            return NO;
        }

        NSString *metadataPath =
            [[self editPathForIdentifier:identifier]
                stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *metadata =
            PCLedgerReadBoundDictionaryPropertyList(metadataPath);

        if (![metadata isKindOfClass:[NSDictionary class]] ||
            ![[metadata objectForKey:@"relativePath"] isKindOfClass:[NSString class]]) {
            if (error != NULL)
                *error = PCLedgerError(49,
                    @"Active-edit metadata is missing or malformed.");
            return NO;
        }

        if ([[metadata objectForKey:@"relativePath"] isEqualToString:relativePath]) {
            [targets addObject:identifier];
            [originals setObject:metadata forKey:identifier];
        }
    }

    NSMutableArray *written = [NSMutableArray array];
    NSDate *effectiveDate = (date != nil ? date : [NSDate date]);
    enumerator = [targets objectEnumerator];

    while ((identifier = [enumerator nextObject]) != nil) {
        NSString *metadataPath =
            [[self editPathForIdentifier:identifier]
                stringByAppendingPathComponent:@"edit.plist"];
        NSMutableDictionary *updated =
            [NSMutableDictionary dictionaryWithDictionary:
                [originals objectForKey:identifier]];
        [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
        [updated setObject:effectiveDate forKey:@"revertedAt"];

        int writeStatus = PCDurableWriteObjectStatus(updated, metadataPath);
        if (writeStatus != 0) {
            BOOL rollbackOK = YES;
            /* I-02 (PCDurableFile.h): -2 means the reverted=YES bytes ARE in place for THIS identifier (only their directory sync
             * failed), so it is rolled back with the ones already written; -1 left its previous bytes untouched. */
            if (writeStatus == -2) [written addObject:identifier];
            NSEnumerator *rollback = [written objectEnumerator];
            NSString *writtenIdentifier = nil;
            while ((writtenIdentifier = [rollback nextObject]) != nil) {
                NSString *writtenPath =
                    [[self editPathForIdentifier:writtenIdentifier]
                        stringByAppendingPathComponent:@"edit.plist"];
                if (PCDurableWriteObjectStatus([originals objectForKey:writtenIdentifier],writtenPath)!=0) rollbackOK=NO;
                else if (effects!=nil && ![effects containsObject:writtenPath]) [effects addObject:writtenPath];
            }

            if (error != NULL) {
                *error = (rollbackOK
                    ? PCLedgerError(50,
                        @"Unable to persist reverted edit metadata; prior metadata changes were restored.")
                    : PCLedgerPartialCommitError(51,
                        @"Edit metadata persistence failed and the metadata rollback could not be proven. Reconciliation is required.",
                        NO));
            }
            return NO;
        }

        [written addObject:identifier];
        if (effects!=nil && ![effects containsObject:metadataPath]) [effects addObject:metadataPath];
    }

    [_activeEditIdentifiers removeObjectsInArray:targets];
    return YES;
}

- (BOOL)markAllActiveEditsRevertedAt:(NSDate *)date
                  mutationRecords:(NSMutableArray *)effects
                               error:(NSError **)error
{
    NSArray *identifiers = [NSArray arrayWithArray:_activeEditIdentifiers];
    if (![self markEditIdentifiers:identifiers revertedAt:date mutationRecords:effects error:error])
        return NO;

    [_activeEditIdentifiers removeAllObjects];
    return YES;
}

- (BOOL)markEditIdentifiers:(NSArray *)identifiers
                  revertedAt:(NSDate *)date
             mutationRecords:(NSMutableArray *)effects
                       error:(NSError **)error
{
    if (![identifiers isKindOfClass:[NSArray class]]) {
        if (error != NULL)
            *error = PCLedgerError(52,
                @"A valid edit-identifier list is required.");
        return NO;
    }

    NSMutableDictionary *originals = [NSMutableDictionary dictionary];
    NSEnumerator *enumerator = [identifiers objectEnumerator];
    NSString *identifier = nil;

    while ((identifier = [enumerator nextObject]) != nil) {
        if (!PCLedgerSafeIdentifier(identifier)) {
            if (error != NULL)
                *error = PCLedgerError(53,
                    @"The edit-identifier list contains invalid authority.");
            return NO;
        }

        NSString *metadataPath =
            [[self editPathForIdentifier:identifier]
                stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *metadata =
            PCLedgerReadBoundDictionaryPropertyList(metadataPath);
        if (![metadata isKindOfClass:[NSDictionary class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isEqualToString:identifier]) {
            if (error != NULL)
                *error = PCLedgerError(54,
                    @"The retained edit metadata is missing or inconsistent.");
            return NO;
        }
        [originals setObject:metadata forKey:identifier];
    }

    NSMutableArray *written = [NSMutableArray array];
    NSDate *effectiveDate = (date != nil ? date : [NSDate date]);
    enumerator = [identifiers objectEnumerator];

    while ((identifier = [enumerator nextObject]) != nil) {
        NSString *metadataPath =
            [[self editPathForIdentifier:identifier]
                stringByAppendingPathComponent:@"edit.plist"];
        NSMutableDictionary *updated =
            [NSMutableDictionary dictionaryWithDictionary:
                [originals objectForKey:identifier]];
        [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
        [updated setObject:effectiveDate forKey:@"revertedAt"];

        int writeStatus = PCDurableWriteObjectStatus(updated, metadataPath);
        if (writeStatus != 0) {
            BOOL rollbackOK = YES;
            /* I-02 (PCDurableFile.h): -2 means the reverted=YES bytes ARE in place for THIS identifier (only their directory sync
             * failed), so it is rolled back with the ones already written; -1 left its previous bytes untouched. */
            if (writeStatus == -2) [written addObject:identifier];
            NSEnumerator *rollback = [written objectEnumerator];
            NSString *writtenIdentifier = nil;
            while ((writtenIdentifier = [rollback nextObject]) != nil) {
                NSString *writtenPath =
                    [[self editPathForIdentifier:writtenIdentifier]
                        stringByAppendingPathComponent:@"edit.plist"];
                if (PCDurableWriteObjectStatus([originals objectForKey:writtenIdentifier],writtenPath)!=0) rollbackOK=NO;
                else if (effects!=nil && ![effects containsObject:writtenPath]) [effects addObject:writtenPath];
            }

            if (error != NULL) {
                *error = (rollbackOK
                    ? PCLedgerError(55,
                        @"Unable to persist reverted edit metadata; prior metadata changes were restored.")
                    : PCLedgerPartialCommitError(56,
                        @"Edit metadata persistence failed and its rollback could not be proven. Reconciliation is required.",
                        NO));
            }
            return NO;
        }

        [written addObject:identifier];
        if (effects!=nil && ![effects containsObject:metadataPath]) [effects addObject:metadataPath];
    }

    return YES;
}

- (NSDictionary *)validatedTaskManifestAtPath:(NSString *)manifestPath
                           expectedIdentifier:(NSString *)identifier
                                        error:(NSError **)error
{
    NSDictionary *manifest =
        PCLedgerReadBoundDictionaryPropertyList(manifestPath);

    if (![manifest isKindOfClass:[NSDictionary class]]) {
        if (error != NULL)
            *error = PCLedgerError(33,
                @"The retained task manifest is missing or malformed.");
        return nil;
    }

    id manifestIdentifier = [manifest objectForKey:@"taskIdentifier"];
    id manifestWorkspace = [manifest objectForKey:@"workspaceRoot"];

    if (!PCLedgerSafeIdentifier(manifestIdentifier) ||
        ([identifier length] > 0 &&
         ![(NSString *)manifestIdentifier isEqualToString:identifier]) ||
        ![manifestWorkspace isKindOfClass:[NSString class]]) {
        if (error != NULL)
            *error = PCLedgerError(34,
                @"The retained task manifest does not carry valid task identity and workspace authority.");
        return nil;
    }

    NSString *canonicalManifestWorkspace =
        [[[(NSString *)manifestWorkspace stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    BOOL workspaceMatches =
        (canonicalManifestWorkspace != nil &&
         [canonicalManifestWorkspace isEqualToString:_workspaceRoot]);

    if (!workspaceMatches) {
        if (error != NULL)
            *error = PCLedgerError(34,
                @"The retained task manifest does not carry valid task identity and workspace authority.");
        return nil;
    }

    return manifest;
}

- (BOOL)appendTaskOperationSummary:(NSDictionary *)summary error:(NSError **)error
{ return [self appendTaskOperationSummary:summary written:NULL error:error]; }

- (BOOL)appendTaskOperationSummary:(NSDictionary *)summary written:(BOOL *)written error:(NSError **)error
{
    if (written) *written=NO;
    if (_currentTaskPath == nil ||
        ![summary isKindOfClass:[NSDictionary class]]) {
        return YES;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *manifestPath =
        [_currentTaskPath stringByAppendingPathComponent:@"task.plist"];

    NSDictionary *stored =
        [self validatedTaskManifestAtPath:manifestPath
                       expectedIdentifier:_currentTaskIdentifier
                                    error:error];
    if (stored == nil)
        return NO;

    NSMutableDictionary *updated =
        [NSMutableDictionary dictionaryWithDictionary:stored];

    NSArray *existing =
        [updated objectForKey:@"operations"];

    if (existing!=nil && ![existing isKindOfClass:[NSArray class]]) {
        if (error) *error=PCLedgerError(31,@"The task operation audit is malformed and was not overwritten."); return NO;
    }
    NSMutableArray *operations =
        [NSMutableArray arrayWithArray:
            ([existing isKindOfClass:[NSArray class]]
                ? existing
                : [NSArray array])];

    if ([[summary objectForKey:@"type"] isEqual:@"checkpoint_created"]) {
        NSString *checkpointID=[summary objectForKey:@"checkpointIdentifier"];
        NSUInteger matches=0U;
        for (id row in operations) if ([row isKindOfClass:[NSDictionary class]] && [[row objectForKey:@"type"] isEqual:@"checkpoint_created"] && [[row objectForKey:@"checkpointIdentifier"] isEqual:checkpointID]) {
            matches++;
            if (![row isEqual:summary] || matches>1U) { if (error) *error=PCLedgerError(31,@"The checkpoint identity conflicts with its retained summary."); return NO; }
        }
        if (matches==1U) {
            if (PCLedgerConfirmExistingFile(manifestPath) && pc_df_confirm_parent_directory([manifestPath fileSystemRepresentation])==0 &&
                [stored isEqual:PCLedgerReadBoundDictionaryPropertyList(manifestPath)]) return YES;
            if (error) *error=PCLedgerDivergenceError(31,@"The existing checkpoint summary could not be confirmed durable.",NO,NO); return NO;
        }
    }
    NSString *operationIdentifier=[summary objectForKey:@"operationIdentifier"];
    if ([operationIdentifier isKindOfClass:[NSString class]] && [operationIdentifier length]>0U) {
        for (id row in operations) if ([row isKindOfClass:[NSDictionary class]] && [[row objectForKey:@"operationIdentifier"] isEqual:operationIdentifier]) {
            if ([row isEqual:summary]) return YES;
            if (error) *error=PCLedgerError(31,@"The task operation identifier conflicts with its retained summary.");
            return NO;
        }
    }
    [operations addObject:summary];

    [updated setObject:operations forKey:@"operations"];
    id previous=[updated objectForKey:@"lastOperation"];
    NSDate *previousDate=([previous isKindOfClass:[NSDictionary class]] ? [previous objectForKey:@"createdAt"] : nil), *summaryDate=[summary objectForKey:@"createdAt"];
    if (![[summary objectForKey:@"type"] isEqual:@"checkpoint_created"] || previous==nil ||
        ([previousDate isKindOfClass:[NSDate class]] && [summaryDate isKindOfClass:[NSDate class]] && [previousDate compare:summaryDate]!=NSOrderedDescending))
        [updated setObject:summary forKey:@"lastOperation"];

    int status=PCDurableWriteObjectStatus(updated,manifestPath);
    NSData *expectedBytes=[NSPropertyListSerialization dataFromPropertyList:updated format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (status==-2 && expectedBytes!=nil && PCLedgerConfirmExistingFile(manifestPath) && pc_df_confirm_parent_directory([manifestPath fileSystemRepresentation])==0 &&
        [expectedBytes isEqualToData:PCLedgerReadBoundRegularFile(manifestPath)]) status=0;
    if (status!=0) {
        if (error != NULL) *error=PCLedgerDivergenceError(31,([[summary objectForKey:@"type"] isEqual:@"checkpoint_created"] ? @"The task operation audit could not be confirmed; the retained checkpoint remains available." : @"The task operation audit could not be confirmed."),NO,NO);
        return NO;
    }

    if (written) *written=YES;
    return YES;
}

/* Only the exact manifest-first, empty first-publication shape is recoverable. */
- (BOOL)taskPathIsIncompleteBirth:(NSString *)taskPath identifier:(NSString *)identifier journalPresent:(BOOL)journalPresent
{
    struct stat task,before,edits,again,journal;
    NSString *tasks=[self workspaceTasksRoot], *expected=[tasks stringByAppendingPathComponent:identifier];
    NSString *beforePath=[taskPath stringByAppendingPathComponent:@"before"], *editsPath=[taskPath stringByAppendingPathComponent:@"edits"];
    NSString *manifestPath=[taskPath stringByAppendingPathComponent:@"task.plist"], *journalPath=[taskPath stringByAppendingPathComponent:@"active-edits.plist"];
    if (![taskPath isEqual:expected] || lstat([taskPath fileSystemRepresentation],&task)!=0 || !S_ISDIR(task.st_mode) ||
        ![[taskPath stringByResolvingSymlinksInPath] isEqual:taskPath] ||
        lstat([beforePath fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode) ||
        lstat([editsPath fileSystemRepresentation],&edits)!=0 || !S_ISDIR(edits.st_mode) ||
        (journalPresent ? (lstat([journalPath fileSystemRepresentation],&journal)!=0 || !S_ISREG(journal.st_mode)) : (lstat([journalPath fileSystemRepresentation],&journal)==0 || errno!=ENOENT))) return NO;
    NSData *bytes=PCLedgerReadBoundRegularFile(manifestPath);
    NSDictionary *manifest=[self validatedTaskManifestAtPath:manifestPath expectedIdentifier:identifier error:NULL];
    if (bytes==nil || ![manifest isKindOfClass:[NSDictionary class]] || [manifest count]!=5U ||
        ![[manifest objectForKey:@"name"] isKindOfClass:[NSString class]] || ![[manifest objectForKey:@"created"] isKindOfClass:[NSDate class]] ||
        ![[NSArray arrayWithObjects:@"LOW",@"MEDIUM",@"HIGH",nil] containsObject:[manifest objectForKey:@"permissionMode"]]) return NO;
    NSFileManager *fm=[NSFileManager defaultManager];
    NSArray *entries=[fm contentsOfDirectoryAtPath:taskPath error:NULL], *b=[fm contentsOfDirectoryAtPath:beforePath error:NULL], *e=[fm contentsOfDirectoryAtPath:editsPath error:NULL];
    if (entries==nil || [entries count]!=(journalPresent ? 4U : 3U) || (journalPresent && ![entries containsObject:@"active-edits.plist"]) || ![entries containsObject:@"task.plist"] || ![entries containsObject:@"before"] || ![entries containsObject:@"edits"] ||
        b==nil || [b count]!=0U || e==nil || [e count]!=0U || ![bytes isEqualToData:PCLedgerReadBoundRegularFile(manifestPath)]) return NO;
    if (lstat([taskPath fileSystemRepresentation],&again)!=0 || !PCLedgerSameStat(&task,&again) ||
        lstat([beforePath fileSystemRepresentation],&again)!=0 || !PCLedgerSameStat(&before,&again) ||
        lstat([editsPath fileSystemRepresentation],&again)!=0 || !PCLedgerSameStat(&edits,&again) ||
        (journalPresent ? (lstat([journalPath fileSystemRepresentation],&again)!=0 || !PCLedgerSameStat(&journal,&again) || ![PCLedgerReadBoundArrayPropertyList(journalPath) isEqual:[NSArray array]]) : (lstat([journalPath fileSystemRepresentation],&journal)==0 || errno!=ENOENT))) return NO;
    return YES;
}

- (BOOL)beginTaskWithName:(NSString *)name error:(NSError **)error
{
    return [self beginTaskWithName:name
                       identifier:nil
                            error:error];
}

- (BOOL)beginTaskWithName:(NSString *)name
               identifier:(NSString *)identifier
                    error:(NSError **)error
{
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (_currentTaskPath != nil)
        return [self revalidateCurrentTaskAuthority:error];

    NSString *workspaceFolder =
        [PCWorkspaceIdentity
            historyRootForWorkspaceRoot:_workspaceRoot
                                  error:error];

    if ([workspaceFolder length] == 0)
        return NO;

    /* The workspace-history owner, not an individual task, allocates TASK.
     * A supplied authoritative task identity is transported unchanged. */
    NSString *taskID=([identifier length]>0 ? identifier :
        PCIdentityMintAtRoot(@"TASK",workspaceFolder));
    if (!PCLedgerSafeIdentifier(taskID)) {
        if (error != NULL)
            *error=PCLedgerError(45,@"The Change Ledger task identifier is invalid or could not be durably reserved.");
        return NO;
    }

    NSString *tasksRoot = [self workspaceTasksRoot];

    NSString *taskPath =
        [tasksRoot stringByAppendingPathComponent:taskID];

    NSString *beforePath =
        [taskPath stringByAppendingPathComponent:@"before"];

    NSString *editsPath =
        [taskPath stringByAppendingPathComponent:@"edits"];

    NSFileManager *fm = [NSFileManager defaultManager];

    /* Rev5 closure S5 (W1-18-005): creation is exclusive.  A supplied identifier can name a task this workspace already retains
     * (the same agent task after a restart).  Its manifest and active-edit journal are never overwritten: a valid retained task
     * is adopted read-only exactly as -loadTaskWithIdentifier: does (interrupted-revert recovery stays the fenced method); a
     * damaged one is refused for reconciliation; only interrupted-creation residue is created over. */
    {
        struct stat existing;
        if (lstat([taskPath fileSystemRepresentation], &existing) == 0) {
            if (!PCLedgerTaskPathIsCreationResidue(fm, taskPath)) {
                if ([self taskPathIsIncompleteBirth:taskPath identifier:taskID journalPresent:NO]) {
                    PCLineageOwner *owner=([_taskBindingDelegate respondsToSelector:@selector(lineageOwner)] ? [_taskBindingDelegate lineageOwner] : nil);
                    const pc_ln_lease *lease=(const pc_ln_lease *)[owner lineageLeaseHandle]; pc_s12_state state=PC_S12_DAMAGED;
                    if (_taskBindingDelegate==nil || ![_taskBindingDelegate respondsToSelector:@selector(boundLedgerTaskState:)] ||
                        ![_executionFenceLineageIdentifier isEqual:taskID] || ![[owner lineageIdentifier] isEqual:taskID] ||
                        lease==NULL || pc_ln_fence_check(lease)!=PC_LN_OK || ![self requireCurrentExecutionEpoch:error] ||
                        ([_taskBindingDelegate boundLedgerTaskState:&state],state!=PC_S12_BORN) ||
                        ![self taskPathIsIncompleteBirth:taskPath identifier:taskID journalPresent:NO] || pc_ln_fence_check(lease)!=PC_LN_OK) {
                        if (error) *error=PCLedgerDivergenceError(127,@"The incomplete first task cannot be safely bound; its retained manifest was preserved.",NO,NO);
                        return NO;
                    }
                    NSString *journal=[taskPath stringByAppendingPathComponent:@"active-edits.plist"];
                    NSData *data=[NSPropertyListSerialization dataFromPropertyList:[NSArray array] format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
                    NSString *stageTemplate=[tasksRoot stringByAppendingPathComponent:@".pantheon-task-birth-XXXXXX"];
                    char *stage=strdup([stageTemplate fileSystemRepresentation]);
                    BOOL ok=(stage!=NULL), linked=NO; int fd=-1; struct stat created,named; size_t done=0U;
                    memset(&created,0,sizeof(created));
                    pc_mj_labelled_enter();
                    if (ok) fd=mkstemp(stage);
                    ok=(fd>=0 && fstat(fd,&created)==0 && S_ISREG(created.st_mode) && data!=nil);
                    while (ok && done<[data length]) { ssize_t n=write(fd,(const unsigned char *)[data bytes]+done,[data length]-done); if (n<0 && errno==EINTR) continue; if (n<=0) { ok=NO; break; } done+=(size_t)n; }
                    if (ok && pc_ln_durable_sync(fd)!=0) ok=NO;
                    state=PC_S12_DAMAGED;
                    if (ok && (![self taskPathIsIncompleteBirth:taskPath identifier:taskID journalPresent:NO] || ![self requireCurrentExecutionEpoch:NULL] || pc_ln_fence_check(lease)!=PC_LN_OK ||
                        ([_taskBindingDelegate boundLedgerTaskState:&state],state!=PC_S12_BORN) || lstat(stage,&named)!=0 || !S_ISREG(named.st_mode) ||
                        named.st_dev!=created.st_dev || named.st_ino!=created.st_ino)) ok=NO;
                    if (ok && link(stage,[journal fileSystemRepresentation])==0) { linked=YES; pc_mj_note(PC_MJ_WRITE,[journal fileSystemRepresentation]); } else ok=NO;
                    if (stage!=NULL && lstat(stage,&named)==0 && named.st_dev==created.st_dev && named.st_ino==created.st_ino) (void)unlink(stage);
                    if (ok && (pc_df_confirm_parent_directory([journal fileSystemRepresentation])!=0 ||
                        lstat([journal fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) || named.st_dev!=created.st_dev || named.st_ino!=created.st_ino ||
                        ![data isEqualToData:PCLedgerReadBoundRegularFile(journal)] || ![self requireCurrentExecutionEpoch:NULL] || pc_ln_fence_check(lease)!=PC_LN_OK)) ok=NO;
                    if (fd>=0 && close(fd)!=0) ok=NO;
                    pc_mj_labelled_leave(); free(stage);
                    if (!ok) { if (error) *error=PCLedgerDivergenceError(127,(linked ? @"The task journal may be visible but could not be confirmed; retained records were preserved for reconciliation." : @"The incomplete task journal could not be created; retained records were preserved for reconciliation."),NO,NO); return NO; }
                    state=PC_S12_DAMAGED;
                    if (([_taskBindingDelegate boundLedgerTaskState:&state],state!=PC_S12_BORN) || ![self requireCurrentExecutionEpoch:NULL] || pc_ln_fence_check(lease)!=PC_LN_OK ||
                        ![_taskBindingDelegate changeLedger:self willPublishNewTask:taskID error:error]) return NO;
                    NSMutableArray *written=[NSMutableArray arrayWithObject:journal];
                    if ([_taskBindingDelegate respondsToSelector:@selector(changeLedger:bindingMutationRecordsForTask:)]) {
                        NSArray *binding=[_taskBindingDelegate changeLedger:self bindingMutationRecordsForTask:taskID];
                        if ([binding isKindOfClass:[NSArray class]]) [written addObjectsFromArray:binding];
                    }
                    [_taskBindingRecords release]; _taskBindingRecords=[written copy];
                    [_currentTaskPath release]; _currentTaskPath=[taskPath copy];
                    [_currentTaskIdentifier release]; _currentTaskIdentifier=[taskID copy];
                    [_activeEditIdentifiers removeAllObjects]; return YES;
                }
                [_taskBindingRecords release];
                _taskBindingRecords = nil;
                if ([self loadTaskWithIdentifier:taskID error:NULL]) {
                    pc_s12_state bindingState=PC_S12_DAMAGED;
                    PCLineageOwner *owner=([_taskBindingDelegate respondsToSelector:@selector(lineageOwner)] ? [_taskBindingDelegate lineageOwner] : nil);
                    const pc_ln_lease *lease=(const pc_ln_lease *)[owner lineageLeaseHandle];
                    if ([_taskBindingDelegate respondsToSelector:@selector(boundLedgerTaskState:)]) {
                        (void)[_taskBindingDelegate boundLedgerTaskState:&bindingState];
                        if (bindingState==PC_S12_BORN) {
                            NSString *journal=[taskPath stringByAppendingPathComponent:@"active-edits.plist"];
                            NSData *bytes=PCLedgerReadBoundRegularFile(journal);
                            if (![_executionFenceLineageIdentifier isEqual:taskID] || ![[owner lineageIdentifier] isEqual:taskID] || lease==NULL ||
                                pc_ln_fence_check(lease)!=PC_LN_OK || ![self requireCurrentExecutionEpoch:NULL] ||
                                ![self taskPathIsIncompleteBirth:taskPath identifier:taskID journalPresent:YES] || bytes==nil ||
                                !PCLedgerConfirmExistingFile(journal) || pc_df_confirm_parent_directory([journal fileSystemRepresentation])!=0 ||
                                ![bytes isEqualToData:PCLedgerReadBoundRegularFile(journal)] || ![self requireCurrentExecutionEpoch:NULL] || pc_ln_fence_check(lease)!=PC_LN_OK) {
                                [_currentTaskPath release]; _currentTaskPath=nil; [_currentTaskIdentifier release]; _currentTaskIdentifier=nil; [_activeEditIdentifiers removeAllObjects];
                                if (error) *error=PCLedgerDivergenceError(127,@"The existing first task journal cannot be confirmed; retained records were preserved.",NO,NO);
                                return NO;
                            }
                        }
                    }
                    if (_taskBindingDelegate != nil &&
                        ![_taskBindingDelegate changeLedger:self willPublishNewTask:taskID error:error]) {
                        NSError *refusal = (error != NULL ? *error : nil);
                        [_currentTaskPath release]; _currentTaskPath = nil;
                        [_currentTaskIdentifier release]; _currentTaskIdentifier = nil;
                        [_activeEditIdentifiers removeAllObjects];
                        if (error != NULL && ![[[refusal userInfo] objectForKey:@"binding_proven_unbound"] boolValue]) {
                            NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(127,
                                @"The retained task binding could not be confirmed; its exact task is preserved for reconciliation.", NO, NO) userInfo]];
                            [facts setObject:taskID forKey:@"task_identifier"];
                            if ([[refusal userInfo] objectForKey:@"binding_record_path"] != nil)
                                [facts setObject:[[refusal userInfo] objectForKey:@"binding_record_path"] forKey:@"binding_record_path"];
                            *error = [NSError errorWithDomain:PCChangeLedgerErrorDomain code:127 userInfo:facts];
                        }
                        return NO;
                    }
                    NSArray *written=(_taskBindingDelegate != nil && [_taskBindingDelegate respondsToSelector:@selector(changeLedger:bindingMutationRecordsForTask:)] ? [_taskBindingDelegate changeLedger:self bindingMutationRecordsForTask:taskID] : nil);
                    _taskBindingRecords=([written isKindOfClass:[NSArray class]] ? [written copy] : [[NSArray alloc] init]);
                    return YES;
                }
                if (error != NULL)
                    *error = PCLedgerDivergenceError(127, [NSString stringWithFormat:
                        @"Retained task %@ already exists and is damaged (its manifest or active-edit journal is missing or invalid); it was not overwritten. Reconciliation is required.", taskID], NO, NO);
                return NO;
            }
        } else if (errno != ENOENT) {
            if (error != NULL)
                *error = PCLedgerError(3, @"Unable to examine the retained task location; no task was created.");
            return NO;
        }
    }

    if (![fm createDirectoryAtPath:beforePath
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    if (![fm createDirectoryAtPath:editsPath
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    NSDictionary *workspaceManifest =
        [NSDictionary dictionaryWithObjectsAndKeys:
            _workspaceRoot, @"workspaceRoot",
            _workspaceIdentifier, @"workspaceIdentifier",
            [NSDate date], @"lastUsed",
            nil];

    if (!PCDurableWriteObject(workspaceManifest, [workspaceFolder
                stringByAppendingPathComponent:@"workspace.plist"])) {
        if (error != NULL)
            *error = PCLedgerError(2,
                @"Unable to write workspace history manifest.");
        return NO;
    }

    NSString *permissionMode =
        [[NSUserDefaults standardUserDefaults]
            stringForKey:@"PantheonCode.PermissionMode"];

    if (![permissionMode isEqualToString:@"LOW"] &&
        ![permissionMode isEqualToString:@"MEDIUM"] &&
        ![permissionMode isEqualToString:@"HIGH"]) {
        permissionMode = @"MEDIUM";
    }

    NSDictionary *taskManifest =
        [NSDictionary dictionaryWithObjectsAndKeys:
            (name != nil ? name : @"Untitled Agent Task"), @"name",
            taskID, @"taskIdentifier",
            [NSDate date], @"created",
            _workspaceRoot, @"workspaceRoot",
            permissionMode, @"permissionMode",
            nil];

    NSString *taskManifestPath =
        [taskPath stringByAppendingPathComponent:@"task.plist"];
    NSString *activeJournalPath =
        [taskPath stringByAppendingPathComponent:@"active-edits.plist"];

    if (!PCDurableWriteObject(taskManifest, taskManifestPath)) {
        if (error != NULL)
            *error = PCLedgerError(3,
                @"Unable to write task manifest.");
        return NO;
    }

    NSArray *initialActive = [NSArray array];
    if (!PCDurableWriteObject(initialActive, activeJournalPath)) {
        if (error) *error=PCLedgerDivergenceError(104,@"The initial active-edit journal could not be confirmed; the retained task manifest was preserved for reconciliation.",NO,NO);
        return NO;
    }

    /* The owning lineage's binding must name this task before any edit can be retained under it. */
    if (_taskBindingDelegate != nil &&
        ![_taskBindingDelegate changeLedger:self willPublishNewTask:taskID error:error]) {
        /* Delete only when the binding owner proves this task is unbound.  An uncertain or visible binding must retain its target. */
        NSError *refusal = (error != NULL ? *error : nil);
        if (![[[refusal userInfo] objectForKey:@"binding_proven_unbound"] boolValue]) {
            if (error != NULL) {
                NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(127,
                    @"The task binding could not be established; the retained task was preserved for reconciliation.", NO, NO) userInfo]];
                [facts setObject:taskID forKey:@"task_identifier"];
                if ([[refusal userInfo] objectForKey:@"binding_record_path"] != nil)
                    [facts setObject:[[refusal userInfo] objectForKey:@"binding_record_path"] forKey:@"binding_record_path"];
                *error = [NSError errorWithDomain:PCChangeLedgerErrorDomain code:127 userInfo:facts];
            }
            return NO;
        }
        if (![fm removeItemAtPath:taskPath error:NULL] && [fm fileExistsAtPath:taskPath]) {
            if (error != NULL)
                *error = PCLedgerDivergenceError(127,
                    @"The lineage refused to bind a new Change Ledger task and the unbound task could not be removed. Reconciliation is required.",
                    NO, NO);
        } else if (error != NULL) {
            *error = refusal;
        }
        return NO;
    }
    [_taskBindingRecords release];
    NSMutableArray *createdRecords=[NSMutableArray arrayWithObjects:[workspaceFolder stringByAppendingPathComponent:@"workspace.plist"],taskManifestPath,activeJournalPath,nil];
    if (_taskBindingDelegate != nil && [_taskBindingDelegate respondsToSelector:@selector(changeLedger:bindingMutationRecordsForTask:)]) {
        NSArray *written = [_taskBindingDelegate changeLedger:self bindingMutationRecordsForTask:taskID];
        if ([written isKindOfClass:[NSArray class]]) [createdRecords addObjectsFromArray:written];
    }
    _taskBindingRecords=[createdRecords copy];

    /* Only publish same-process authority after both governing records exist. */
    [_currentTaskPath release];
    _currentTaskPath = [taskPath copy];

    [_currentTaskIdentifier release];
    _currentTaskIdentifier = [taskID copy];

    [_activeEditIdentifiers removeAllObjects];
    return YES;
}

- (BOOL)loadTaskWithIdentifier:(NSString *)identifier
                         error:(NSError **)error
{
    if (!PCLedgerSafeIdentifier(identifier)) {
        if (error != NULL)
            *error = PCLedgerError(22,
                @"No valid retained task identifier was supplied.");
        return NO;
    }

    NSString *taskPath =
        [[self workspaceTasksRoot]
            stringByAppendingPathComponent:identifier];

    NSString *manifestPath =
        [taskPath stringByAppendingPathComponent:@"task.plist"];

    NSDictionary *manifest =
        [self validatedTaskManifestAtPath:manifestPath
                       expectedIdentifier:identifier
                                    error:error];

    if (manifest == nil)
        return NO;

    /* load is strictly read-only.  Interrupted revert
     * recovery can change workspace bytes and retained records, so it is
     * performed only by the explicit fenced method below. */

    NSArray *active =
        [self validatedActiveEditIdentifiersForTaskPath:taskPath
                                               expected:nil
                                                  error:error];
    if (active == nil)
        return NO;

    [_taskBindingRecords release]; _taskBindingRecords=nil;
    [_currentTaskPath release];
    _currentTaskPath = [taskPath copy];

    [_currentTaskIdentifier release];
    _currentTaskIdentifier = [identifier copy];

    [_activeEditIdentifiers removeAllObjects];
    [_activeEditIdentifiers addObjectsFromArray:active];

    return YES;
}


/* Admit only a current-format interrupted revert that explains the otherwise
 * inconsistent active metadata. Recovery itself remains the existing engine. */
/* Read-only admission mirrors the explicit fenced recovery proof; confirmation is reserved for the action. */
- (BOOL)recoveryAdmissionForTaskIdentifier:(NSString *)identifier confirm:(BOOL)confirm settledOnly:(BOOL)settledOnly journal:(NSArray **)validatedJournal
{
    NSString *taskPath; NSDictionary *manifest, *intent=nil, *records; NSArray *journal, *expected, *entries;
    NSFileManager *fm=[NSFileManager defaultManager];
    NSMutableSet *seen=[NSMutableSet set], *affected=[NSMutableSet set];
    NSUInteger intentCount=0U; BOOL explained=NO;
    if (validatedJournal!=NULL) *validatedJournal=nil;
    if (!PCLedgerSafeIdentifier(identifier)) return NO;
    taskPath = [[self workspaceTasksRoot] stringByAppendingPathComponent:identifier];
    manifest = [self validatedTaskManifestAtPath:[taskPath stringByAppendingPathComponent:@"task.plist"] expectedIdentifier:identifier error:NULL];
    journal = PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"]);
    if (manifest == nil || journal == nil) return NO;
    for (NSString *container in [NSArray arrayWithObjects:@"revert-operations", @"checkpoint-reverts", nil]) {
        NSString *root = [taskPath stringByAppendingPathComponent:container]; struct stat rootStat;
        if (lstat([root fileSystemRepresentation], &rootStat) != 0) { if (errno == ENOENT) continue; return NO; }
        if (!S_ISDIR(rootStat.st_mode)) return NO;
        NSArray *names = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (names == nil) return NO;
        for (NSString *name in names) {
            NSString *operationPath = [root stringByAppendingPathComponent:name]; struct stat operationStat;
            int issued=PCIdentityIssuedAtRoot(@"REVERTOP",taskPath,name);
            if (issued<0) return NO;
            if (issued==0) continue;
            if (lstat([operationPath fileSystemRepresentation], &operationStat) != 0 || !S_ISDIR(operationStat.st_mode)) return NO;
            NSString *path = [operationPath stringByAppendingPathComponent:@"intent.plist"]; struct stat sb;
            if (lstat([path fileSystemRepresentation], &sb) != 0) {
                if (errno==ENOENT && (!confirm || pc_df_confirm_parent_directory([path fileSystemRepresentation])==0) && lstat([operationPath fileSystemRepresentation],&sb)==0 && S_ISDIR(sb.st_mode) && sb.st_dev==operationStat.st_dev && sb.st_ino==operationStat.st_ino && lstat([path fileSystemRepresentation],&sb)!=0 && errno==ENOENT) continue;
                return NO;
            }
            NSData *bytes=PCLedgerReadBoundRegularFile(path);
            NSDictionary *candidate=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            if (![self revertIntentHasValidStructure:candidate taskPath:taskPath]) return NO;
            if ([[candidate objectForKey:@"state"] isEqual:@"COMMITTED"]) {
                if ((confirm && (pc_df_sync_file([path fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([path fileSystemRepresentation])!=0)) || ![bytes isEqual:PCLedgerReadBoundRegularFile(path)]) return NO;
                continue;
            }
            if (++intentCount!=1U) return NO;
            intent=candidate;
        }
    }
    if (settledOnly) {
        if (intentCount!=0U || ![journal isEqual:PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"])]) return NO;
        if (validatedJournal!=NULL) *validatedJournal=journal;
        return YES;
    }
    if (intentCount != 1U || ![[intent objectForKey:@"schema_id"] isEqual:@"pantheon.changeledger.revert-intent.v1"] ||
        ![[intent objectForKey:@"state"] isEqual:@"STARTED"] || ![[intent objectForKey:@"taskIdentifier"] isEqual:identifier] ||
        ![[intent objectForKey:@"ownerProcessIdentifier"] isKindOfClass:[NSNumber class]] ||
        [[intent objectForKey:@"ownerProcessIdentifier"] intValue] <= 0 ||
        ![[intent objectForKey:@"ownerProcessIncarnation"] isKindOfClass:[NSString class]] ||
        [[intent objectForKey:@"ownerProcessIncarnation"] length] == 0U ||
        PCLedgerIntentOwnedByThisProcess(intent) ||
        (!confirm && (kill((pid_t)[[intent objectForKey:@"ownerProcessIdentifier"] intValue],0)==0 || errno!=ESRCH)) ||
        ![[NSArray arrayWithObjects:@"revert_last_edit", @"revert_file", @"revert_task", @"revert_checkpoint", nil] containsObject:[intent objectForKey:@"kind"]]) return NO;
    records = [intent objectForKey:@"originalLedgerRecords"]; expected = [intent objectForKey:@"expectedActiveEdits"]; entries = [intent objectForKey:@"entries"];
    if (![records isKindOfClass:[NSDictionary class]] || ![[records objectForKey:@"active-edits.plist"] isEqual:journal] ||
        ![expected isKindOfClass:[NSArray class]] || ![entries isKindOfClass:[NSArray class]] || [entries count] == 0U ||
        ([records objectForKey:@"task.plist"] != nil && ![[records objectForKey:@"task.plist"] isEqual:manifest])) return NO;
    for (id entry in entries) {
        NSString *relative = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"relativePath"] : nil);
        if (!PCLedgerRelativePathLexicallySafe(relative) || [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil ||
            [affected containsObject:relative] || ![[entry objectForKey:@"preState"] isKindOfClass:[NSString class]] ||
            [[entry objectForKey:@"preState"] length] == 0U || ![[entry objectForKey:@"targetState"] isKindOfClass:[NSString class]] ||
            [[entry objectForKey:@"targetState"] length] == 0U) return NO;
        [affected addObject:relative];
    }
    for (id editID in journal) {
        NSString *key, *relative; NSDictionary *current, *original;
        if (!PCLedgerSafeIdentifier(editID) || [seen containsObject:editID]) return NO;
        [seen addObject:editID];
        key = [[@"edits" stringByAppendingPathComponent:editID] stringByAppendingPathComponent:@"edit.plist"];
        current = PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:key]); original = [records objectForKey:key];
        relative = [current objectForKey:@"relativePath"];
        if (![current isKindOfClass:[NSDictionary class]] || ![[current objectForKey:@"editIdentifier"] isEqual:editID] ||
            !PCLedgerRelativePathLexicallySafe(relative) || [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil ||
            ([current objectForKey:@"originalSHA256"] != nil && ![[current objectForKey:@"originalSHA256"] isKindOfClass:[NSString class]]) ||
            ([current objectForKey:@"resultSHA256"] != nil && ![[current objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]]) ||
            ([current objectForKey:@"reverted"] != nil && ![[current objectForKey:@"reverted"] isKindOfClass:[NSNumber class]])) return NO;
        if (original != nil && (![original isKindOfClass:[NSDictionary class]] ||
            ![[original objectForKey:@"editIdentifier"] isEqual:editID] || !PCLedgerRelativePathLexicallySafe([original objectForKey:@"relativePath"]) ||
            ([original objectForKey:@"originalSHA256"] != nil && ![[original objectForKey:@"originalSHA256"] isKindOfClass:[NSString class]]) ||
            ([original objectForKey:@"resultSHA256"] != nil && ![[original objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]]) ||
            ([original objectForKey:@"reverted"] != nil && ![[original objectForKey:@"reverted"] isKindOfClass:[NSNumber class]]))) return NO;
        if (![expected containsObject:editID]) {
            if (![original isKindOfClass:[NSDictionary class]] || ![affected containsObject:relative] || [[original objectForKey:@"reverted"] boolValue]) return NO;
            if ([[current objectForKey:@"reverted"] boolValue]) {
                NSMutableDictionary *a = [NSMutableDictionary dictionaryWithDictionary:current], *b = [NSMutableDictionary dictionaryWithDictionary:original];
                [a removeObjectForKey:@"reverted"]; [a removeObjectForKey:@"revertedAt"];
                [b removeObjectForKey:@"reverted"]; [b removeObjectForKey:@"revertedAt"];
                if (![a isEqual:b]) return NO;
                explained = YES;
            } else if (![current isEqual:original]) return NO;
        } else if ([[current objectForKey:@"reverted"] boolValue] || (original != nil && ![current isEqual:original])) return NO;
    }
    { NSMutableArray *subset = [NSMutableArray array];
      for (id editID in journal) if ([expected containsObject:editID]) [subset addObject:editID];
      if (![subset isEqual:expected] || !explained) return NO; }
    for (id key in records) {
        if ([key isEqual:@"active-edits.plist"] || [key isEqual:@"task.plist"]) continue;
        BOOL allowed = NO;
        for (id editID in journal) if (![expected containsObject:editID] && [key isEqual:[[@"edits" stringByAppendingPathComponent:editID] stringByAppendingPathComponent:@"edit.plist"]]) allowed = YES;
        if (!allowed) return NO;
    }
    if (![journal isEqual:PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"])]) return NO;
    if (validatedJournal!=NULL) *validatedJournal=journal;
    return YES;
}

- (BOOL)loadTaskForRecoveryWithIdentifier:(NSString *)identifier error:(NSError **)error
{ return [self loadTaskForRecoveryWithIdentifier:identifier mutationRecords:nil error:error]; }

- (BOOL)loadTaskForRecoveryWithIdentifier:(NSString *)identifier mutationRecords:(NSMutableArray *)records error:(NSError **)error
{
    NSError *strictError=nil; NSString *taskPath;
    NSMutableArray *effects=(records!=nil ? records : [NSMutableArray array]);
    if (![self requireCurrentExecutionEpoch:error] || !PCLedgerSafeIdentifier(identifier)) return NO;
    [_currentTaskPath release]; _currentTaskPath=nil;
    [_currentTaskIdentifier release]; _currentTaskIdentifier=nil;
    [_activeEditIdentifiers removeAllObjects];
    if ([self loadTaskWithIdentifier:identifier error:&strictError]) {
        if ([self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:effects]) return YES;
        [_currentTaskPath release]; _currentTaskPath=nil;
        [_currentTaskIdentifier release]; _currentTaskIdentifier=nil;
        [_activeEditIdentifiers removeAllObjects];
        return NO;
    }
    if (![self recoveryAdmissionForTaskIdentifier:identifier confirm:YES settledOnly:NO journal:NULL]) {
        if (error!=NULL) *error=(strictError ?: PCLedgerError(41,@"Retained task recovery admission could not be established."));
        return NO;
    }
    taskPath=[[self workspaceTasksRoot] stringByAppendingPathComponent:identifier];
    { NSString *conflictPath=nil;
      NSArray *unresolved=[self recoverInterruptedRevertOperationsAtTaskPath:taskPath conflictPath:&conflictPath mutationRecords:effects];
      if ([unresolved count]!=0U) { if (error) *error=PCLedgerErrorWithEffects(PCLedgerRecoveryFailure(unresolved,conflictPath),[NSArray array],[NSArray array],effects); return NO; }
      BOOL loaded=[self loadTaskWithIdentifier:identifier error:error];
      if (!loaded && error && *error!=nil) *error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],effects);
      return loaded; }
}

- (BOOL)recoverInterruptedRevertOperationsForCurrentTask:(NSError **)error
{ NSMutableArray *effects=[NSMutableArray array]; return [self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:effects]; }

- (BOOL)recoverInterruptedRevertOperationsForCurrentTask:(NSError **)error mutationRecords:(NSMutableArray *)effects
{
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (_currentTaskPath == nil || _currentTaskIdentifier == nil) return YES;

    NSString *conflictPath=nil;
    NSArray *unresolvedOperations = [self recoverInterruptedRevertOperationsAtTaskPath:_currentTaskPath conflictPath:&conflictPath mutationRecords:effects];

    if ([unresolvedOperations count]>0U) {
        if (error) *error=PCLedgerErrorWithEffects(PCLedgerRecoveryFailure(unresolvedOperations,conflictPath),[NSArray array],[NSArray array],(effects?:[NSArray array]));
        return NO;
    }

    /* Re-read everything the recovery may have rewritten before returning
     * mutation authority to the caller. */
    NSString *manifestPath =
        [_currentTaskPath stringByAppendingPathComponent:@"task.plist"];
    NSDictionary *manifest =
        [self validatedTaskManifestAtPath:manifestPath
                       expectedIdentifier:_currentTaskIdentifier
                                    error:error];
    if (manifest == nil) { if(error && *error)*error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],(effects?:[NSArray array])); return NO; }

    NSArray *active =
        [self validatedActiveEditIdentifiersForTaskPath:_currentTaskPath
                                               expected:nil
                                                  error:error];
    if (active == nil) { if(error && *error)*error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],(effects?:[NSArray array])); return NO; }
    [_activeEditIdentifiers removeAllObjects];
    [_activeEditIdentifiers addObjectsFromArray:active];

    return YES;
}

/* Rev5 closure S5 (W1-18-006): what an interrupted -beginTaskWithName: leaves before task.plist exists: the task directory with
 * (at most) its empty before/ and edits/ subdirectories, in the order they are created.  Anything else is not creation residue. */
static BOOL PCLedgerEntriesAreCreationResidue(NSArray *entries, NSArray *beforeEntries, NSArray *editsEntries)
{
    NSUInteger i;
    if (entries == nil || [entries count] > 2U) return NO;
    for (i = 0U; i < [entries count]; i++) {
        NSString *entry = [entries objectAtIndex:i];
        if (![entry isEqualToString:@"before"] && ![entry isEqualToString:@"edits"]) return NO;
    }
    if ([entries containsObject:@"before"] && (beforeEntries == nil || [beforeEntries count] != 0U)) return NO;
    if ([entries containsObject:@"edits"] && (editsEntries == nil || [editsEntries count] != 0U)) return NO;
    return YES;
}

static BOOL PCLedgerTaskPathIsCreationResidue(NSFileManager *fm, NSString *taskPath)
{
    return PCLedgerEntriesAreCreationResidue([fm contentsOfDirectoryAtPath:taskPath error:NULL],
        [fm contentsOfDirectoryAtPath:[taskPath stringByAppendingPathComponent:@"before"] error:NULL],
        [fm contentsOfDirectoryAtPath:[taskPath stringByAppendingPathComponent:@"edits"] error:NULL]);
}

- (NSString *)mostRecentTaskIdentifier
{
    return [self mostRecentTaskIdentifierWithError:NULL];
}

/* G5C9 CD-9: the most recent retained task is selected only from an UNDAMAGED task store.  A task whose manifest is present
 * but invalid, a task directory with retained edits and no manifest, or an unreadable tasks root is reported (nil + error)
 * instead of being skipped, so an older task can never silently become the revertible "most recent" one.  A task directory
 * holding nothing but its empty edits directory is the residue of an interrupted creation (no edit was ever retained under
 * it) and carries no authority. */
- (NSString *)mostRecentTaskIdentifierWithError:(NSError **)error
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *tasksRoot = [self workspaceTasksRoot];
    NSArray *names = nil;
    struct stat rootStat;

    if (error != NULL) *error = nil;
    if ([tasksRoot length] == 0U) return nil;
    if (lstat([tasksRoot fileSystemRepresentation], &rootStat) != 0) {
        if (errno == ENOENT) return nil;                                        /* no task was ever retained */
        if (error != NULL) *error = PCLedgerDivergenceError(127, @"The retained task store cannot be examined; Changes authority is unavailable until it is reconciled.", NO, NO);
        return nil;
    }
    names = [fm contentsOfDirectoryAtPath:tasksRoot error:NULL];
    if (names == nil) {
        if (error != NULL) *error = PCLedgerDivergenceError(127, @"The retained task store cannot be listed; Changes authority is unavailable until it is reconciled.", NO, NO);
        return nil;
    }

    NSString *bestIdentifier = nil;
    BOOL ambiguous=NO, foundCurrent=NO;
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if ([name hasPrefix:@"."]) continue;
        NSString *taskPath = [tasksRoot stringByAppendingPathComponent:name];
        NSString *manifestPath = [[taskPath stringByAppendingPathComponent:@"task.plist"] stringByStandardizingPath];
        struct stat manifestStat;
        NSDictionary *manifest = nil;
        if (lstat([manifestPath fileSystemRepresentation], &manifestStat) != 0 && errno == ENOENT) {
            if (PCLedgerTaskPathIsCreationResidue(fm, taskPath))
                continue;                                                       /* interrupted creation: no authority */
        } else {
            manifest = [self validatedTaskManifestAtPath:manifestPath expectedIdentifier:name error:NULL];
        }
        if (manifest == nil) {
            if (error != NULL)
                *error = PCLedgerDivergenceError(127, [NSString stringWithFormat:
                    @"Retained task %@ is damaged (its manifest is missing or invalid); no older task is treated as the most recent. Reconciliation is required.", name], NO, NO);
            return nil;
        }

        if ([self taskPathIsIncompleteBirth:taskPath identifier:name journalPresent:NO]) {
            if (error!=NULL) {
                NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(127,@"The retained task's first publication is incomplete; its identity is preserved for recovery.",NO,NO) userInfo]];
                [info setObject:name forKey:@"task_identifier"];
                *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:127 userInfo:info];
            }
            return nil;
        }
        NSArray *journal=PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"]);
        NSMutableSet *journalIDs=[NSMutableSet set]; BOOL journalValid=[journal isKindOfClass:[NSArray class]];
        for (id editID in journal) {
            if (!PCLedgerSafeIdentifier(editID) || [journalIDs containsObject:editID]) { journalValid=NO; break; }
            [journalIDs addObject:editID];
        }
        if (!journalValid) {
            if (error!=NULL) {
                NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(127,@"The retained task journal is unavailable or damaged; its identity is preserved for reconciliation.",NO,NO) userInfo]];
                [info setObject:name forKey:@"task_identifier"];
                *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:127 userInfo:info];
            }
            return nil;
        }
        if ([name isEqual:_currentTaskIdentifier]) foundCurrent=YES;
        if (bestIdentifier!=nil) ambiguous=YES;
        else bestIdentifier=name;
    }
    if (foundCurrent) return _currentTaskIdentifier;
    if (ambiguous) {
        if (error!=NULL) *error=PCLedgerDivergenceError(127,@"Current Changes task identity is unavailable; retained task history remains readable.",NO,NO);
        return nil;
    }
    return bestIdentifier;
}



/* IR1 TD-4: an edit directory whose edit.plist is present but unreadable is REPORTED (metadataUnreadable) instead of being
 * dropped; an unreadable edits directory is reported the same way.  Absent edits directory = no edits. */
- (NSArray *)currentTaskEditSummaries
{
    if (_currentTaskPath == nil) return [NSArray array];

    NSString *root = [self editsRoot];
    NSArray *names = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:root error:NULL];
    NSMutableArray *edits = [NSMutableArray array];
    NSMutableArray *unreadable = [NSMutableArray array];
    NSEnumerator *enumerator = nil;
    NSString *name = nil;
    BOOL rootIsDirectory = NO;

    if (names == nil && [[NSFileManager defaultManager] fileExistsAtPath:root isDirectory:&rootIsDirectory]) {
        [unreadable addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            @"", @"editIdentifier", root, @"metadataPath", [NSNumber numberWithBool:YES], @"metadataUnreadable",
            @"EDITS_DIRECTORY_UNREADABLE", @"reason", nil]];
        return unreadable;
    }
    enumerator = [names objectEnumerator];
    while ((name = [enumerator nextObject]) != nil) {
        if ([name hasPrefix:@"."]) continue;
        NSString *editPath = [root stringByAppendingPathComponent:name];
        BOOL isDirectory = NO;
        if (![[NSFileManager defaultManager] fileExistsAtPath:editPath isDirectory:&isDirectory] || !isDirectory) continue;
        NSString *metadataPath = [[editPath stringByAppendingPathComponent:@"edit.plist"] stringByStandardizingPath];
        NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(metadataPath);
        if (PCLedgerPresentationEdit(metadata,name)) [edits addObject:metadata];
        else [unreadable addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            name, @"editIdentifier", metadataPath, @"metadataPath", [NSNumber numberWithBool:YES], @"metadataUnreadable",
            @"EDIT_METADATA_UNREADABLE", @"reason", nil]];
    }

    [edits sortUsingFunction:PCLedgerCompareEditMetadata context:NULL];
    [edits addObjectsFromArray:unreadable];
    return edits;
}

/* IR1 T-04: bounded line diff of the retained original against the current workspace bytes: common leading and trailing
 * lines are elided; at most PCLedgerTaskDiffMaxBytes of output.  nil when either side is not decodable text. */
static const NSUInteger PCLedgerTaskDiffMaxBytes = 64U * 1024U;

static BOOL PCLedgerAppendDiffPiece(NSMutableData *output, NSString *piece)
{
    static const char marker[]="\n… [diff truncated]\n";
    NSData *bytes=[piece dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger limit=PCLedgerTaskDiffMaxBytes, markerLength=sizeof(marker)-1U, available;
    if (bytes==nil) return NO;
    if ([bytes length]<=limit-[output length]) { [output appendData:bytes]; return YES; }
    if ([output length]>limit-markerLength)
        [output setLength:pc_ts_utf8_safe_prefix_length([output bytes],limit-markerLength)];
    available=limit-markerLength-[output length];
    if (available>0U) [output appendBytes:[bytes bytes] length:pc_ts_utf8_safe_prefix_length([bytes bytes],MIN(available,[bytes length]))];
    [output appendBytes:marker length:markerLength];
    return NO;
}

static NSString *PCLedgerBoundedLineDiff(NSString *path, NSData *before, NSData *after, BOOL *truncatedOut)
{
    NSString *a, *b, *header; NSArray *al, *bl; NSUInteger pre=0U, suf=0U, i;
    NSMutableData *out=[NSMutableData data]; BOOL complete=YES;
    if (truncatedOut!=NULL) *truncatedOut=NO;
    if (![path isKindOfClass:[NSString class]] || [path dataUsingEncoding:NSUTF8StringEncoding]==nil) return nil;
    a=(before!=nil ? [[[NSString alloc] initWithData:before encoding:NSUTF8StringEncoding] autorelease] : @"");
    b=(after!=nil ? [[[NSString alloc] initWithData:after encoding:NSUTF8StringEncoding] autorelease] : @"");
    if (a==nil || b==nil) return nil;
    al=[[a stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"] componentsSeparatedByString:@"\n"];
    bl=[[b stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"] componentsSeparatedByString:@"\n"];
    while (pre<[al count] && pre<[bl count] && [[al objectAtIndex:pre] isEqual:[bl objectAtIndex:pre]]) pre++;
    while (suf<[al count]-pre && suf<[bl count]-pre && [[al objectAtIndex:[al count]-1U-suf] isEqual:[bl objectAtIndex:[bl count]-1U-suf]]) suf++;
    header=[NSString stringWithFormat:@"--- %@ (retained original)\n+++ %@ (current)\n@@ -%lu,%lu +%lu,%lu @@\n",path,path,(unsigned long)pre+1UL,(unsigned long)([al count]-pre-suf),(unsigned long)pre+1UL,(unsigned long)([bl count]-pre-suf)];
    complete=PCLedgerAppendDiffPiece(out,header);
    for (i=pre;complete && i<[al count]-suf;i++) complete=PCLedgerAppendDiffPiece(out,[NSString stringWithFormat:@"-%@\n",[al objectAtIndex:i]]);
    for (i=pre;complete && i<[bl count]-suf;i++) complete=PCLedgerAppendDiffPiece(out,[NSString stringWithFormat:@"+%@\n",[bl objectAtIndex:i]]);
    if (!complete && truncatedOut!=NULL) *truncatedOut=YES;
    return [[[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding] autorelease];
}

/* Only an absent final leaf below an existing bound parent represents deletion. */
static NSData *PCLedgerDiffCurrentBytes(NSString *root, NSString *relative)
{
    NSString *path=PCLedgerResolvedWorkspacePath(root,relative), *parent;
    struct stat before, after, leaf;
    int error;
    if (path==nil) return nil;
    parent=[path stringByDeletingLastPathComponent];
    if (lstat([parent fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode)) return nil;
    if (lstat([path fileSystemRepresentation],&leaf)==0) {
        NSData *bytes=PCLedgerReadBoundRegularFileLimited(path,4U*1024U*1024U);
        if (bytes==nil || lstat([parent fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) ||
            before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || ![PCLedgerResolvedWorkspacePath(root,relative) isEqual:path]) return nil;
        return bytes;
    }
    error=errno;
    if (error!=ENOENT || lstat([parent fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || ![PCLedgerResolvedWorkspacePath(root,relative) isEqual:path] ||
        lstat([path fileSystemRepresentation],&leaf)==0 || errno!=ENOENT) return nil;
    return [NSData data];
}

/* IR1 T-04 list_task_changes: a read-only, non-authority projection of the canonical Change Ledger state of the current
 * task.  Every edit directory appears: readable ones with their state, unreadable ones as metadata_unreadable (never
 * omitted).  No lock, epoch or record is written. */

- (NSDictionary *)taskChangesProjectionIncludingDiffs:(BOOL)includeDiffs
{
    NSMutableArray *rows = [NSMutableArray array];
    NSArray *summaries;
    NSEnumerator *e;
    NSDictionary *m;
    unsigned int unreadableCount = 0U;
    NSMutableDictionary *currentCache=(includeDiffs ? [NSMutableDictionary dictionary] : nil);
    NSMutableDictionary *remainingPaths=(includeDiffs ? [NSMutableDictionary dictionary] : nil);
    NSArray *activeJournal;
    BOOL activeAvailable;
    if (_currentTaskPath == nil)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSArray array], @"edits", [NSNumber numberWithUnsignedInt:0U], @"edit_count",
            [NSNumber numberWithUnsignedInt:0U], @"unreadable_count", @"NO_CURRENT_TASK", @"ledger_state", nil];
    activeJournal=PCLedgerPresentationJournal(_currentTaskPath,_activeEditIdentifiers);
    activeAvailable=(activeJournal!=nil);
    if (!activeAvailable) unreadableCount++;
    summaries = [self currentTaskEditSummaries];
    if (includeDiffs) for (NSDictionary *summary in summaries) {
        id path=[summary objectForKey:@"relativePath"], edit=[summary objectForKey:@"editIdentifier"];
        if (![[summary objectForKey:@"metadataUnreadable"] boolValue] && [path isKindOfClass:[NSString class]] && [path length]>0U &&
            [edit isKindOfClass:[NSString class]] && [edit length]>0U) {
            NSUInteger count=[[remainingPaths objectForKey:path] unsignedIntegerValue];
            [remainingPaths setObject:[NSNumber numberWithUnsignedInteger:count+1U] forKey:path];
        }
    }
    e = [summaries objectEnumerator];
    while ((m = [e nextObject]) != nil) {
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        if ([[m objectForKey:@"metadataUnreadable"] boolValue]) {
            unreadableCount++;
            [rows addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                ([m objectForKey:@"editIdentifier"] != nil ? [m objectForKey:@"editIdentifier"] : @""), @"edit_id",
                @"METADATA_UNREADABLE", @"state", [m objectForKey:@"reason"], @"reason",
                [m objectForKey:@"metadataPath"], @"metadata_path", nil]];
            [pool drain];
            continue;
        }
        NSString *editID = ([[m objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] ? [m objectForKey:@"editIdentifier"] : @"");
        NSString *relative = ([[m objectForKey:@"relativePath"] isKindOfClass:[NSString class]] ? [m objectForKey:@"relativePath"] : @"");
        NSString *result = ([[m objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]] ? [m objectForKey:@"resultSHA256"] : @"");
        BOOL active=(activeAvailable && [activeJournal containsObject:editID]);
        id reverted=[m objectForKey:@"reverted"], abandoned=[m objectForKey:@"abandoned"];
        NSString *state = (!activeAvailable ? @"ACTIVITY_UNAVAILABLE" : (active ? @"ACTIVE" : @"INACTIVE"));
        NSMutableDictionary *row = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            editID, @"edit_id", relative, @"path", state, @"state",
            ([m objectForKey:@"originalSHA256"] != nil ? [m objectForKey:@"originalSHA256"] : @""), @"original_sha256",
            result, @"result_sha256",
            [NSNumber numberWithBool:[[m objectForKey:@"fileExisted"] boolValue]], @"file_existed",
            nil];
        if (activeAvailable) {
            [row setObject:[NSNumber numberWithBool:active] forKey:@"active"];
            if ((reverted==nil && abandoned==nil) || (([reverted boolValue] || [abandoned boolValue])==active))
                [row setObject:[NSNumber numberWithBool:YES] forKey:@"annotation_unavailable"];
        }
        if ([m objectForKey:@"retainedAt"] != nil) [row setObject:[[m objectForKey:@"retainedAt"] description] forKey:@"retained_at"];
        if ([m objectForKey:@"revertedAt"] != nil) [row setObject:[[m objectForKey:@"revertedAt"] description] forKey:@"reverted_at"];
        if (includeDiffs && [editID length] > 0U && [relative length] > 0U) {
            NSString *beforePath = [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"before.data"];
            id cached=[currentCache objectForKey:relative];
            NSData *before = ([[m objectForKey:@"fileExisted"] boolValue] ? PCLedgerReadBoundRegularFileLimited(beforePath,4U*1024U*1024U) : [NSData data]);
            NSData *after; BOOL diffTruncated = NO; NSString *diff;
            NSUInteger remaining=[[remainingPaths objectForKey:relative] unsignedIntegerValue];
            if (cached==nil) { NSData *value=PCLedgerDiffCurrentBytes(_workspaceRoot,relative); cached=(value!=nil ? (id)value : (id)[NSNull null]); if (remaining>1U) [currentCache setObject:cached forKey:relative]; }
            after=([cached isKindOfClass:[NSData class]] ? cached : nil);
            diff = (before != nil && after != nil && [before length] <= 4U * 1024U * 1024U && [after length] <= 4U * 1024U * 1024U
                ? PCLedgerBoundedLineDiff(relative, before, after, &diffTruncated) : nil);
            if (diff != nil) {
                [row setObject:diff forKey:@"diff"];
                [row setObject:[NSNumber numberWithBool:diffTruncated] forKey:@"diff_truncated"];
            } else [row setObject:@"DIFF_UNAVAILABLE" forKey:@"diff_status"];
            if (remaining>1U) [remainingPaths setObject:[NSNumber numberWithUnsignedInteger:remaining-1U] forKey:relative];
            else { [remainingPaths removeObjectForKey:relative]; [currentCache removeObjectForKey:relative]; }
        }
        [rows addObject:row];
        [pool drain];
    }
    if (!activeAvailable)
        [rows addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"",@"edit_id",@"METADATA_UNREADABLE",@"state",@"ACTIVE_EDIT_INVENTORY_UNAVAILABLE",@"reason",[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"],@"metadata_path",nil]];
    {
        NSDictionary *manifest=[self validatedTaskManifestAtPath:[_currentTaskPath stringByAppendingPathComponent:@"task.plist"] expectedIdentifier:_currentTaskIdentifier error:NULL];
        id stored=[manifest objectForKey:@"operations"], last=[manifest objectForKey:@"lastOperation"];
        NSMutableArray *operations=[NSMutableArray array];
        NSMutableDictionary *projection=[NSMutableDictionary dictionaryWithObjectsAndKeys:rows, @"edits",
            [NSNumber numberWithUnsignedInt:(unsigned int)[rows count]], @"edit_count",
            [NSNumber numberWithUnsignedInt:unreadableCount], @"unreadable_count",
            (unreadableCount > 0U ? @"EDIT_METADATA_UNREADABLE_PRESENT" : @"READABLE"), @"ledger_state",
            @"NON_AUTHORITY_PROJECTION", @"authority", nil];
        BOOL available=(manifest!=nil && (stored==nil || [stored isKindOfClass:[NSArray class]]));
        if (available) for (id item in stored) { NSDictionary *op=PCLedgerPresentationOperation(item); if (op==nil) { available=NO; break; } [operations addObject:op]; }
        if (available && last!=nil && PCLedgerPresentationOperation(last)==nil) available=NO;
        if (available) { [projection setObject:operations forKey:@"operations"]; if (last!=nil) [projection setObject:PCLedgerPresentationOperation(last) forKey:@"last_operation"]; }
        else [projection setObject:@"OPERATION_METADATA_UNAVAILABLE" forKey:@"operations_status"];
        return projection;
    }
}

/* Bind the checkpoint record and every copied file to confirmed retained bytes. */
- (BOOL)confirmCheckpoint:(NSDictionary *)metadata atPath:(NSString *)checkpointPath taskIdentifier:(NSString *)taskID
{
    NSString *identifier=[checkpointPath lastPathComponent], *root=[checkpointPath stringByDeletingLastPathComponent];
    NSString *filesRoot=[checkpointPath stringByAppendingPathComponent:@"files"], *metadataPath=[checkpointPath stringByAppendingPathComponent:@"checkpoint.plist"];
    struct stat cp,files; NSArray *entries=[metadata objectForKey:@"files"];
    if (![metadata isKindOfClass:[NSDictionary class]] || !PCLedgerSafeIdentifier(identifier) ||
        ![[metadata objectForKey:@"checkpointIdentifier"] isEqual:identifier] || ![[metadata objectForKey:@"taskIdentifier"] isEqual:taskID] ||
        ![[metadata objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] || ![[metadata objectForKey:@"editIdentifiers"] isKindOfClass:[NSArray class]] ||
        ![entries isKindOfClass:[NSArray class]] || ![[metadata objectForKey:@"fileCount"] isKindOfClass:[NSNumber class]] ||
        [[metadata objectForKey:@"fileCount"] unsignedIntegerValue]!=[entries count] ||
        lstat([checkpointPath fileSystemRepresentation],&cp)!=0 || !S_ISDIR(cp.st_mode) ||
        ![[checkpointPath stringByResolvingSymlinksInPath] isEqual:checkpointPath] ||
        !PCLedgerConfirmExistingFile(metadataPath)) return NO;
    NSMutableSet *editIDs=[NSMutableSet set];
    for (id editID in [metadata objectForKey:@"editIdentifiers"]) {
        if (!PCLedgerSafeIdentifier(editID) || [editIDs containsObject:editID]) return NO;
        [editIDs addObject:editID];
    }
    /* A matching existing summary is the owner's prior confirmation of this
     * checkpoint. Restore still uses the retained edit sequence, not copies. */
    NSString *taskPath=[root stringByDeletingLastPathComponent], *taskFile=[taskPath stringByAppendingPathComponent:@"task.plist"];
    NSDictionary *task=[self validatedTaskManifestAtPath:taskFile expectedIdentifier:taskID error:NULL];
    id operations=[task objectForKey:@"operations"], build=[metadata objectForKey:@"buildIdentifier"];
    if (build!=nil && ![build isKindOfClass:[NSString class]]) return NO;
    BOOL hasSummary=NO, invalidSummary=NO;
    if ([operations isKindOfClass:[NSArray class]]) for (id row in operations) {
        if (![row isKindOfClass:[NSDictionary class]] || ![[row objectForKey:@"type"] isEqual:@"checkpoint_created"] || ![[row objectForKey:@"checkpointIdentifier"] isEqual:identifier]) continue;
        if (hasSummary || ![[row objectForKey:@"createdAt"] isEqual:[metadata objectForKey:@"createdAt"]] || ![[row objectForKey:@"buildIdentifier"] isEqual:(build?:@"")]) invalidSummary=YES;
        hasSummary=YES;
    }
    if (hasSummary && !invalidSummary && PCLedgerConfirmExistingFile(taskFile) && pc_df_confirm_parent_directory([taskFile fileSystemRepresentation])==0 &&
        [task isEqual:PCLedgerReadBoundDictionaryPropertyList(taskFile)] && pc_df_confirm_parent_directory([metadataPath fileSystemRepresentation])==0 &&
        pc_df_confirm_parent_directory([checkpointPath fileSystemRepresentation])==0 && pc_df_confirm_parent_directory([root fileSystemRepresentation])==0 &&
        [metadata isEqual:PCLedgerReadBoundDictionaryPropertyList(metadataPath)]) return YES;
    if (lstat([filesRoot fileSystemRepresentation],&files)!=0 || !S_ISDIR(files.st_mode)) return NO;
    NSMutableSet *seen=[NSMutableSet set];
    for (id entry in entries) {
        NSString *relative=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"relativePath"] : nil);
        NSString *hash=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"sha256"] : nil);
        if (!PCLedgerRelativePathLexicallySafe(relative) || [seen containsObject:relative] || ![hash isKindOfClass:[NSString class]]) return NO;
        [seen addObject:relative]; NSString *copy=[filesRoot stringByAppendingPathComponent:relative];
        if (![[copy stringByResolvingSymlinksInPath] isEqual:copy] || !PCLedgerConfirmExistingFile(copy) ||
            !PCLedgerStateTokenMatches(PCLedgerFileStateToken(copy),hash)) return NO;
        NSString *directory=[copy stringByDeletingLastPathComponent];
        while (![directory isEqual:filesRoot]) {
            if (![directory hasPrefix:[filesRoot stringByAppendingString:@"/"]] || pc_df_confirm_parent_directory([directory fileSystemRepresentation])!=0) return NO;
            directory=[directory stringByDeletingLastPathComponent];
        }
        if (pc_df_confirm_parent_directory([copy fileSystemRepresentation])!=0) return NO;
    }
    if (pc_df_confirm_parent_directory([filesRoot fileSystemRepresentation])!=0 ||
        pc_df_confirm_parent_directory([checkpointPath fileSystemRepresentation])!=0 ||
        pc_df_confirm_parent_directory([root fileSystemRepresentation])!=0 ||
        ![metadata isEqual:PCLedgerReadBoundDictionaryPropertyList(metadataPath)]) return NO;
    return YES;
}

- (NSArray *)workspaceChangeHistories
{
    return [self workspaceChangeHistoriesWithFailure:NULL];
}

- (NSArray *)workspaceChangeHistoriesWithFailure:(NSString **)failure
{
    NSString *tasksRoot = [self workspaceTasksRoot], *latestIdentifier;
    NSError *listingError=nil;
    NSArray *names;
    PCChangeLedger *probe;
    if (failure != NULL) *failure=nil;
    names=([tasksRoot length]>0U ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:tasksRoot error:&listingError] : nil);
    if (names==nil) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"Changes task history unavailable: %@",([listingError localizedDescription] ?: @"history root unavailable")]; return nil; }
    if ([names count] == 0) return [NSArray array];

    probe=[[[PCChangeLedger alloc] initWithWorkspaceRoot:_workspaceRoot] autorelease];
    latestIdentifier = [probe mostRecentTaskIdentifierWithError:NULL];
    NSMutableArray *histories = [NSMutableArray array];

    NSEnumerator *taskEnumerator = [names objectEnumerator];
    NSString *taskIdentifier = nil;

    while ((taskIdentifier = [taskEnumerator nextObject]) != nil) {
        BOOL manifestAvailable, recoveryNeeded=NO, unreadableEdit=NO, presentationCurrent=NO;
        if (!PCLedgerSafeIdentifier(taskIdentifier)) continue;
        NSString *taskPath =
            [tasksRoot stringByAppendingPathComponent:taskIdentifier];

        NSString *manifestPath =
            [taskPath stringByAppendingPathComponent:@"task.plist"];

        NSDictionary *manifest =
            [self validatedTaskManifestAtPath:manifestPath
                           expectedIdentifier:taskIdentifier
                                        error:NULL];

        if (manifest == nil) { if (failure && *failure==nil) *failure=@"Some Changes task records could not be verified."; continue; }
        manifestAvailable=PCLedgerPresentationFields(manifest,[NSArray arrayWithObjects:@"name",@"taskIdentifier",@"workspaceRoot",@"permissionMode",nil],
            [NSArray arrayWithObjects:@"created",@"startedAt",@"revertedAt",nil],[NSArray arrayWithObject:@"metadataUnreadable"]);
        if (!manifestAvailable) {
            if (failure && *failure==nil) *failure=@"Some Changes task display metadata is unavailable.";
            manifest=[NSDictionary dictionaryWithObjectsAndKeys:taskIdentifier,@"taskIdentifier",@"Task metadata unavailable",@"name",[NSNumber numberWithBool:YES],@"metadataUnreadable",nil];
        }

        NSString *editsRoot =
            [taskPath stringByAppendingPathComponent:@"edits"];

        NSArray *editNames = [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:editsRoot error:NULL];

        if (editNames==nil && failure && *failure==nil) *failure=@"Some Changes edit inventories are unavailable.";
        NSMutableArray *edits = [NSMutableArray array];
        NSEnumerator *editEnumerator = [editNames objectEnumerator];
        NSString *editName = nil;

        while ((editName = [editEnumerator nextObject]) != nil) {
            if ([editName hasPrefix:@"."] || !PCLedgerSafeIdentifier(editName)) continue;
            NSString *metadataPath =
                [[editsRoot stringByAppendingPathComponent:editName]
                    stringByAppendingPathComponent:@"edit.plist"];

            NSDictionary *metadata =
                PCLedgerReadBoundDictionaryPropertyList(metadataPath);

            if (PCLedgerPresentationEdit(metadata,editName)) [edits addObject:metadata];
            else {
                unreadableEdit=YES;
                [edits addObject:[NSDictionary dictionaryWithObjectsAndKeys:editName,@"editIdentifier",metadataPath,@"metadataPath",[NSNumber numberWithBool:YES],@"metadataUnreadable",@"EDIT_METADATA_UNREADABLE",@"reason",nil]];
                if (failure && *failure==nil) *failure=@"Some Changes edit records could not be read.";
            }
        }

        [edits sortUsingFunction:
            PCLedgerCompareEditMetadata context:NULL];

        NSArray *activeEditIdentifiers = PCLedgerPresentationJournal(taskPath,nil);
        NSArray *strictActive = [self validatedActiveEditIdentifiersForTaskPath:taskPath expected:activeEditIdentifiers error:NULL];
        BOOL strictCurrent=(activeEditIdentifiers!=nil && strictActive!=nil && [strictActive isEqual:activeEditIdentifiers]);
        if (!strictCurrent && manifestAvailable && [taskIdentifier isEqual:latestIdentifier]) {
            NSArray *recoveryJournal=nil;
            if ([self recoveryAdmissionForTaskIdentifier:taskIdentifier confirm:NO settledOnly:NO journal:&recoveryJournal] &&
                activeEditIdentifiers!=nil && [activeEditIdentifiers isEqual:recoveryJournal]) {
                activeEditIdentifiers=recoveryJournal; recoveryNeeded=YES;
            }
        }
        if (!strictCurrent && !recoveryNeeded && unreadableEdit && manifestAvailable && [taskIdentifier isEqual:latestIdentifier]) {
            NSArray *settledJournal=nil;
            if ([self recoveryAdmissionForTaskIdentifier:taskIdentifier confirm:NO settledOnly:YES journal:&settledJournal] &&
                activeEditIdentifiers!=nil && [activeEditIdentifiers isEqual:settledJournal]) {
                activeEditIdentifiers=settledJournal; presentationCurrent=YES;
            }
        }
        if (activeEditIdentifiers==nil && failure && *failure==nil) *failure=@"Some active edit inventories are unavailable.";
        else if (!strictCurrent && !recoveryNeeded && !presentationCurrent && [taskIdentifier isEqual:latestIdentifier] && failure && *failure==nil)
            *failure=@"Current Changes task authority is unavailable; retained history is read-only.";
        if (activeEditIdentifiers!=nil) {
            NSUInteger editIndex;
            for (editIndex=0;editIndex<[edits count];editIndex++) {
                NSDictionary *old=[edits objectAtIndex:editIndex];
                if (![[old objectForKey:@"metadataUnreadable"] boolValue]) {
                    NSMutableDictionary *row=[NSMutableDictionary dictionaryWithDictionary:old];
                    BOOL active=[activeEditIdentifiers containsObject:[old objectForKey:@"editIdentifier"]];
                    id reverted=[old objectForKey:@"reverted"], abandoned=[old objectForKey:@"abandoned"];
                    [row setObject:[NSNumber numberWithBool:active] forKey:@"active"];
                    if ((reverted==nil && abandoned==nil) || (([reverted boolValue] || [abandoned boolValue])==active))
                        [row setObject:[NSNumber numberWithBool:YES] forKey:@"annotationUnavailable"];
                    [edits replaceObjectAtIndex:editIndex withObject:row];
                }
            }
        }

        NSString *checkpointsRoot =
            [taskPath stringByAppendingPathComponent:@"checkpoints"];

        NSArray *checkpointNames =
            [[NSFileManager defaultManager]
                contentsOfDirectoryAtPath:checkpointsRoot
                                    error:NULL];

        if (checkpointNames==nil && failure && *failure==nil) *failure=@"Some Changes checkpoint inventories are unavailable.";
        NSMutableArray *checkpoints =
            [NSMutableArray array];

        NSEnumerator *checkpointEnumerator =
            [checkpointNames objectEnumerator];

        NSString *checkpointName = nil;

        while ((checkpointName =
                    [checkpointEnumerator nextObject]) != nil) {
            if ([checkpointName hasPrefix:@"."] || !PCLedgerSafeIdentifier(checkpointName)) continue;

            NSString *metadataPath =
                [[checkpointsRoot
                    stringByAppendingPathComponent:checkpointName]
                    stringByAppendingPathComponent:@"checkpoint.plist"];

            NSDictionary *stored =
                PCLedgerReadBoundDictionaryPropertyList(metadataPath);

            if (!PCLedgerPresentationCheckpoint(stored,checkpointName)) {
                [checkpoints addObject:[NSDictionary dictionaryWithObjectsAndKeys:checkpointName,@"checkpointIdentifier",[NSNumber numberWithBool:YES],@"metadataUnreadable",[NSNumber numberWithBool:NO],@"retentionAvailable",@"CHECKPOINT_METADATA_UNREADABLE",@"reason",nil]];
                if (failure && *failure==nil) *failure=@"Some Changes checkpoints could not be read.";
                continue;
            }

            NSMutableDictionary *metadata =
                [NSMutableDictionary dictionaryWithDictionary:stored];

            BOOL available=[self confirmCheckpoint:stored atPath:[checkpointsRoot stringByAppendingPathComponent:checkpointName] taskIdentifier:taskIdentifier];
            [metadata setObject:[NSNumber numberWithBool:available] forKey:@"retentionAvailable"];
            NSArray *checkpointEdits =
                [stored objectForKey:@"editIdentifiers"];

            BOOL prefixMatches =
                available && activeEditIdentifiers!=nil && [checkpointEdits isKindOfClass:[NSArray class]] &&
                [checkpointEdits count] <=
                    [activeEditIdentifiers count];

            if (prefixMatches) {
                NSUInteger index;

                for (index = 0;
                     index < [checkpointEdits count];
                     index++) {

                    if (![[checkpointEdits objectAtIndex:index]
                            isEqualToString:
                                [activeEditIdentifiers
                                    objectAtIndex:index]]) {
                        prefixMatches = NO;
                        break;
                    }
                }
            }

            BOOL atCurrentState =
                (prefixMatches &&
                 [checkpointEdits count] ==
                    [activeEditIdentifiers count]);

            BOOL restorable =
                (prefixMatches &&
                 [checkpointEdits count] <
                    [activeEditIdentifiers count]);

            [metadata setObject:
                [NSNumber numberWithBool:atCurrentState]
                        forKey:@"atCurrentState"];

            [metadata setObject:
                [NSNumber numberWithBool:restorable]
                        forKey:@"restorable"];

            [checkpoints addObject:metadata];
        }

        [checkpoints sortUsingFunction:
            PCLedgerCompareCheckpointMetadata
                             context:NULL];

        BOOL isLatest =
            (manifestAvailable && (strictCurrent || recoveryNeeded || presentationCurrent) && [latestIdentifier length] > 0 &&
             [taskIdentifier isEqualToString:latestIdentifier]);

        NSMutableArray *displayOperations=[NSMutableArray array];
        id storedOperations=[manifest objectForKey:@"operations"], lastOperation=[manifest objectForKey:@"lastOperation"];
        BOOL operationsAvailable=(storedOperations==nil || [storedOperations isKindOfClass:[NSArray class]]);
        if (operationsAvailable) for (id operation in storedOperations) {
            NSDictionary *display=PCLedgerPresentationOperation(operation);
            if (display==nil) { operationsAvailable=NO; break; }
            [displayOperations addObject:display];
        }
        if (operationsAvailable && lastOperation!=nil) {
            NSDictionary *lastDisplay=PCLedgerPresentationOperation(lastOperation);
            if (lastDisplay==nil) operationsAvailable=NO;
            else if (![displayOperations containsObject:lastDisplay]) [displayOperations addObject:lastDisplay];
        }
        if (!operationsAvailable) { [displayOperations removeAllObjects]; if (failure && *failure==nil) *failure=@"Some Changes operation summaries are unavailable."; }
        NSDictionary *history =
            [NSDictionary dictionaryWithObjectsAndKeys:
                manifest, @"manifest",
                edits, @"edits",
                checkpoints, @"checkpoints",
                taskIdentifier, @"taskIdentifier",
                [NSNumber numberWithBool:isLatest], @"isLatestTask",
                [NSNumber numberWithBool:recoveryNeeded], @"recoveryNeeded",
                displayOperations, @"operations",
                nil];

        [histories addObject:history];
    }

    [histories sortUsingFunction:
        PCLedgerCompareTaskHistory context:NULL];

    return histories;
}

- (NSArray *)currentTaskCheckpointSummaries
{
    if (_currentTaskPath == nil)
        return [NSArray array];

    NSString *root = [self checkpointsRoot];

    NSArray *names =
        [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:root
                                error:NULL];

    if (names==nil) {
        struct stat missing;
        if (lstat([root fileSystemRepresentation],&missing)!=0 && errno==ENOENT) return [NSArray array];
        return nil;
    }

    NSMutableArray *checkpoints =
        [NSMutableArray array];

    NSEnumerator *enumerator =
        [names objectEnumerator];

    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if ([name hasPrefix:@"."]) continue;
        NSString *metadataPath =
            [[root stringByAppendingPathComponent:name]
                stringByAppendingPathComponent:@"checkpoint.plist"];

        NSDictionary *stored =
            PCLedgerReadBoundDictionaryPropertyList(metadataPath);

        if (!PCLedgerPresentationCheckpoint(stored,name)) return nil;

        NSMutableDictionary *metadata =
            [NSMutableDictionary dictionaryWithDictionary:stored];

        BOOL available=[self confirmCheckpoint:stored atPath:[root stringByAppendingPathComponent:name] taskIdentifier:_currentTaskIdentifier];
        [metadata setObject:[NSNumber numberWithBool:available] forKey:@"retentionAvailable"];
        NSArray *checkpointEdits =
            [stored objectForKey:@"editIdentifiers"];

        BOOL prefixMatches =
            available && [checkpointEdits isKindOfClass:[NSArray class]] &&
            [checkpointEdits count] <=
                [_activeEditIdentifiers count];

        if (prefixMatches) {
            NSUInteger index;

            for (index = 0;
                 index < [checkpointEdits count];
                 index++) {

                if (![[checkpointEdits objectAtIndex:index]
                        isEqualToString:
                            [_activeEditIdentifiers
                                objectAtIndex:index]]) {
                    prefixMatches = NO;
                    break;
                }
            }
        }

        BOOL atCurrentState =
            (prefixMatches &&
             [checkpointEdits count] ==
                [_activeEditIdentifiers count]);

        BOOL restorable =
            (prefixMatches &&
             [checkpointEdits count] <
                [_activeEditIdentifiers count]);

        [metadata setObject:
            [NSNumber numberWithBool:atCurrentState]
                    forKey:@"atCurrentState"];

        [metadata setObject:
            [NSNumber numberWithBool:restorable]
                    forKey:@"restorable"];

        [checkpoints addObject:metadata];
    }

    [checkpoints sortUsingFunction:
        PCLedgerCompareCheckpointMetadata
                         context:NULL];

    return checkpoints;
}

- (NSString *)confirmedCheckpointForBuildIdentifier:(NSString *)buildIdentifier mutationRecords:(NSMutableArray *)records summaryConfirmed:(BOOL *)summaryConfirmed error:(NSError **)error
{
    NSString *root, *match=nil; NSDictionary *matched=nil; struct stat st; NSArray *rows;
    if (error!=NULL) *error=nil;
    if (summaryConfirmed!=NULL) *summaryConfirmed=NO;
    if (![buildIdentifier isKindOfClass:[NSString class]] || [buildIdentifier length]==0U) { if(error)*error=PCLedgerError(26,@"Build identifier is unavailable."); return nil; }
    if (_currentTaskPath==nil && _currentTaskIdentifier==nil) return nil; /* This bound ledger has no task on which it can publish a checkpoint. */
    if (_currentTaskPath==nil || ![self revalidateCurrentTaskAuthority:error]) {
        if(error!=NULL && *error==nil)*error=PCLedgerError(26,@"Checkpoint owner is unavailable."); return nil;
    }
    root=[self checkpointsRoot];
    if (lstat([root fileSystemRepresentation],&st)!=0) {
        if (errno==ENOENT && [_activeEditIdentifiers count]==0U) return nil;
        if(error)*error=PCLedgerError(26,@"Checkpoint inventory is unavailable."); return nil;
    }
    if (!S_ISDIR(st.st_mode)) { if(error)*error=PCLedgerError(26,@"Checkpoint inventory is unavailable."); return nil; }
    rows=[self currentTaskCheckpointSummaries];
    if (rows==nil) { if(error)*error=PCLedgerError(26,@"Checkpoint inventory is unconfirmed."); return nil; }
    for (NSDictionary *row in rows) {
        if (![[row objectForKey:@"buildIdentifier"] isEqual:buildIdentifier]) continue;
        if (match!=nil || ![[row objectForKey:@"retentionAvailable"] boolValue] || !PCLedgerSafeIdentifier([row objectForKey:@"checkpointIdentifier"])) {
            if(error)*error=PCLedgerError(26,@"The exact Build checkpoint is ambiguous or unconfirmed."); return nil;
        }
        match=[row objectForKey:@"checkpointIdentifier"]; matched=row;
    }
    {
        struct stat after;
        if (lstat([root fileSystemRepresentation],&after)!=0 || st.st_dev!=after.st_dev || st.st_ino!=after.st_ino ||
            st.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || st.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || ![self revalidateCurrentTaskAuthority:error]) {
            if(error!=NULL && *error==nil)*error=PCLedgerError(26,@"Checkpoint inventory changed."); return nil;
        }
    }
    if (match==nil && [_activeEditIdentifiers count]>0U) { if(error)*error=PCLedgerError(26,@"The exact Build checkpoint is unavailable."); return nil; }
    if (match!=nil) {
        NSString *files=[[self checkpointPathForIdentifier:match] stringByAppendingPathComponent:@"files"];
        NSString *manifestPath=[_currentTaskPath stringByAppendingPathComponent:@"task.plist"];
        NSDictionary *manifest=[self validatedTaskManifestAtPath:manifestPath expectedIdentifier:_currentTaskIdentifier error:NULL];
        NSDictionary *expected=[NSDictionary dictionaryWithObjectsAndKeys:@"checkpoint_created",@"type",match,@"checkpointIdentifier",[matched objectForKey:@"createdAt"],@"createdAt",buildIdentifier,@"buildIdentifier",nil];
        NSArray *operations=[manifest objectForKey:@"operations"]; NSUInteger count=0U;
        for (NSDictionary *file in [matched objectForKey:@"files"]) {
            NSString *relative=[file objectForKey:@"relativePath"], *path=[files stringByAppendingPathComponent:relative];
            if (records!=nil && ![records containsObject:path]) [records addObject:path];
        }
        if (records!=nil && ![records containsObject:match]) [records addObject:match];
        if ([operations isKindOfClass:[NSArray class]]) for (id row in operations) if ([row isEqual:expected]) count++;
        if (count==1U && PCLedgerConfirmExistingFile(manifestPath) && pc_df_confirm_parent_directory([manifestPath fileSystemRepresentation])==0 && [manifest isEqual:PCLedgerReadBoundDictionaryPropertyList(manifestPath)]) {
            if (records!=nil && ![records containsObject:manifestPath]) [records addObject:manifestPath];
            if (summaryConfirmed!=NULL) *summaryConfirmed=YES;
        }
    }
    return match;
}

- (NSString *)createCheckpointForSuccessfulBuildResult:(NSDictionary *)buildResult created:(BOOL *)created error:(NSError **)error
{ return [self createCheckpointForSuccessfulBuildResult:buildResult created:created mutationRecords:nil error:error]; }

- (NSString *)createCheckpointForSuccessfulBuildResult:(NSDictionary *)buildResult created:(BOOL *)created mutationRecords:(NSMutableArray *)effects error:(NSError **)error
{
    if (error) *error=nil;
    if (![self requireCurrentExecutionEpoch:error]) return nil;
    if (created != NULL)
        *created = NO;

    id buildSucceededValue = [buildResult objectForKey:@"build_succeeded"];
    if (_currentTaskPath == nil ||
        [_activeEditIdentifiers count] == 0 ||
        ![buildResult isKindOfClass:[NSDictionary class]] ||
        ![buildSucceededValue isKindOfClass:[NSNumber class]] ||
        ![(NSNumber *)buildSucceededValue boolValue]) {
        return nil;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return nil;

    NSArray *existing =
        [self currentTaskCheckpointSummaries];
    if (existing==nil) { if(error)*error=PCLedgerError(26,@"Checkpoint metadata is unavailable; no checkpoint was created."); return nil; }

    NSDictionary *last =
        ([existing count] > 0
            ? [existing lastObject]
            : nil);

    NSArray *lastEdits =
        [last objectForKey:@"editIdentifiers"];

    if ([lastEdits isKindOfClass:[NSArray class]] && [lastEdits isEqualToArray:_activeEditIdentifiers]) {
        NSString *identifier=[last objectForKey:@"checkpointIdentifier"];
        NSString *path=([identifier isKindOfClass:[NSString class]] ? [[self checkpointPathForIdentifier:identifier] stringByAppendingPathComponent:@"checkpoint.plist"] : nil);
        NSDictionary *retained=PCLedgerReadBoundDictionaryPropertyList(path);
        NSString *buildID=[retained objectForKey:@"buildIdentifier"], *requestedBuild=[buildResult objectForKey:@"build_identifier"];
        if (![buildID isKindOfClass:[NSString class]] || [buildID length]==0U || ![requestedBuild isKindOfClass:[NSString class]] || ![buildID isEqual:requestedBuild]) return nil;
        if (![[last objectForKey:@"retentionAvailable"] boolValue]) { if(error)*error=PCLedgerDivergenceError(26,@"The retained checkpoint is visible but cannot be confirmed durable; it was preserved.",NO,NO); return nil; }
        if (!PCLedgerSafeIdentifier(identifier) || PCIdentityIssuedAtRoot(@"CHECKPOINT",_currentTaskPath,identifier)!=1 ||
            ![[retained objectForKey:@"checkpointIdentifier"] isEqual:identifier] || ![[retained objectForKey:@"taskIdentifier"] isEqual:_currentTaskIdentifier] ||
            ![[retained objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] || ![[retained objectForKey:@"editIdentifiers"] isEqual:_activeEditIdentifiers] ||
            (buildID!=nil && ![buildID isKindOfClass:[NSString class]])) {
            if (error) *error=PCLedgerError(26,@"The retained checkpoint identity or summary authority is unavailable."); return nil;
        }
        NSString *checkpointPath=[self checkpointPathForIdentifier:identifier];
        if (![self confirmCheckpoint:retained atPath:checkpointPath taskIdentifier:_currentTaskIdentifier]) {
            if (error) *error=PCLedgerDivergenceError(26,@"The retained checkpoint could not be confirmed durable; no summary was repaired.",NO,NO); return nil;
        }
        NSDictionary *operation=[NSDictionary dictionaryWithObjectsAndKeys:@"checkpoint_created",@"type",identifier,@"checkpointIdentifier",
            [retained objectForKey:@"createdAt"],@"createdAt",(buildID?:@""),@"buildIdentifier",nil];
        NSError *summaryError=nil; BOOL summaryWritten=NO;
        if (![self appendTaskOperationSummary:operation written:&summaryWritten error:&summaryError]) {
            if (error) {
                NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[(summaryError?:PCLedgerError(62,@"The checkpoint summary is unavailable.") ) userInfo]];
                [info setObject:identifier forKey:@"checkpoint_identifier"];
                *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:62 userInfo:info];
            }
        }
        if (summaryWritten && effects!=nil) [effects addObject:[_currentTaskPath stringByAppendingPathComponent:@"task.plist"]];
        return identifier;
    }

    NSFileManager *fm =
        [NSFileManager defaultManager];

    NSString *root =
        [self checkpointsRoot];

    if (![fm createDirectoryAtPath:root
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return nil;
    }

    struct stat rootStat;
    if (lstat([root fileSystemRepresentation],&rootStat)!=0 || !S_ISDIR(rootStat.st_mode)) {
        if (error) *error=PCLedgerError(26,@"The checkpoint owner directory is unavailable or not a real directory."); return nil;
    }
    NSString *checkpointIdentifier=[self reserveTaskRecordIdentifierOfKind:@"CHECKPOINT" error:error];
    if (checkpointIdentifier==nil) return nil;
    NSMutableArray *checkpointEffects=(effects?:[NSMutableArray array]);
    @try {

    NSString *checkpointPath =
        [self checkpointPathForIdentifier:
            checkpointIdentifier];

    NSString *filesRoot =
        [checkpointPath stringByAppendingPathComponent:@"files"];

    if (mkdir([checkpointPath fileSystemRepresentation],0700)!=0 || mkdir([filesRoot fileSystemRepresentation],0700)!=0) {
        if (error) *error=PCLedgerDivergenceError(26,@"The new checkpoint directory could not be created exclusively; retained data was preserved.",NO,NO);
        return nil;
    }

    NSMutableArray *relativePaths =
        [NSMutableArray array];

    NSEnumerator *editEnumerator =
        [_activeEditIdentifiers objectEnumerator];

    NSString *editIdentifier = nil;

    while ((editIdentifier =
                [editEnumerator nextObject]) != nil) {

        NSDictionary *metadata =
            [self metadataForEditIdentifier:
                editIdentifier];

        NSString *relative = [metadata objectForKey:@"relativePath"];
        if (!PCLedgerRelativePathLexicallySafe(relative) ||
            [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil) {
            if (error != NULL)
                *error = PCLedgerError(106,
                    @"Checkpoint creation encountered malformed active-edit path authority.");
            return nil;
        }

        if (![relativePaths containsObject:relative])
            [relativePaths addObject:relative];
    }

    NSMutableArray *fileStates =
        [NSMutableArray array];

    NSEnumerator *pathEnumerator =
        [relativePaths objectEnumerator];

    NSString *relative = nil;

    while ((relative = [pathEnumerator nextObject]) != nil) {
        NSString *source =
            [self canonicalWorkspacePathForRelativePath:relative error:error];
        if (source == nil) {
            return nil;
        }

        struct stat sourceStat;
        if (lstat([source fileSystemRepresentation],&sourceStat)!=0) {
            if (error) *error=PCLedgerError(106,@"The post-Build source could not be examined; no checkpoint was confirmed.");
            return nil;
        }
        NSData *sourceBytes=PCLedgerReadBoundRegularFile(source);
        if (sourceBytes==nil) { if(error)*error=PCLedgerError(106,@"The post-Build source could not be read; no checkpoint was confirmed."); return nil; }

        NSString *snapshot =
            [filesRoot
                stringByAppendingPathComponent:relative];

        NSString *parent =
            [snapshot stringByDeletingLastPathComponent];

        if (![fm createDirectoryAtPath:parent
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:error]) {
            return nil;
        }

        int copyStatus=PCDurableWriteObjectStatus(sourceBytes,snapshot);
        if (copyStatus!=0) {
            if (error) *error=PCLedgerDivergenceError(106,@"The post-Build source copy could not be confirmed; partial checkpoint data was preserved.",NO,NO);
            return nil;
        }
        NSString *sha=PCLedgerSHA256ForData(sourceBytes);
        if (![checkpointEffects containsObject:snapshot]) [checkpointEffects addObject:snapshot];

        [fileStates addObject:
            [NSDictionary dictionaryWithObjectsAndKeys:
                relative, @"relativePath",
                sha, @"sha256",
                nil]];
    }

    if (pc_df_sync_tree([filesRoot fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([filesRoot fileSystemRepresentation])!=0 ||
        pc_df_confirm_parent_directory([checkpointPath fileSystemRepresentation])!=0 ||
        pc_df_confirm_parent_directory([root fileSystemRepresentation])!=0) {
        if (error) *error=PCLedgerDivergenceError(106,@"The post-Build checkpoint tree could not be confirmed; retained partial data was preserved.",NO,NO);
        return nil;
    }

    for (NSDictionary *file in fileStates) {
        NSString *copy=[filesRoot stringByAppendingPathComponent:[file objectForKey:@"relativePath"]];
        if (![[copy stringByResolvingSymlinksInPath] isEqual:copy] || !PCLedgerStateTokenMatches(PCLedgerFileStateToken(copy),[file objectForKey:@"sha256"])) {
            if (error) *error=PCLedgerDivergenceError(106,@"The post-Build checkpoint copy changed or became unavailable before publication; retained data was preserved.",NO,NO);
            return nil;
        }
    }

    NSDate *createdAt = [NSDate date];

    NSMutableDictionary *metadata =
        [NSMutableDictionary dictionaryWithObjectsAndKeys:
            checkpointIdentifier, @"checkpointIdentifier",
            (_currentTaskIdentifier != nil
                ? _currentTaskIdentifier : @""),
                @"taskIdentifier",
            createdAt, @"createdAt",
            [NSArray arrayWithArray:_activeEditIdentifiers],
                @"editIdentifiers",
            fileStates, @"files",
            [NSNumber numberWithUnsignedInt:
                (unsigned int)[fileStates count]],
                @"fileCount",
            @"build_passed", @"reason",
            nil];

    id buildIdentifierValue = [buildResult objectForKey:@"build_identifier"];
    NSString *buildIdentifier =
        ([buildIdentifierValue isKindOfClass:[NSString class]]
            ? (NSString *)buildIdentifierValue : nil);
    if ([buildIdentifier length] > 0)
        [metadata setObject:buildIdentifier forKey:@"buildIdentifier"];

    id logPathValue = [buildResult objectForKey:@"log_path"];
    NSString *logPath =
        ([logPathValue isKindOfClass:[NSString class]]
            ? (NSString *)logPathValue : nil);
    if ([logPath length] > 0)
        [metadata setObject:logPath forKey:@"buildLogPath"];

    NSString *metadataPath =
        [checkpointPath
            stringByAppendingPathComponent:@"checkpoint.plist"];

    int metadataStatus=PCDurableWriteObjectStatus(metadata,metadataPath);
    NSData *metadataBytes=[NSPropertyListSerialization dataFromPropertyList:metadata format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (metadataStatus==-2 && metadataBytes!=nil && PCLedgerConfirmExistingFile(metadataPath) && pc_df_confirm_parent_directory([metadataPath fileSystemRepresentation])==0 &&
        [metadataBytes isEqualToData:PCLedgerReadBoundRegularFile(metadataPath)]) metadataStatus=0;
    if (metadataStatus!=0) {
        if (error!=NULL) {
            NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(26,@"The post-Build checkpoint record could not be confirmed; retained data was preserved.",NO,NO) userInfo]];
            [info setObject:checkpointIdentifier forKey:@"checkpoint_identifier"];
            *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:26 userInfo:info];
        }
        return nil;
    }

    if (![checkpointEffects containsObject:checkpointIdentifier]) [checkpointEffects addObject:checkpointIdentifier];
    NSDictionary *operation =
        [NSDictionary dictionaryWithObjectsAndKeys:
            @"checkpoint_created", @"type",
            checkpointIdentifier, @"checkpointIdentifier",
            createdAt, @"createdAt",
            (buildIdentifier != nil
                ? buildIdentifier : @""),
                @"buildIdentifier",
            nil];

    NSError *summaryError = nil; BOOL summaryWritten=NO;
    if (![self appendTaskOperationSummary:operation written:&summaryWritten error:&summaryError]) {
        if (created) *created=YES;
        if (error) {
            NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[PCLedgerDivergenceError(62,@"The source checkpoint was retained, but its task summary is unavailable; the checkpoint was preserved.",NO,NO) userInfo]];
            [info setObject:checkpointIdentifier forKey:@"checkpoint_identifier"];
            [info setObject:[NSArray arrayWithObject:checkpointIdentifier] forKey:@"mutation_records"];
            if (summaryError!=nil) [info setObject:summaryError forKey:NSUnderlyingErrorKey];
            *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:62 userInfo:info];
        }
        return checkpointIdentifier;
    }

    if (summaryWritten) [checkpointEffects addObject:[_currentTaskPath stringByAppendingPathComponent:@"task.plist"]];
    if (created != NULL)
        *created = YES;

    return checkpointIdentifier;
    } @finally {
        if (error && *error!=nil) {
            NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[*error userInfo]];
            [info setObject:checkpointIdentifier forKey:@"checkpoint_identifier"];
            NSMutableArray *all=[NSMutableArray array]; id prior=[info objectForKey:@"mutation_records"];
            if ([prior isKindOfClass:[NSArray class]]) [all addObjectsFromArray:prior];
            for (id record in checkpointEffects) if (![all containsObject:record]) [all addObject:record];
            if ([all count]>0U) [info setObject:all forKey:@"mutation_records"];
            *error=[NSError errorWithDomain:[*error domain] code:[*error code] userInfo:info];
        }
    }
    return nil;
}

- (BOOL)revertToCheckpointWithIdentifier:(NSString *)checkpointIdentifier error:(NSError **)error
{ return [self revertToCheckpointWithIdentifier:checkpointIdentifier mutationRecords:nil error:error]; }

- (BOOL)revertToCheckpointWithIdentifier:(NSString *)checkpointIdentifier mutationRecords:(NSMutableArray *)effects error:(NSError **)error
{
    NSMutableArray *recoveryEffects=[NSMutableArray array];
    if (error) *error=nil;
    @try {
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (_currentTaskPath==nil || !PCLedgerSafeIdentifier(checkpointIdentifier)) { if(error)*error=PCLedgerError(27,@"No retained checkpoint was supplied."); return NO; }
    NSString *earlyPath=[self checkpointPathForIdentifier:checkpointIdentifier];
    NSDictionary *early=PCLedgerReadBoundDictionaryPropertyList([earlyPath stringByAppendingPathComponent:@"checkpoint.plist"]);
    if (![self confirmCheckpoint:early atPath:earlyPath taskIdentifier:_currentTaskIdentifier]) { if(error)*error=PCLedgerError(28,@"The selected checkpoint is unavailable or could not be confirmed durable."); return NO; }
    /* interrupted reverts are resolved inside the ledger before any new revert, so a stale
     * STARTED intent can never be rolled back over a later legitimate revert. Fails closed. */
    if (![self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:recoveryEffects]) return NO;
    if (_currentTaskPath == nil || !PCLedgerSafeIdentifier(checkpointIdentifier)) {
        if (error != NULL)
            *error = PCLedgerError(27, @"No retained checkpoint was supplied.");
        return NO;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *checkpointPath = [self checkpointPathForIdentifier:checkpointIdentifier];
    NSString *checkpointMetadataPath =
        [checkpointPath stringByAppendingPathComponent:@"checkpoint.plist"];
    NSDictionary *checkpoint =
        PCLedgerReadBoundDictionaryPropertyList(checkpointMetadataPath);

    if (![checkpoint isKindOfClass:[NSDictionary class]] ||
        ![[checkpoint objectForKey:@"checkpointIdentifier"] isKindOfClass:[NSString class]] ||
        ![[checkpoint objectForKey:@"checkpointIdentifier"] isEqualToString:checkpointIdentifier] ||
        ![[checkpoint objectForKey:@"taskIdentifier"] isKindOfClass:[NSString class]] ||
        ![[checkpoint objectForKey:@"taskIdentifier"] isEqualToString:_currentTaskIdentifier] ||
        ![self confirmCheckpoint:checkpoint atPath:checkpointPath taskIdentifier:_currentTaskIdentifier]) {
        if (error != NULL)
            *error = PCLedgerError(28,
                @"The selected checkpoint is missing, malformed, or bound to different task authority.");
        return NO;
    }

    NSArray *checkpointEdits = [checkpoint objectForKey:@"editIdentifiers"];
    if (![checkpointEdits isKindOfClass:[NSArray class]] ||
        [checkpointEdits count] >= [_activeEditIdentifiers count]) {
        if (error != NULL)
            *error = PCLedgerError(29,
                @"That checkpoint is not an earlier restorable state.");
        return NO;
    }

    NSUInteger index;
    for (index = 0; index < [checkpointEdits count]; index++) {
        id checkpointEdit = [checkpointEdits objectAtIndex:index];
        if (!PCLedgerSafeIdentifier(checkpointEdit) ||
            ![checkpointEdit isEqualToString:
                [_activeEditIdentifiers objectAtIndex:index]]) {
            if (error != NULL)
                *error = PCLedgerError(29,
                    @"The selected checkpoint is no longer on the current retained edit path.");
            return NO;
        }
    }

    NSArray *oldActive = [NSArray arrayWithArray:_activeEditIdentifiers];
    NSArray *laterEditIdentifiers =
        [_activeEditIdentifiers subarrayWithRange:
            NSMakeRange([checkpointEdits count],
                [_activeEditIdentifiers count] - [checkpointEdits count])];

    NSMutableDictionary *desiredByPath = [NSMutableDictionary dictionary];
    NSMutableDictionary *originalEditMetadata = [NSMutableDictionary dictionary];
    NSEnumerator *laterEnumerator = [laterEditIdentifiers objectEnumerator];
    NSString *laterIdentifier = nil;

    while ((laterIdentifier = [laterEnumerator nextObject]) != nil) {
        if (!PCLedgerSafeIdentifier(laterIdentifier)) {
            if (error != NULL)
                *error = PCLedgerError(63,
                    @"Checkpoint rollback references an invalid edit identifier.");
            return NO;
        }

        NSString *editPath = [self editPathForIdentifier:laterIdentifier];
        NSString *editMetadataPath =
            [editPath stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *metadata =
            PCLedgerReadBoundDictionaryPropertyList(editMetadataPath);
        NSString *relative = [metadata objectForKey:@"relativePath"];

        if (![metadata isKindOfClass:[NSDictionary class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] ||
            ![[metadata objectForKey:@"editIdentifier"] isEqualToString:laterIdentifier] ||
            !PCLedgerRelativePathLexicallySafe(relative) ||
            [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil) {
            if (error != NULL)
                *error = PCLedgerError(64,
                    @"Checkpoint rollback references malformed retained edit authority.");
            return NO;
        }

        [originalEditMetadata setObject:metadata forKey:laterIdentifier];
        if ([desiredByPath objectForKey:relative] != nil)
            continue;

        NSString *beforeState=[self originalStateForEditMetadata:metadata];
        if (beforeState==nil) {
            if (error!=NULL) *error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: checkpoint original is unavailable or contradictory; nothing was changed.");
            return NO;
        }
        if ([beforeState isEqual:PCLedgerAbsentFileState])
            [desiredByPath setObject:[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"exists"] forKey:relative];
        else [desiredByPath setObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"exists",
            [editPath stringByAppendingPathComponent:@"before.data"],@"snapshot",beforeState,@"targetState",nil] forKey:relative];
    }

    NSArray *affectedPaths = [desiredByPath allKeys];
    NSMutableDictionary *generations=[NSMutableDictionary dictionary];
    NSEnumerator *pathEnumerator = [affectedPaths objectEnumerator];
    NSString *relative = nil;
    while ((relative = [pathEnumerator nextObject]) != nil) {
        NSDictionary *desired = [desiredByPath objectForKey:relative];
        NSString *snapshot = ([[desired objectForKey:@"exists"] boolValue]
            ? [desired objectForKey:@"snapshot"] : nil);
        NSDictionary *generation=nil;
        if (![self preflightRevertOfRelativePath:relative snapshotPath:snapshot generation:&generation error:error]) return NO;
        [generations setObject:generation forKey:relative];
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *operationIdentifier=[self reserveTaskRecordIdentifierOfKind:@"REVERTOP" error:error];
    if (operationIdentifier==nil) return NO;

    NSString *operationPath =
        [[_currentTaskPath stringByAppendingPathComponent:@"checkpoint-reverts"]
            stringByAppendingPathComponent:operationIdentifier];
    NSString *rollbackRoot = [operationPath stringByAppendingPathComponent:@"before"];
    if (![self retainWorkspaceStateForRelativePaths:affectedPaths
                                             atRoot:rollbackRoot
                                        generations:generations
                                              error:error]) {
        return NO;
    }

    NSMutableDictionary *checkpointTargetStates = [NSMutableDictionary dictionary];
    pathEnumerator = [affectedPaths objectEnumerator];
    while ((relative = [pathEnumerator nextObject]) != nil) {
        NSDictionary *desired = [desiredByPath objectForKey:relative];
        [checkpointTargetStates setObject:([[desired objectForKey:@"exists"] boolValue]
                ? [desired objectForKey:@"targetState"] : PCLedgerAbsentFileState)
                                   forKey:relative];
    }
    NSMutableDictionary *checkpointRecords = [NSMutableDictionary dictionaryWithObject:oldActive forKey:@"active-edits.plist"];
    laterEnumerator = [laterEditIdentifiers objectEnumerator];
    while ((laterIdentifier = [laterEnumerator nextObject]) != nil)
        [checkpointRecords setObject:[originalEditMetadata objectForKey:laterIdentifier]
                              forKey:[[@"edits" stringByAppendingPathComponent:laterIdentifier]
                                         stringByAppendingPathComponent:@"edit.plist"]];
    if (![self writeRevertIntentWithKind:@"revert_checkpoint"
                           operationPath:operationPath
                            rollbackRoot:rollbackRoot
                           affectedPaths:affectedPaths
                             generations:generations
                            targetStates:checkpointTargetStates
                 originalLedgerRecords:checkpointRecords
                   expectedActiveEdits:checkpointEdits
                                   error:error]) {
        return NO;
    }

    NSDate *revertedAt=[NSDate date];
    NSDictionary *completedOperation=[NSDictionary dictionaryWithObjectsAndKeys:
        @"revert_checkpoint",@"type",operationIdentifier,@"operationIdentifier",checkpointIdentifier,@"checkpointIdentifier",
        revertedAt,@"createdAt",affectedPaths,@"affectedPaths",nil];
    if (!PCDurableWriteObject(completedOperation,[operationPath stringByAppendingPathComponent:@"operation.plist"])) {
        if (error) *error=PCLedgerError(73,@"The checkpoint operation record could not be retained; no source change was applied.");
        return NO;
    }

    NSError *sourceError = nil;
    BOOL sourceApplied = YES, priorSourceChanged=NO;
    NSMutableDictionary *touched=[NSMutableDictionary dictionary];
    pathEnumerator = [affectedPaths objectEnumerator];
    while ((relative = [pathEnumerator nextObject]) != nil) {
        NSDictionary *desired = [desiredByPath objectForKey:relative];
        NSString *destination =
            [self canonicalWorkspacePathForRelativePath:relative error:&sourceError];
        if (destination == nil) {
            sourceApplied = NO;
            break;
        }

        if (![[desired objectForKey:@"exists"] boolValue]) {
            BOOL removed=NO;
            if (!PCLedgerRevertGenerationMatches(self,destination,[generations objectForKey:relative]) || !PCLedgerRemoveAndConfirm(destination,&sourceError,&removed)) {
                BOOL rolledBack=(priorSourceChanged && !removed && !PCLedgerErrorMutatedWorkspace(sourceError) &&
                    [self restoreWorkspaceStateForRelativePaths:affectedPaths fromRoot:rollbackRoot generations:touched admitted:generations mutationRecords:recoveryEffects error:NULL]);
                if (rolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
                if (error!=NULL) *error=(rolledBack ? (sourceError?:PCLedgerError(20,@"Revert failed; the witnessed changes were restored.")) :
                    (priorSourceChanged ? PCLedgerDivergenceError(128,@"Earlier checkpoint source changes remain and a removal could not be confirmed; the revert intent and rollback copy were retained.",YES,YES) : (sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: the admitted workspace generation changed; the intent and copy were retained."))));
                return NO;
            }
            if (removed) {
                priorSourceChanged=YES;
                if (!PCLedgerRememberRevertWrite(self,destination,relative,PCLedgerAbsentFileState,touched,recoveryEffects)) { sourceApplied=NO; break; }
            }
        } else {
            NSData *data = PCLedgerReadBoundRegularFile([desired objectForKey:@"snapshot"]);
            if (data == nil || !PCLedgerStateTokenMatches(PCLedgerSHA256ForData(data),[desired objectForKey:@"targetState"]) ||
                ![self restoreSnapshotData:data toPath:destination generation:[generations objectForKey:relative] error:&sourceError]) {
                sourceApplied = NO;
                break;
            }
            if (!PCLedgerStateTokenMatches([[generations objectForKey:relative] objectForKey:@"state"],[desired objectForKey:@"targetState"])) {
                priorSourceChanged=YES;
                if (!PCLedgerRememberRevertWrite(self,destination,relative,[desired objectForKey:@"targetState"],touched,recoveryEffects)) { sourceApplied=NO; break; }
            }
        }
    }

    if (!sourceApplied) {
        BOOL rolledBack=(priorSourceChanged && !PCLedgerErrorMutatedWorkspace(sourceError) &&
            [self restoreWorkspaceStateForRelativePaths:affectedPaths fromRoot:rollbackRoot generations:touched admitted:generations mutationRecords:recoveryEffects error:NULL]);
        if (rolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        if (error!=NULL) *error=(rolledBack ? (sourceError?:PCLedgerError(20,@"Revert failed; the witnessed changes were restored.")) :
            ((priorSourceChanged || PCLedgerErrorMutatedWorkspace(sourceError)) ? PCLedgerDivergenceError(128,@"Earlier source changes remain; the revert intent and copy were retained for reconciliation.",YES,YES) : (sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: source authority could not be established; the intent and copy were retained."))));
        return NO;
    }

    NSError *metadataError = nil;
    if (![self markEditIdentifiers:laterEditIdentifiers
                         revertedAt:revertedAt
                   mutationRecords:recoveryEffects
                              error:&metadataError]) {
        NSError *rollbackError = nil;
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                                    fromRoot:rollbackRoot
                                                                generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                       error:&rollbackError];
        BOOL metadataDiverged = [[[metadataError userInfo] objectForKey:@"reconciliation_required"] boolValue];
        if (error != NULL) {
            if (sourceRolledBack && !metadataDiverged)
                *error = metadataError;
            else
                *error = PCLedgerDivergenceError(69,
                    @"Checkpoint edit-authority update failed and complete rollback could not be proven. Reconciliation is required.",
                    !sourceRolledBack,
                    !sourceRolledBack);
        }
        if (sourceRolledBack && !metadataDiverged) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    [_activeEditIdentifiers removeAllObjects];
    [_activeEditIdentifiers addObjectsFromArray:checkpointEdits];

    NSError *journalError = nil;
    if (![self writeActiveEditManifest:&journalError]) {
        BOOL rollbackOK = YES;
        NSError *ignoredRollbackError = nil;
        if (![self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                 fromRoot:rollbackRoot
                                             generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                    error:&ignoredRollbackError])
            rollbackOK = NO;

        laterEnumerator = [laterEditIdentifiers objectEnumerator];
        while ((laterIdentifier = [laterEnumerator nextObject]) != nil) {
            NSString *metadataPath =
                [[self editPathForIdentifier:laterIdentifier]
                    stringByAppendingPathComponent:@"edit.plist"];
            if (PCDurableWriteObjectStatus([originalEditMetadata objectForKey:laterIdentifier],metadataPath)!=0) rollbackOK=NO;
            else if (![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        }

        [_activeEditIdentifiers removeAllObjects];
        [_activeEditIdentifiers addObjectsFromArray:oldActive];
        if (![self writeActiveEditManifest:NULL]) rollbackOK=NO;
        else { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

        if (error != NULL)
            *error = (rollbackOK
                ? (journalError != nil ? journalError :
                    PCLedgerError(70, @"Active-edit authority could not be persisted; checkpoint restoration was rolled back."))
                : PCLedgerPartialCommitError(71,
                    @"Active-edit authority persistence failed after source restoration and complete rollback could not be proven. Reconciliation and rebuild are required.",
                    YES));
        if (rollbackOK) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }
    { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

    /* the source restore and the active-edit journal are the ledger's
     * authority commit for a checkpoint revert (later audit-metadata failures
     * are already reported as committed partial commits), so the recovery
     * intent commits here. */
    if (![self commitRevertIntentAtOperationPath:operationPath sourceChanged:([touched count]>0U) error:error])
        return NO;

    NSMutableDictionary *updatedCheckpoint =
        [NSMutableDictionary dictionaryWithDictionary:checkpoint];
    [updatedCheckpoint setObject:revertedAt forKey:@"lastRevertedAt"];
    if (!PCDurableWriteObject(updatedCheckpoint, checkpointMetadataPath)) {
        if (error != NULL)
            *error = PCLedgerPartialCommitError(72,
                @"The checkpoint source and active-edit authority committed, but checkpoint audit metadata could not be retained. Reconciliation and rebuild are required.",
                YES);
        return NO;
    }

    NSError *summaryError = nil;
    if (![self appendTaskOperationSummary:completedOperation error:&summaryError]) {
        if (error != NULL)
            *error = PCLedgerPartialCommitError(74,
                @"The checkpoint restoration committed, but the task operation summary could not be retained. Reconciliation and rebuild are required.",
                YES);
        return NO;
    }

    if (![self retireSettledRevertIntentAtOperationPath:operationPath error:error]) return NO;
    [fm removeItemAtPath:rollbackRoot error:NULL];
    return YES;
    } @finally {
        if (error && *error!=nil && [recoveryEffects count]>0U) *error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],recoveryEffects);
        if (effects!=nil) {
            id reported=(error && *error!=nil ? [[*error userInfo] objectForKey:@"mutation_records"] : nil);
            NSArray *known=([reported isKindOfClass:[NSArray class]] ? reported : recoveryEffects);
            for (id item in known) if (![effects containsObject:item]) [effects addObject:item];
        }
    }
    return NO;
}

- (NSString *)relativePathForWorkspaceFile:(NSString *)path
{
    if (![path isKindOfClass:[NSString class]] || ![path isAbsolutePath]) return nil;
    char rootBytes[PATH_MAX], resolvedBytes[PATH_MAX]; struct stat st;
    if (realpath([_workspaceRoot fileSystemRepresentation],rootBytes)==NULL) return nil;
    NSString *root=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:rootBytes length:strlen(rootBytes)];
    NSString *probe=[path stringByStandardizingPath]; NSMutableArray *missing=[NSMutableArray array];
    while (lstat([probe fileSystemRepresentation],&st)!=0) {
        if (errno!=ENOENT || [probe isEqual:@"/"]) return nil;
        [missing insertObject:[probe lastPathComponent] atIndex:0U]; probe=[probe stringByDeletingLastPathComponent];
    }
    if (realpath([probe fileSystemRepresentation],resolvedBytes)==NULL) return nil;
    NSString *resolved=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolvedBytes length:strlen(resolvedBytes)];
    for (NSString *component in missing) resolved=[resolved stringByAppendingPathComponent:component];
    if ([resolved isEqual:root]) return @"";
    NSString *prefix=([root isEqual:@"/"] ? root : [root stringByAppendingString:@"/"]);
    return ([resolved hasPrefix:prefix] ? [resolved substringFromIndex:[prefix length]] : nil);
}

/* Confirm both the retained file and every created directory entry up to
 * before/.  Repeating this also settles a previous unconfirmed rename. */
- (BOOL)confirmTaskStartRetentionAtPath:(NSString *)path error:(NSError **)error
{
    NSString *root = [self taskBeforeRoot];
    NSString *cursor = path;
    if (pc_df_sync_file([path fileSystemRepresentation]) == 0) {
        while ([cursor length] >= [root length] && [cursor hasPrefix:root]) {
            if (pc_df_sync_parent_directory([cursor fileSystemRepresentation]) != 0) break;
            if ([cursor isEqualToString:root]) return YES;
            cursor = [cursor stringByDeletingLastPathComponent];
        }
    }
    if (error != NULL) *error = PCLedgerError(110, @"Task-start retention durability could not be confirmed; nothing was changed.");
    return NO;
}

- (BOOL)snapshotFileAtPath:(NSString *)path error:(NSError **)error
{ return [self snapshotFileAtPath:path admittedHash:nil error:error]; }

- (BOOL)snapshotFileAtPath:(NSString *)path admittedHash:(NSString *)admittedHash error:(NSError **)error
{
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (_currentTaskPath == nil) {
        if (![self beginTaskWithName:@"Automatic Agent Task" error:error])
            return NO;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *relative = [self relativePathForWorkspaceFile:path];

    if (relative == nil || [relative length] == 0) {
        if (error != NULL)
            *error = PCLedgerError(4,
                @"Refusing to retain a file outside the workspace.");
        return NO;
    }

    /* LT (W1-18-012): a task-start copy is never stored under a created-file marker name (revert would read it as a marker). */
    if ([relative hasSuffix:@".pantheon-code-created-file"]) {
        if (error != NULL)
            *error = PCLedgerError(4,
                @"Refusing to retain a file whose name ends in the reserved suffix .pantheon-code-created-file.");
        return NO;
    }

    NSString *destination =
        [[self taskBeforeRoot] stringByAppendingPathComponent:relative];

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *destinationParent=[destination stringByDeletingLastPathComponent];
    if (!PCLedgerSnapshotParent(_currentTaskPath,destinationParent,NO,error)) {
        if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: the task-start directory is aliased."); return NO;
    }

    /* VERIFIED_TASK_START_RETENTION.
     * "First snapshot wins" must only ever mean the first COMPLETE snapshot.
     * A snapshot is staged outside before/, verified against the bound bytes
     * of the workspace file, its SHA-256 recorded, and only then renamed into
     * place.  A file at the final name without an integrity record is either
     * a pre-AEI snapshot some edit already depends on (kept: prior semantics)
     * or the leftover of an interrupted/failed attempt that no edit has used;
     * in the latter case no edit can have changed the workspace file since
     * task start, so the snapshot is safely re-taken. */
    if ([fm fileExistsAtPath:[destination stringByAppendingString:@".pantheon-code-created-file"]]) {
        NSString *marker = [destination stringByAppendingString:@".pantheon-code-created-file"];
        NSDictionary *integrity = [self snapshotIntegrityMap];
        if (integrity == nil || [integrity objectForKey:relative] != nil || [fm fileExistsAtPath:destination] ||
            ![PCLedgerReadBoundRegularFile(marker) isEqualToData:[@"created" dataUsingEncoding:NSUTF8StringEncoding]]) {
            if (error != NULL) *error = PCLedgerError(120, @"RETAINED_STATE_UNVERIFIABLE: the task-start creation marker is inconsistent; nothing was changed.");
            return NO;
        }
        return [self confirmTaskStartRetentionAtPath:marker error:error];
    }

    struct stat destinationStat;
    int destinationStatus=lstat([destination fileSystemRepresentation],&destinationStat);
    if (destinationStatus!=0 && errno!=ENOENT) {
        if (error!=NULL) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: the task-start copy cannot be examined.");
        return NO;
    }
    if (destinationStatus==0) {
        if (!S_ISREG(destinationStat.st_mode)) {
            if (error!=NULL) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: the task-start copy is not a regular file.");
            return NO;
        }
        NSDictionary *integrity = [self snapshotIntegrityMap];
        if (integrity == nil) {
            if (error != NULL)
                *error = PCLedgerError(120,
                    @"RETAINED_STATE_UNVERIFIABLE: the task-start retention integrity record is unreadable; refusing further retention against it.");
            return NO;
        }
        id recordedHash=[integrity objectForKey:relative];
        if (recordedHash!=nil && (![recordedHash isKindOfClass:[NSString class]] || [recordedHash length]!=64U ||
            [recordedHash rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet]].location!=NSNotFound)) {
            if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: task-start integrity is malformed."); return NO;
        }
        if (recordedHash!=nil || [self taskHasEditMetadataForRelativePath:relative]) {
            if (PCLedgerReadBoundRegularFile(destination) == nil ||
                ![self verifyTaskStartSnapshotForRelativePath:relative snapshotPath:destination error:error]) return NO;
            return [self confirmTaskStartRetentionAtPath:destination error:error];
        }
        if (![fm removeItemAtPath:destination error:error])
            return NO;
    }

    /* Recover a previously durable staged copy before inspecting live source. */
    NSDictionary *retainedIntegrity = [self snapshotIntegrityMap];
    id priorHash = [retainedIntegrity objectForKey:relative];
    if (retainedIntegrity==nil || (priorHash!=nil && (![priorHash isKindOfClass:[NSString class]] || [priorHash length]!=64U ||
        [priorHash rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet]].location!=NSNotFound))) {
        if (error!=NULL) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: task-start integrity is unavailable or malformed.");
        return NO;
    }
    NSString *stagingRoot=[_currentTaskPath stringByAppendingPathComponent:@"snapshot-staging"];
    struct stat stagingCensus; BOOL stagingExisted=NO;
    if (priorHash!=nil) {
        struct stat directoryBefore,directoryAfter,stageWitness,finalCheck; NSString *matching=nil;
        if (lstat([stagingRoot fileSystemRepresentation],&directoryBefore)==0) {
            stagingExisted=YES; stagingCensus=directoryBefore;
            if (!S_ISDIR(directoryBefore.st_mode) || !PCLedgerSnapshotParent(_currentTaskPath,stagingRoot,NO,error)) {
                if (error!=NULL) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging is not an owned directory."); return NO;
            }
            NSError *listingError=nil; NSArray *names=[fm contentsOfDirectoryAtPath:stagingRoot error:&listingError];
            if (names==nil) { if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging cannot be listed."); return NO; }
            for (NSString *name in names) {
                NSString *candidate=[stagingRoot stringByAppendingPathComponent:name]; struct stat observed;
                NSString *digest=PCLedgerBoundFileDigest(candidate,&observed);
                if (digest==nil) { if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: a staged snapshot cannot be safely examined."); return NO; }
                if ([digest caseInsensitiveCompare:priorHash]==NSOrderedSame) {
                    if (matching!=nil) { if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: staged snapshot identity is ambiguous."); return NO; }
                    matching=candidate; stageWitness=observed;
                }
            }
            if (lstat([stagingRoot fileSystemRepresentation],&directoryAfter)!=0 || !PCLedgerSameStat(&directoryBefore,&directoryAfter)) {
                if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging changed during examination."); return NO;
            }
            if (matching!=nil) {
                NSString *parent=[destination stringByDeletingLastPathComponent]; struct stat checked;
                if (!PCLedgerSnapshotParent(_currentTaskPath,parent,YES,error) ||
                    !PCLedgerConfirmExistingFile(matching) || pc_df_confirm_parent_directory([matching fileSystemRepresentation])!=0 ||
                    ![self requireCurrentExecutionEpoch:error] || ![self revalidateCurrentTaskAuthority:error] ||
                    lstat([stagingRoot fileSystemRepresentation],&directoryAfter)!=0 || !PCLedgerSameStat(&directoryBefore,&directoryAfter) ||
                    !PCLedgerSnapshotParent(_currentTaskPath,parent,NO,error) ||
                    ![[[self snapshotIntegrityMap] objectForKey:relative] isEqual:priorHash] ||
                    lstat([matching fileSystemRepresentation],&checked)!=0 || !PCLedgerSameStat(&stageWitness,&checked) ||
                    !PCLedgerStateTokenMatches(PCLedgerBoundFileDigest(matching,&checked),priorHash) || !PCLedgerSameStat(&stageWitness,&checked) ||
                    lstat([destination fileSystemRepresentation],&finalCheck)==0 || errno!=ENOENT) {
                    if(error && *error==nil) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: the staged snapshot could not be confirmed for recovery."); return NO;
                }
                if (![fm moveItemAtPath:matching toPath:destination error:error]) return NO;
                if (![self confirmTaskStartRetentionAtPath:destination error:error] ||
                    ![self requireCurrentExecutionEpoch:error] ||
                    lstat([destination fileSystemRepresentation],&checked)!=0 || checked.st_dev!=stageWitness.st_dev || checked.st_ino!=stageWitness.st_ino ||
                    !PCLedgerStateTokenMatches(PCLedgerBoundFileDigest(destination,NULL),priorHash)) {
                    if(error && *error==nil) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: recovered task-start copy is unconfirmed."); return NO;
                }
                if (pc_df_confirm_parent_directory([matching fileSystemRepresentation])!=0) {
                    if(error) *error=PCLedgerError(110,@"Task-start copy was retained, but staging directory durability is unconfirmed."); return NO;
                }
                return YES;
            }
        } else if (errno!=ENOENT) {
            if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging is unavailable."); return NO;
        }
    }
    NSString *currentHash = (priorHash != nil ? PCLedgerBoundFileDigest(path,NULL) : nil);
    if ([self taskHasEditMetadataForRelativePath:relative] ||
        (priorHash != nil && !PCLedgerStateTokenMatches(currentHash,priorHash))) {
        if (error != NULL) *error = PCLedgerError(120, @"RETAINED_STATE_UNVERIFIABLE: the missing task-start copy cannot be reconstructed from the current file; nothing was changed.");
        return NO;
    }

    NSString *parent = [destination stringByDeletingLastPathComponent];

    if (!PCLedgerSnapshotParent(_currentTaskPath,parent,YES,error)) {
        return NO;
    }

    if (![fm fileExistsAtPath:path]) {
        if (priorHash != nil || [admittedHash length]>0U || ![PCLedgerFileStateToken(path) isEqual:PCLedgerAbsentFileState]) {
            if (error != NULL) *error = PCLedgerError(120, @"RETAINED_STATE_UNVERIFIABLE: the original file disappeared during retention; nothing was changed.");
            return NO;
        }
        NSString *marker =
            [destination stringByAppendingString:
                @".pantheon-code-created-file"];

        return PCDurableWriteString(@"created", marker, NSUTF8StringEncoding, error) &&
            [self confirmTaskStartRetentionAtPath:marker error:error];
    }

    if (priorHash!=nil) {
        struct stat currentDirectory;
        int status=lstat([stagingRoot fileSystemRepresentation],&currentDirectory);
        if ((stagingExisted && (status!=0 || !PCLedgerSameStat(&stagingCensus,&currentDirectory))) ||
            (!stagingExisted && (status==0 || errno!=ENOENT))) {
            if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging changed before fallback."); return NO;
        }
    }
    if (!PCLedgerSnapshotParent(_currentTaskPath,stagingRoot,YES,error)) return NO;
    NSString *staged = [stagingRoot stringByAppendingPathComponent:
        [[NSProcessInfo processInfo] globallyUniqueString]];

    NSData *sourceData = PCLedgerReadBoundRegularFile(path);
    NSError *copyError = nil;
    if (sourceData == nil || ![fm copyItemAtPath:path toPath:staged error:&copyError]) {
        [fm removeItemAtPath:staged error:NULL];
        if (error != NULL)
            *error = (copyError != nil ? copyError :
                PCLedgerError(110, @"The task-start copy of the file could not be retained; nothing was changed."));
        return NO;
    }

    struct stat stagingAfterCopy;
    if (lstat([stagingRoot fileSystemRepresentation],&stagingAfterCopy)!=0 || !S_ISDIR(stagingAfterCopy.st_mode)) {
        if(error) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: snapshot staging became unavailable."); return NO;
    }
    NSString *sourceHash = PCLedgerSHA256ForData(sourceData);
    struct stat stagedWitness;
    NSString *retained = PCLedgerBoundFileDigest(staged,&stagedWitness);
    NSString *expected = retained;
    if (sourceHash == nil || retained == nil ||
        (priorHash != nil && [retained caseInsensitiveCompare:priorHash] != NSOrderedSame) ||
        (admittedHash != nil && (![admittedHash isKindOfClass:[NSString class]] || [admittedHash length]==0U || [retained caseInsensitiveCompare:admittedHash] != NSOrderedSame)) ||
        [sourceHash caseInsensitiveCompare:retained] != NSOrderedSame) {
        if (error != NULL)
            *error = PCLedgerError(110,
                @"The task-start copy of the file could not be verified against the workspace file (incomplete write or concurrent change); nothing was changed.");
        return NO;
    }

    if (pc_df_sync_file([staged fileSystemRepresentation]) != 0 ||
        pc_df_confirm_parent_directory([staged fileSystemRepresentation]) != 0) {
        if (error != NULL) *error = PCLedgerError(110, @"Task-start copy durability could not be confirmed; nothing was changed.");
        return NO;
    }
    if (priorHash==nil && ![self recordSnapshotIntegrityHash:expected forRelativePath:relative error:error]) return NO;
    struct stat checked, missing;
    if (![self requireCurrentExecutionEpoch:error] || ![self revalidateCurrentTaskAuthority:error] ||
        !PCLedgerSnapshotParent(_currentTaskPath,stagingRoot,NO,error) ||
        lstat([stagingRoot fileSystemRepresentation],&missing)!=0 || !PCLedgerSameStat(&stagingAfterCopy,&missing) ||
        !PCLedgerSnapshotParent(_currentTaskPath,parent,NO,error) ||
        ![[[self snapshotIntegrityMap] objectForKey:relative] isEqual:(priorHash!=nil ? priorHash : expected)] ||
        !PCLedgerStateTokenMatches(PCLedgerBoundFileDigest(staged,&checked),expected) || !PCLedgerSameStat(&stagedWitness,&checked) ||
        lstat([destination fileSystemRepresentation],&missing)==0 || errno!=ENOENT) {
        if(error && *error==nil) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: staged task-start copy changed before publication."); return NO;
    }
    if (![fm moveItemAtPath:staged toPath:destination error:error]) return NO;
    if (![self confirmTaskStartRetentionAtPath:destination error:error] || ![self requireCurrentExecutionEpoch:error] ||
        lstat([destination fileSystemRepresentation],&checked)!=0 || checked.st_dev!=stagedWitness.st_dev || checked.st_ino!=stagedWitness.st_ino ||
        !PCLedgerStateTokenMatches(PCLedgerBoundFileDigest(destination,NULL),expected)) {
        if(error && *error==nil) *error=PCLedgerError(120,@"RETAINED_STATE_UNVERIFIABLE: published task-start copy is unconfirmed."); return NO;
    }
    if (pc_df_confirm_parent_directory([staged fileSystemRepresentation])!=0) {
        if(error) *error=PCLedgerError(110,@"Task-start copy was retained, but staging directory durability is unconfirmed."); return NO;
    }
    return YES;
}

- (NSString *)retainFileForEditAtPath:(NSString *)path
                         originalHash:(NSString *)originalHash
                   intendedResultHash:(NSString *)intendedResultHash
                                error:(NSError **)error
{
    if (originalHash!=nil && ![originalHash isKindOfClass:[NSString class]]) {
        if (error!=NULL) *error=PCLedgerError(111,@"The admitted original digest is malformed; nothing was changed.");
        return nil;
    }
    if (![self requireCurrentExecutionEpoch:error]) return nil;
    if (_currentTaskPath == nil) {
        if (![self beginTaskWithName:@"Automatic Agent Task" error:error])
            return nil;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return nil;

    if (![self snapshotFileAtPath:path admittedHash:(originalHash ?: @"") error:error])
        return nil;

    NSString *relative = [self relativePathForWorkspaceFile:path];

    if (relative == nil) {
        if (error != NULL)
            *error = PCLedgerError(5,
                @"Refusing to retain an edit outside the workspace.");
        return nil;
    }

    NSString *editID=[self reserveTaskRecordIdentifierOfKind:@"EDIT" error:error];
    if (editID==nil) return nil;
    NSString *editPath = [self editPathForIdentifier:editID];

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:editPath
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return nil;
    }

    NSString *beforeDataPath =
        [editPath stringByAppendingPathComponent:@"before.data"];

    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL exists = [fm fileExistsAtPath:path];

    if (exists) {
        if (![fm copyItemAtPath:path
                         toPath:beforeDataPath
                          error:error]) {
            [fm removeItemAtPath:editPath error:NULL];
            return nil;
        }
        /* the retained pre-edit bytes must be exactly the bytes the
         * caller verified.  A mismatch is either an incomplete copy or an
         * external change between the stale-hash check and retention. */
        NSString *retainedHash = [self sha256ForFileAtPath:beforeDataPath];
        if (![originalHash isKindOfClass:[NSString class]] || [originalHash length]==0U ||
            retainedHash == nil || [retainedHash caseInsensitiveCompare:originalHash] != NSOrderedSame) {
            [fm removeItemAtPath:editPath error:NULL];
            if (error != NULL)
                *error = PCLedgerError(111,
                    @"STALE_SOURCE: the file changed (or could not be fully retained) between the stale-hash check and retention; nothing was changed. Reread the file before editing.");
            return nil;
        }
    } else {
        if ([originalHash length]>0U || ![PCLedgerFileStateToken(path) isEqual:PCLedgerAbsentFileState]) {
            [fm removeItemAtPath:editPath error:NULL];
            if (error!=NULL) *error=PCLedgerError(111,@"STALE_SOURCE: the admitted original is unavailable; nothing was changed.");
            return nil;
        }
        if (!PCDurableWriteString(@"created", [editPath stringByAppendingPathComponent:@"created.marker"], NSUTF8StringEncoding, error)) {
            return nil;
        }
    }
    /* IR1 R-04: the retained original (or created marker) is durable before the workspace write. */
    if (pc_df_sync_file([[editPath stringByAppendingPathComponent:(exists ? @"before.data" : @"created.marker")] fileSystemRepresentation]) != 0) {
        [fm removeItemAtPath:editPath error:NULL];
        if (error != NULL)
            /* G5C16: own number (was 124, the stale-epoch fence's code, which the header reserves for the fence alone). */
            *error = PCLedgerError(129, @"The retained original could not be made durable; nothing was changed.");
        return nil;
    }

    unsigned long long fenceEpoch = 0ULL;
    NSString *fenceLineage = nil;
    NSString *fenceSegment = nil;
    @synchronized(self) {
        fenceEpoch = _executionFenceEpoch;
        fenceLineage = [[_executionFenceLineageIdentifier retain] autorelease];
        fenceSegment = [[_executionFenceSegmentIdentifier retain] autorelease];
    }
    NSMutableDictionary *metadata =
        [NSMutableDictionary dictionaryWithObjectsAndKeys:
            editID, @"editIdentifier",
            relative, @"relativePath",
            (originalHash != nil ? originalHash : @""), @"originalSHA256",
            [NSDate date], @"retainedAt",
            [NSNumber numberWithBool:exists], @"fileExisted",
            nil];
    /* PENDING_EDIT_INTENT: until recordEditIdentifier: lands, the
     * intended result is the only other workspace state this edit can explain. */
    if ([intendedResultHash isKindOfClass:[NSString class]] && [intendedResultHash length] > 0U)
        [metadata setObject:intendedResultHash forKey:@"intendedResultSHA256"];
    /* MUTATION_PROVENANCE: the mutation is bound to the workspace
     * execution epoch (and lineage/segment when the writer holds them) it was
     * retained under. Provenance only: no decision reads these keys. */
    [metadata setObject:[NSNumber numberWithUnsignedLongLong:fenceEpoch]
                 forKey:@"executionEpoch"];
    if (fenceLineage != nil)
        [metadata setObject:fenceLineage forKey:@"lineageIdentifier"];
    if (fenceSegment != nil)
        [metadata setObject:fenceSegment forKey:@"segmentIdentifier"];

    if (!PCDurableWriteObject(metadata, [editPath stringByAppendingPathComponent:@"edit.plist"])) {
        if (error != NULL)
            *error = PCLedgerError(6,
                @"Unable to write retained edit metadata.");
        return nil;
    }
    /* IR1 R-04: edit metadata, the edit directory's entries and the edit directory itself are durable. */
    if (pc_df_sync_file([[editPath stringByAppendingPathComponent:@"edit.plist"] fileSystemRepresentation]) != 0 ||
        pc_df_sync_parent_directory([[editPath stringByAppendingPathComponent:@"edit.plist"] fileSystemRepresentation]) != 0 ||
        pc_df_sync_parent_directory([editPath fileSystemRepresentation]) != 0) {
        [fm removeItemAtPath:editPath error:NULL];
        if (error != NULL)
            *error = PCLedgerError(6,
                @"Unable to write retained edit metadata durably.");
        return nil;
    }

    [_activeEditIdentifiers addObject:editID];

    if (![self writeActiveEditManifest:error]) {
        [_activeEditIdentifiers removeLastObject];
        return nil;
    }

    return editID;
}

- (BOOL)recordEditIdentifier:(NSString *)editIdentifier
                        path:(NSString *)path
                originalHash:(NSString *)originalHash
                  resultHash:(NSString *)resultHash
                        diff:(NSString *)diff
                       error:(NSError **)error
{
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *editPath = [self editPathForIdentifier:editIdentifier];

    if (editPath == nil || ![_activeEditIdentifiers containsObject:editIdentifier]) {
        if (error != NULL)
            *error = PCLedgerError(7, @"No active retained edit exists.");
        return NO;
    }

    NSString *relative = [self relativePathForWorkspaceFile:path];
    if (!PCLedgerRelativePathLexicallySafe(relative) ||
        [self canonicalWorkspacePathForRelativePath:relative error:NULL] == nil) {
        if (error != NULL)
            *error = PCLedgerError(105, @"The completed edit path is outside current workspace authority.");
        return NO;
    }

    NSMutableDictionary *metadata =
        [NSMutableDictionary dictionaryWithObjectsAndKeys:
            editIdentifier, @"editIdentifier",
            (relative != nil ? relative : @""), @"relativePath",
            (originalHash != nil ? originalHash : @""), @"originalSHA256",
            (resultHash != nil ? resultHash : @""), @"resultSHA256",
            (diff != nil ? diff : @""), @"diff",
            [NSDate date], @"completedAt",
            [NSNumber numberWithBool:NO], @"reverted",
            nil];
    /* carry the retained provenance into the completed record.  fileExisted is carried too -
     * reconcilePendingEdits reads it from the NEXT recorded edit of the same path to establish the state the pending
     * edit's path was in; dropping it made a created-file edit read as "existing" and fail closed wrongly. */
    {
        NSDictionary *retained = PCLedgerReadBoundDictionaryPropertyList(
            [editPath stringByAppendingPathComponent:@"edit.plist"]);
        NSString *key = nil;
        NSEnumerator *keys = [[NSArray arrayWithObjects:@"fileExisted", @"executionEpoch",
            @"lineageIdentifier", @"segmentIdentifier", nil] objectEnumerator];
        while ((key = [keys nextObject]) != nil) {
            id value = [retained objectForKey:key];
            if (value != nil) [metadata setObject:value forKey:key];
        }
    }

    if (!PCDurableWriteObject(metadata, [editPath stringByAppendingPathComponent:@"edit.plist"])) {
        if (error != NULL)
            *error = PCLedgerError(8,
                @"Unable to record edit metadata.");
        return NO;
    }

    return YES;
}

- (BOOL)writeActiveEditManifest:(NSError **)error
{
    if (_currentTaskPath == nil)
        return YES;

    NSString *path =
        [_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"];

    if (!PCDurableWriteObject(_activeEditIdentifiers, path) ||
        !PCLedgerConfirmExistingFile(path) ||                                /* confirmation of the journal write */
        pc_df_confirm_parent_directory([path fileSystemRepresentation]) != 0) {   /* is durable before the workspace write */
        if (error != NULL)
            *error = PCLedgerError(9,
                @"Unable to update active edit history.");
        return NO;
    }

    return YES;
}

- (NSString *)sha256ForFileAtPath:(NSString *)path
{
    return PCLedgerSHA256ForData(PCLedgerReadBoundRegularFile(path));
}

- (BOOL)restoreSnapshotData:(NSData *)data toPath:(NSString *)path error:(NSError **)error
{ return [self restoreSnapshotData:data toPath:path generation:nil error:error]; }

- (BOOL)restoreSnapshotData:(NSData *)data toPath:(NSString *)path generation:(NSDictionary *)generation error:(NSError **)error
{
    if (data == nil || path == nil) {
        if (error != NULL)
            *error = PCLedgerError(10, @"No retained data is available.");
        return NO;
    }

    if (generation!=nil && PCLedgerStateTokenMatches(PCLedgerSHA256ForData(data),[generation objectForKey:@"state"])) {
        if (PCLedgerRevertGenerationMatches(self,path,generation)) return YES;
        if (error && *error==nil) *error=PCLedgerError(20,@"REVERT_CONFLICT: the admitted workspace generation changed.");
        return NO;
    }
    NSString *parent = [path stringByDeletingLastPathComponent];

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:parent
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    /* IR1 R-04: a revert writes user source; same durable writer as the patch (permissions of an existing file kept). */
    {
        NSDictionary *context=(generation!=nil ? [NSDictionary dictionaryWithObjectsAndKeys:self,@"ledger",path,@"path",generation,@"generation",nil] : nil);
        int written = (context!=nil ? pc_df_write_file_checked([path fileSystemRepresentation], [data bytes], (size_t)[data length], -1, PCLedgerBeforeRevertRename, (void *)context) : pc_df_write_file([path fileSystemRepresentation], [data bytes], (size_t)[data length], -1));
        /* Rev5 closure S5 (W1-18-001): -2 means only the directory sync failed; it is retried once before the caller is told. */
        if (written == -2 && pc_df_sync_parent_directory([path fileSystemRepresentation]) == 0) written = 0;
        if (written == -2) {   /* G5C9 DH-2: the restored bytes are in place but not proven durable */
            if (error != NULL)
                *error = PCLedgerPartialCommitError(11,
                    @"Retained file data was restored but its directory entry could not be made durable; the workspace changed and reconciliation is required.",
                    YES);
            return NO;
        }
        if (written != 0) {
            if (error != NULL)
                *error = PCLedgerError(11,
                    (context!=nil && errno==ESTALE ? @"REVERT_CONFLICT: the admitted workspace generation changed; the revert intent and copy were retained." : @"Unable to restore retained file data."));
            return NO;
        }
    }

    return YES;
}

- (BOOL)revertLastEdit:(NSError **)error
{ return [self revertLastEditWithMutationRecords:nil error:error]; }

- (BOOL)revertLastEditWithMutationRecords:(NSMutableArray *)effects error:(NSError **)error
{
    NSMutableArray *recoveryEffects=[NSMutableArray array];
    if (error) *error=nil;
    @try {
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    /* interrupted reverts are resolved inside the ledger before any new revert, so a stale
     * STARTED intent can never be rolled back over a later legitimate revert. Fails closed. */
    if (![self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:recoveryEffects]) return NO;
    if (_currentTaskPath == nil || [_activeEditIdentifiers count] == 0) {
        if (error != NULL)
            *error = PCLedgerError(12,
                @"There is no active agent edit to revert.");
        return NO;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *editID = [_activeEditIdentifiers lastObject];
    NSString *editPath = [self editPathForIdentifier:editID];
    NSString *metadataPath = [editPath stringByAppendingPathComponent:@"edit.plist"];
    NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(metadataPath);
    NSString *relative = [metadata objectForKey:@"relativePath"];
    NSString *resultHash = [metadata objectForKey:@"resultSHA256"];

    if (![metadata isKindOfClass:[NSDictionary class]] ||
        ![[metadata objectForKey:@"editIdentifier"] isKindOfClass:[NSString class]] ||
        ![[metadata objectForKey:@"editIdentifier"] isEqualToString:editID] ||
        !PCLedgerRelativePathLexicallySafe(relative) ||
        (resultHash != nil && ![resultHash isKindOfClass:[NSString class]])) {
        if (error != NULL)
            *error = PCLedgerError(35,
                @"The retained edit metadata is missing or malformed; refusing to revert from incomplete authority.");
        return NO;
    }

    NSString *destination = [self canonicalWorkspacePathForRelativePath:relative error:error];
    if (destination == nil) return NO;

    NSDictionary *sample=PCLedgerGeneration(destination);
    if (sample==nil) { if(error)*error=PCLedgerError(20,@"REVERT_CONFLICT: workspace generation unavailable."); return NO; }
    NSMutableDictionary *generation=[NSMutableDictionary dictionaryWithDictionary:sample];
    [generation setObject:relative forKey:@"relative"];
    NSDictionary *generations=[NSDictionary dictionaryWithObject:generation forKey:relative];
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([resultHash length] > 0) {
        if (![fm fileExistsAtPath:destination]) {
            if (error != NULL)
                *error = PCLedgerError(13,
                    @"Refusing to revert: the file no longer exists at the retained edited state.");
            return NO;
        }
        NSString *currentHash = [self sha256ForFileAtPath:destination];
        if (currentHash == nil ||
            [currentHash caseInsensitiveCompare:resultHash] != NSOrderedSame) {
            if (error != NULL)
                *error = PCLedgerError(13,
                    @"Refusing to revert: the file changed after the agent edit.");
            return NO;
        }
    } else {
        /* PENDING_EDIT_POINT_OF_USE.
         * The edit never recorded its outcome (failed or interrupted
         * transaction).  Only two workspace states are explained by it: its
         * retained original (never applied - withdraw it without touching the
         * workspace) and its intended result (applied but unrecorded - restore
         * the original).  Anything else may be external bytes: refuse. */
        NSDictionary *acceptable = [self pendingEditAcceptableStatesForMetadata:metadata];
        NSString *currentState = PCLedgerFileStateToken(destination);
        BOOL atOriginal = PCLedgerStateTokenMatches(currentState, [acceptable objectForKey:@"original"]);
        BOOL atIntended = PCLedgerStateTokenMatches(currentState, [acceptable objectForKey:@"intended"]);
        if (!atOriginal && !atIntended) {
            if (error != NULL)
                *error = PCLedgerDivergenceError(116,
                    @"REVERT_CONFLICT: the most recent agent edit never recorded its outcome, and the file is now neither its retained original nor the edit's intended result. Refusing to overwrite what may be external changes; reconcile the file manually.",
                    NO, NO);
            return NO;
        }
        if (atOriginal) {
            if (!PCLedgerGenerationMatches(destination,generation)) { if(error)*error=PCLedgerError(20,@"REVERT_CONFLICT: workspace generation changed."); return NO; }
            BOOL withdrawn=[self abandonUnappliedEditIdentifier:editID knownUnapplied:NO error:error];
            if (withdrawn) {
                NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"];
                NSString *metadataPath=[[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
                for (id record in [NSArray arrayWithObjects:journal,metadataPath,editID,nil]) if (![recoveryEffects containsObject:record]) [recoveryEffects addObject:record];
            }
            return withdrawn;
        }
    }

    /* verify the retained pre-edit copy before any workspace mutation. */
    NSString *targetState=[self originalStateForEditMetadata:metadata];
    if (targetState==nil) {
        if (error!=NULL) *error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: the pre-edit original is unavailable or contradictory; nothing was changed.");
        return NO;
    }
    BOOL restoresToAbsence=[targetState isEqual:PCLedgerAbsentFileState];

    NSString *operationIdentifier=[self reserveTaskRecordIdentifierOfKind:@"REVERTOP" error:error];
    if (operationIdentifier==nil) return NO;
    NSString *operationPath =
        [[_currentTaskPath stringByAppendingPathComponent:@"revert-operations"]
            stringByAppendingPathComponent:operationIdentifier];
    NSString *rollbackRoot = [operationPath stringByAppendingPathComponent:@"before"];
    NSArray *affectedPaths = [NSArray arrayWithObject:relative];
    if (![self retainWorkspaceStateForRelativePaths:affectedPaths
                                             atRoot:rollbackRoot
                                        generations:generations
                                              error:error]) {
        return NO;
    }

    NSArray *oldActive = [NSArray arrayWithArray:_activeEditIdentifiers];
    if (![self writeRevertIntentWithKind:@"revert_last_edit"
                           operationPath:operationPath
                            rollbackRoot:rollbackRoot
                           affectedPaths:affectedPaths
                             generations:generations
                            targetStates:[NSDictionary dictionaryWithObject:targetState forKey:relative]
                 originalLedgerRecords:[NSDictionary dictionaryWithObjectsAndKeys:
                     metadata, [[@"edits" stringByAppendingPathComponent:editID] stringByAppendingPathComponent:@"edit.plist"],
                     oldActive, @"active-edits.plist", nil]
                   expectedActiveEdits:[oldActive subarrayWithRange:NSMakeRange(0U, [oldActive count] > 0U ? [oldActive count] - 1U : 0U)]
                                   error:error]) {
        return NO;
    }
    NSError *sourceError = nil;
    BOOL sourceChanged = NO;
    NSMutableDictionary *touched=[NSMutableDictionary dictionary];

    if (restoresToAbsence) {
        if (!PCLedgerRevertGenerationMatches(self,destination,generation) || !PCLedgerRemoveAndConfirm(destination,&sourceError,&sourceChanged)) {
            if (error!=NULL) *error=(sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: the admitted workspace generation changed; the intent and copy were retained."));
            return NO;
        }
    } else {
        NSData *before = PCLedgerReadBoundRegularFile(
            [editPath stringByAppendingPathComponent:@"before.data"]);
        if (before == nil || !PCLedgerStateTokenMatches(PCLedgerSHA256ForData(before),targetState) ||
            ![self restoreSnapshotData:before toPath:destination generation:generation error:&sourceError]) {
            /* Rev5 closure S5 (W1-18-001): when the restore left bytes in the workspace (-2) the intent and rollback copy are
             * NOT deleted: the operation is rolled back below like any other source failure, and an unrecoverable rollback
             * keeps its STARTED intent for interrupted-revert recovery. */
            if (!PCLedgerErrorMutatedWorkspace(sourceError)) {
                if (error != NULL)
                    *error = (sourceError != nil ? sourceError :
                        PCLedgerError(77, @"Retained pre-edit data could not be restored."));
                return NO;
            }
        }
        sourceChanged = !PCLedgerStateTokenMatches([generation objectForKey:@"state"],targetState);
        NSString *expected = PCLedgerSHA256ForData(before);
        NSString *actual = [self sha256ForFileAtPath:destination];
        if (sourceError == nil &&
            (expected == nil || actual == nil ||
             [expected caseInsensitiveCompare:actual] != NSOrderedSame))
            sourceError = PCLedgerError(78, @"Reverted file restoration could not be verified.");
    }

    if (sourceChanged && sourceError==nil && !PCLedgerRememberRevertWrite(self,destination,relative,targetState,touched,recoveryEffects)) {
        if (error) *error=PCLedgerDivergenceError(128,@"The restored source generation could not be established; the intent and copy were retained.",YES,YES); return NO;
    }

    if (sourceError != nil) {
        NSError *rollbackError = nil;
        BOOL rolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                              fromRoot:rollbackRoot
                                                          generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                 error:&rollbackError];
        if (error != NULL)
            *error = (rolledBack ? PCLedgerErrorAfterRollback(sourceError) :
                PCLedgerPartialCommitError(79,
                    @"Revert validation failed and the original workspace state could not be proven restored. Reconciliation and rebuild are required.",
                    sourceChanged));
        if (rolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    NSMutableDictionary *updated = [NSMutableDictionary dictionaryWithDictionary:metadata];
    [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
    [updated setObject:[NSDate date] forKey:@"revertedAt"];
    if (!PCDurableWriteObject(updated, metadataPath)) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                                    fromRoot:rollbackRoot
                                                                generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                       error:NULL];
        BOOL metadataRolledBack = (PCDurableWriteObjectStatus(metadata,metadataPath)==0);
        if (metadataRolledBack && ![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        if (error != NULL) {
            if (sourceRolledBack && metadataRolledBack)
                *error = PCLedgerError(80,
                    @"Revert metadata could not be retained; the workspace and edit metadata were restored.");
            else
                *error = PCLedgerDivergenceError(81,
                    @"Revert metadata persistence failed and complete rollback could not be proven. Reconciliation is required.",
                    !sourceRolledBack,
                    !sourceRolledBack);
        }
        if (sourceRolledBack && metadataRolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    [_activeEditIdentifiers removeLastObject];
    NSError *journalError = nil;
    if (![self writeActiveEditManifest:&journalError]) {
        BOOL rollbackOK = YES;
        if (![self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                 fromRoot:rollbackRoot
                                             generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                    error:NULL])
            rollbackOK = NO;
        if (PCDurableWriteObjectStatus(metadata,metadataPath)!=0) rollbackOK=NO;
            else if (![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        [_activeEditIdentifiers removeAllObjects];
        [_activeEditIdentifiers addObjectsFromArray:oldActive];
        if (![self writeActiveEditManifest:NULL]) rollbackOK=NO;
        else { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

        if (error != NULL)
            *error = (rollbackOK
                ? (journalError != nil ? journalError :
                    PCLedgerError(82, @"Active-edit journal persistence failed; the revert was rolled back."))
                : PCLedgerPartialCommitError(83,
                    @"Active-edit journal persistence failed after source mutation and complete rollback could not be proven. Reconciliation and rebuild are required.",
                    YES));
        if (rollbackOK) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }
    { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

    if (![self commitRevertIntentAtOperationPath:operationPath sourceChanged:([touched count]>0U) error:error])
        return NO;
    [fm removeItemAtPath:operationPath error:NULL];
    return YES;
    } @finally {
        if (error && *error!=nil && [recoveryEffects count]>0U) *error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],recoveryEffects);
        if (effects!=nil) {
            id reported=(error && *error!=nil ? [[*error userInfo] objectForKey:@"mutation_records"] : nil);
            NSArray *known=([reported isKindOfClass:[NSArray class]] ? reported : recoveryEffects);
            for (id item in known) if (![effects containsObject:item]) [effects addObject:item];
        }
    }
    return NO;
}

- (BOOL)revertFileAtRelativePath:(NSString *)relativePath error:(NSError **)error
{ return [self revertFileAtRelativePath:relativePath mutationRecords:nil error:error]; }

- (BOOL)revertFileAtRelativePath:(NSString *)relativePath mutationRecords:(NSMutableArray *)effects error:(NSError **)error
{
    NSMutableArray *recoveryEffects=[NSMutableArray array];
    if (error) *error=nil;
    @try {
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    /* interrupted reverts are resolved inside the ledger before any new revert, so a stale
     * STARTED intent can never be rolled back over a later legitimate revert. Fails closed. */
    if (![self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:recoveryEffects]) return NO;
    if (_currentTaskPath == nil) {
        if (error != NULL)
            *error = PCLedgerError(14, @"There is no active task to revert.");
        return NO;
    }

    if (!PCLedgerRelativePathLexicallySafe(relativePath)) {
        if (error != NULL)
            *error = PCLedgerError(15,
                @"A workspace-relative file path is required.");
        return NO;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *destination =
        [self canonicalWorkspacePathForRelativePath:relativePath error:error];
    if (destination == nil) return NO;

    NSString *snapshot = [[self taskBeforeRoot] stringByAppendingPathComponent:relativePath];
    NSString *createdMarker = [snapshot stringByAppendingString:@".pantheon-code-created-file"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *snapshotState=PCLedgerFileStateToken(snapshot), *markerState=PCLedgerFileStateToken(createdMarker);
    if (snapshotState==nil || markerState==nil) { if (error!=NULL) *error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: task-start original is unavailable."); return NO; }
    BOOL snapshotExists = ![snapshotState isEqual:PCLedgerAbsentFileState];
    BOOL createdFile = ![markerState isEqual:PCLedgerAbsentFileState];

    NSDictionary *taskIntegrity=[self snapshotIntegrityMap];
    if (taskIntegrity==nil || (snapshotExists && createdFile) ||
        (createdFile && ([taskIntegrity objectForKey:relativePath]!=nil ||
         ![PCLedgerReadBoundRegularFile(createdMarker) isEqualToData:[@"created" dataUsingEncoding:NSUTF8StringEncoding]])) ||
        (snapshotExists && PCLedgerReadBoundRegularFile(snapshot)==nil)) {
        if (error!=NULL) *error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: task-start original is unavailable or contradictory; nothing was changed.");
        return NO;
    }
    if (!snapshotExists && !createdFile) {
        if (error != NULL)
            *error = PCLedgerError(16,
                @"No task-start snapshot exists for that file.");
        return NO;
    }

    NSDictionary *generation=nil;
    if (![self preflightRevertOfRelativePath:relativePath snapshotPath:(snapshotExists ? snapshot : nil) generation:&generation error:error]) return NO;
    NSDictionary *generations=[NSDictionary dictionaryWithObject:generation forKey:relativePath];

    /* never restore from a task-start copy that fails its recorded integrity. */
    if (!createdFile &&
        ![self verifyTaskStartSnapshotForRelativePath:relativePath snapshotPath:snapshot error:error])
        return NO;
    NSString *fileTargetState=(createdFile ? PCLedgerAbsentFileState : [self sha256ForFileAtPath:snapshot]);
    id savedTaskHash=[taskIntegrity objectForKey:relativePath];
    if (fileTargetState==nil || (savedTaskHash!=nil && (!createdFile && !PCLedgerStateTokenMatches(fileTargetState,savedTaskHash)))) {
        if (error!=NULL) *error=PCLedgerError(121,@"RETAINED_STATE_CORRUPT: the task-start snapshot changed; nothing was changed.");
        return NO;
    }

    NSArray *oldActive = [NSArray arrayWithArray:_activeEditIdentifiers];
    NSMutableArray *targetEditIdentifiers = [NSMutableArray array];
    NSMutableDictionary *originalMetadata = [NSMutableDictionary dictionary];
    NSEnumerator *editEnumerator = [oldActive objectEnumerator];
    NSString *editID = nil;
    while ((editID = [editEnumerator nextObject]) != nil) {
        NSString *metadataPath =
            [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(metadataPath);
        if (![metadata isKindOfClass:[NSDictionary class]]) {
            if (error != NULL)
                *error = PCLedgerError(84, @"Active edit metadata is missing during file revert.");
            return NO;
        }
        if ([[metadata objectForKey:@"relativePath"] isEqualToString:relativePath]) {
            [targetEditIdentifiers addObject:editID];
            [originalMetadata setObject:metadata forKey:editID];
        }
    }

    if ([targetEditIdentifiers count] == 0) {
        if (error != NULL)
            *error = PCLedgerError(85, @"No active retained edit exists for that file.");
        return NO;
    }

    NSString *operationIdentifier=[self reserveTaskRecordIdentifierOfKind:@"REVERTOP" error:error];
    if (operationIdentifier==nil) return NO;
    NSString *operationPath =
        [[_currentTaskPath stringByAppendingPathComponent:@"revert-operations"]
            stringByAppendingPathComponent:operationIdentifier];
    NSString *rollbackRoot = [operationPath stringByAppendingPathComponent:@"before"];
    NSArray *affectedPaths = [NSArray arrayWithObject:relativePath];
    if (![self retainWorkspaceStateForRelativePaths:affectedPaths
                                             atRoot:rollbackRoot
                                        generations:generations
                                              error:error]) {
        return NO;
    }

    NSMutableDictionary *revertRecords = [NSMutableDictionary dictionaryWithObject:oldActive forKey:@"active-edits.plist"];
    NSEnumerator *recordEnumerator = [targetEditIdentifiers objectEnumerator];
    NSString *recordIdentifier = nil;
    while ((recordIdentifier = [recordEnumerator nextObject]) != nil)
        [revertRecords setObject:[originalMetadata objectForKey:recordIdentifier]
                          forKey:[[@"edits" stringByAppendingPathComponent:recordIdentifier]
                                     stringByAppendingPathComponent:@"edit.plist"]];
    if (![self writeRevertIntentWithKind:@"revert_file"
                           operationPath:operationPath
                            rollbackRoot:rollbackRoot
                           affectedPaths:affectedPaths
                             generations:generations
                            targetStates:(fileTargetState != nil
                                ? [NSDictionary dictionaryWithObject:fileTargetState forKey:relativePath]
                                : [NSDictionary dictionary])
                 originalLedgerRecords:revertRecords
                   expectedActiveEdits:PCLedgerJournalWithoutIdentifiers(oldActive, targetEditIdentifiers)
                                   error:error]) {
        return NO;
    }

    NSError *sourceError = nil;
    BOOL sourceChanged=NO;
    NSMutableDictionary *touched=[NSMutableDictionary dictionary];
    if (createdFile) {
        if (!PCLedgerRevertGenerationMatches(self,destination,generation) || !PCLedgerRemoveAndConfirm(destination,&sourceError,&sourceChanged)) {
            if (error!=NULL) *error=(sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: the admitted workspace generation changed; the intent and copy were retained."));
            return NO;
        }
    } else {
        NSData *data = PCLedgerReadBoundRegularFile(snapshot);
        if (data == nil || !PCLedgerStateTokenMatches(PCLedgerSHA256ForData(data),fileTargetState) ||
            ![self restoreSnapshotData:data toPath:destination generation:generation error:&sourceError]) {
            if (!PCLedgerErrorMutatedWorkspace(sourceError)) {   /* Rev5 closure S5 (W1-18-001): see -revertLastEdit: */
                if (error != NULL)
                    *error = (sourceError != nil ? sourceError :
                        PCLedgerError(16, @"No task-start snapshot data is available for that file."));
                return NO;
            }
        }
        NSString *expected = PCLedgerSHA256ForData(data);
        NSString *actual = [self sha256ForFileAtPath:destination];
        if (sourceError == nil &&
            (expected == nil || actual == nil ||
             [expected caseInsensitiveCompare:actual] != NSOrderedSame))
            sourceError = PCLedgerError(88, @"Task-start file restoration could not be verified.");
    }

    if (!createdFile && sourceError==nil) sourceChanged=!PCLedgerStateTokenMatches([generation objectForKey:@"state"],fileTargetState);
    if (sourceChanged && sourceError==nil && !PCLedgerRememberRevertWrite(self,destination,relativePath,fileTargetState,touched,recoveryEffects)) {
        if (error) *error=PCLedgerDivergenceError(128,@"The restored source generation could not be established; the intent and copy were retained.",YES,YES); return NO;
    }

    if (sourceError != nil) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                                    fromRoot:rollbackRoot
                                                                generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                       error:NULL];
        if (error != NULL)
            *error = (sourceRolledBack ? PCLedgerErrorAfterRollback(sourceError) :
                PCLedgerPartialCommitError(89,
                    @"File revert failed and the pre-operation workspace could not be proven restored. Reconciliation and rebuild are required.",
                    YES));
        if (sourceRolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    NSError *metadataError = nil;
    if (![self markActiveEditsForRelativePath:relativePath
                                   revertedAt:[NSDate date]
                             mutationRecords:recoveryEffects
                                        error:&metadataError]) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                                    fromRoot:rollbackRoot
                                                                generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                       error:NULL];
        BOOL metadataDiverged = [[[metadataError userInfo] objectForKey:@"reconciliation_required"] boolValue];
        if (error != NULL) {
            if (sourceRolledBack && !metadataDiverged)
                *error = metadataError;
            else
                *error = PCLedgerDivergenceError(90,
                    @"File-revert authority update failed and complete rollback could not be proven. Reconciliation is required.",
                    !sourceRolledBack,
                    !sourceRolledBack);
        }
        if (sourceRolledBack && !metadataDiverged) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    NSError *journalError = nil;
    if (![self writeActiveEditManifest:&journalError]) {
        BOOL rollbackOK = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                              fromRoot:rollbackRoot
                                                          generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                 error:NULL];
        editEnumerator = [targetEditIdentifiers objectEnumerator];
        while ((editID = [editEnumerator nextObject]) != nil) {
            NSString *metadataPath =
                [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
            if (PCDurableWriteObjectStatus([originalMetadata objectForKey:editID],metadataPath)!=0) rollbackOK=NO;
            else if (![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        }
        [_activeEditIdentifiers removeAllObjects];
        [_activeEditIdentifiers addObjectsFromArray:oldActive];
        if (![self writeActiveEditManifest:NULL]) rollbackOK=NO;
        else { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

        if (error != NULL)
            *error = (rollbackOK
                ? (journalError != nil ? journalError :
                    PCLedgerError(91, @"Active-edit journal persistence failed; the file revert was rolled back."))
                : PCLedgerPartialCommitError(92,
                    @"Active-edit journal persistence failed after file restoration and complete rollback could not be proven. Reconciliation and rebuild are required.",
                    YES));
        if (rollbackOK) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }
    { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

    if (![self commitRevertIntentAtOperationPath:operationPath sourceChanged:([touched count]>0U) error:error])
        return NO;
    [fm removeItemAtPath:operationPath error:NULL];
    return YES;
    } @finally {
        if (error && *error!=nil && [recoveryEffects count]>0U) *error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],recoveryEffects);
        if (effects!=nil) {
            id reported=(error && *error!=nil ? [[*error userInfo] objectForKey:@"mutation_records"] : nil);
            NSArray *known=([reported isKindOfClass:[NSArray class]] ? reported : recoveryEffects);
            for (id item in known) if (![effects containsObject:item]) [effects addObject:item];
        }
    }
    return NO;
}


- (BOOL)revertCurrentTask:(NSError **)error
{ return [self revertCurrentTaskWithMutationRecords:nil error:error]; }

- (BOOL)revertCurrentTaskWithMutationRecords:(NSMutableArray *)effects error:(NSError **)error
{
    NSMutableArray *recoveryEffects=[NSMutableArray array];
    if (error) *error=nil;
    @try {
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    /* interrupted reverts are resolved inside the ledger before any new revert, so a stale
     * STARTED intent can never be rolled back over a later legitimate revert. Fails closed. */
    if (![self recoverInterruptedRevertOperationsForCurrentTask:error mutationRecords:recoveryEffects]) return NO;
    if (_currentTaskPath == nil) {
        if (error != NULL)
            *error = PCLedgerError(17, @"There is no active task to revert.");
        return NO;
    }

    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    NSString *taskManifestPath = [_currentTaskPath stringByAppendingPathComponent:@"task.plist"];
    NSDictionary *validatedTaskManifest =
        [self validatedTaskManifestAtPath:taskManifestPath
                       expectedIdentifier:_currentTaskIdentifier
                                    error:error];
    if (validatedTaskManifest == nil) return NO;

    NSString *beforeRoot = [self taskBeforeRoot];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:beforeRoot];
    NSMutableArray *items = [NSMutableArray array];
    NSMutableDictionary *itemsByPath = [NSMutableDictionary dictionary];
    NSMutableArray *affectedPaths = [NSMutableArray array];
    NSString *relative = nil;

    while ((relative = [enumerator nextObject]) != nil) {
        NSString *snapshot = [beforeRoot stringByAppendingPathComponent:relative];
        BOOL isDirectory = NO;
        if ([fm fileExistsAtPath:snapshot isDirectory:&isDirectory] && isDirectory)
            continue;

        NSString *itemRelative = relative;
        BOOL created = NO;
        if ([relative hasSuffix:@".pantheon-code-created-file"]) {
            NSString *suffix = @".pantheon-code-created-file";
            itemRelative = [relative substringToIndex:[relative length] - [suffix length]];
            created = YES;
        }

        if (!PCLedgerRelativePathLexicallySafe(itemRelative) ||
            [self canonicalWorkspacePathForRelativePath:itemRelative error:NULL] == nil) {
            if (error != NULL)
                *error = PCLedgerError(93,
                    @"Task rollback contains an unsafe retained workspace path.");
            return NO;
        }

        NSMutableDictionary *item = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            itemRelative, @"relativePath",
            [NSNumber numberWithBool:created], @"created", nil];
        if (!created)
            [item setObject:snapshot forKey:@"snapshotPath"];
        else {
            NSDictionary *integrity=[self snapshotIntegrityMap];
            NSString *original=[beforeRoot stringByAppendingPathComponent:itemRelative];
            if (integrity==nil || [integrity objectForKey:itemRelative]!=nil ||
                ![PCLedgerFileStateToken(original) isEqual:PCLedgerAbsentFileState] ||
                ![PCLedgerReadBoundRegularFile(snapshot) isEqualToData:[@"created" dataUsingEncoding:NSUTF8StringEncoding]]) {
                if (error!=NULL) *error=PCLedgerError(94,@"Task rollback contains an unavailable or contradictory creation marker.");
                return NO;
            }
        }
        [items addObject:item];
        if ([itemsByPath objectForKey:itemRelative] != nil) {
            if (error != NULL) *error = PCLedgerError(94, @"Task rollback contains conflicting task-start retention. Nothing was changed.");
            return NO;
        }
        [itemsByPath setObject:item forKey:itemRelative];
        if (![affectedPaths containsObject:itemRelative])
            [affectedPaths addObject:itemRelative];
    }

    NSMutableDictionary *taskTargetStates = [NSMutableDictionary dictionary];
    NSMutableDictionary *generations=[NSMutableDictionary dictionary];
    NSEnumerator *itemEnumerator = [items objectEnumerator];
    NSDictionary *item = nil;
    while ((item = [itemEnumerator nextObject]) != nil) {
        NSString *itemRelative = [item objectForKey:@"relativePath"];
        NSString *snapshotPath = [item objectForKey:@"snapshotPath"];
        NSDictionary *generation=nil;
        if (![self preflightRevertOfRelativePath:itemRelative snapshotPath:snapshotPath generation:&generation error:error]) return NO;
        [generations setObject:generation forKey:itemRelative];
        /* every task-start copy is integrity-checked before any file is touched. */
        if (snapshotPath != nil &&
            ![self verifyTaskStartSnapshotForRelativePath:itemRelative snapshotPath:snapshotPath error:error])
            return NO;
        NSString *target=(snapshotPath!=nil ? [self sha256ForFileAtPath:snapshotPath] : PCLedgerAbsentFileState);
        id saved=[[self snapshotIntegrityMap] objectForKey:itemRelative];
        if (target==nil || (saved!=nil && !PCLedgerStateTokenMatches(target,saved))) {
            if (error!=NULL) *error=PCLedgerError(121,@"RETAINED_STATE_CORRUPT: a task-start snapshot changed; nothing was changed.");
            return NO;
        }
        [taskTargetStates setObject:target forKey:itemRelative];
    }

    NSArray *oldActive = [NSArray arrayWithArray:_activeEditIdentifiers];
    NSMutableDictionary *originalEditMetadata = [NSMutableDictionary dictionary];
    NSMutableSet *validatedPaths = [NSMutableSet set];
    NSDictionary *integrity = [self snapshotIntegrityMap];
    if (integrity == nil) {
        if (error != NULL) *error = PCLedgerError(120, @"The task-start integrity record is unreadable; nothing was changed.");
        return NO;
    }
    NSEnumerator *editEnumerator = [oldActive objectEnumerator];
    NSString *editID = nil;
    while ((editID = [editEnumerator nextObject]) != nil) {
        NSString *metadataPath =
            [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(metadataPath);
        if (![metadata isKindOfClass:[NSDictionary class]]) {
            if (error != NULL)
                *error = PCLedgerError(94,
                    @"Task rollback cannot proceed because active edit metadata is missing.");
            return NO;
        }
        [originalEditMetadata setObject:metadata forKey:editID];
        NSString *activePath = [metadata objectForKey:@"relativePath"];
        if (!PCLedgerRelativePathLexicallySafe(activePath)) {
            if (error != NULL) *error = PCLedgerError(94, @"Task rollback cannot proceed because active edit metadata has an invalid path. Nothing was changed.");
            return NO;
        }
        if ([validatedPaths containsObject:activePath]) continue;
        [validatedPaths addObject:activePath];
        NSString *snapshot = [beforeRoot stringByAppendingPathComponent:activePath];
        NSString *marker = [snapshot stringByAppendingString:@".pantheon-code-created-file"];
        BOOL hasSnapshot = [fm fileExistsAtPath:snapshot];
        BOOL hasMarker = [fm fileExistsAtPath:marker];
        if ([itemsByPath objectForKey:activePath] == nil ||
            [[[itemsByPath objectForKey:activePath] objectForKey:@"created"] boolValue] != hasMarker ||
            hasSnapshot == hasMarker ||
            (hasSnapshot && PCLedgerReadBoundRegularFile(snapshot) == nil) ||
            (hasMarker && ([integrity objectForKey:activePath] != nil ||
             ![PCLedgerReadBoundRegularFile(marker) isEqualToData:[@"created" dataUsingEncoding:NSUTF8StringEncoding]]))) {
            if (error != NULL) *error = PCLedgerError(94, @"Task rollback cannot proceed because an active edit has no unambiguous task-start retention. Nothing was changed.");
            return NO;
        }
    }

    NSString *operationIdentifier=[self reserveTaskRecordIdentifierOfKind:@"REVERTOP" error:error];
    if (operationIdentifier==nil) return NO;
    NSString *operationPath =
        [[_currentTaskPath stringByAppendingPathComponent:@"revert-operations"]
            stringByAppendingPathComponent:operationIdentifier];
    NSString *rollbackRoot = [operationPath stringByAppendingPathComponent:@"before"];
    if (![self retainWorkspaceStateForRelativePaths:affectedPaths
                                             atRoot:rollbackRoot
                                        generations:generations
                                              error:error]) {
        return NO;
    }

    NSMutableDictionary *taskRecords = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        oldActive, @"active-edits.plist", validatedTaskManifest, @"task.plist", nil];
    editEnumerator = [oldActive objectEnumerator];
    while ((editID = [editEnumerator nextObject]) != nil)
        [taskRecords setObject:[originalEditMetadata objectForKey:editID]
                        forKey:[[@"edits" stringByAppendingPathComponent:editID]
                                   stringByAppendingPathComponent:@"edit.plist"]];
    if (![self writeRevertIntentWithKind:@"revert_task"
                           operationPath:operationPath
                            rollbackRoot:rollbackRoot
                           affectedPaths:affectedPaths
                             generations:generations
                            targetStates:taskTargetStates
                 originalLedgerRecords:taskRecords
                   expectedActiveEdits:[NSArray array]
                                   error:error]) {
        return NO;
    }

    NSError *sourceError = nil;
    BOOL sourceApplied = YES, priorSourceChanged=NO;
    NSMutableDictionary *touched=[NSMutableDictionary dictionary];
    itemEnumerator = [items objectEnumerator];
    while ((item = [itemEnumerator nextObject]) != nil) {
        NSString *itemRelative = [item objectForKey:@"relativePath"];
        NSString *destination =
            [self canonicalWorkspacePathForRelativePath:itemRelative error:&sourceError];
        if (destination == nil) {
            sourceApplied = NO;
            break;
        }

        if ([[item objectForKey:@"created"] boolValue]) {
            BOOL removed=NO;
            if (!PCLedgerRevertGenerationMatches(self,destination,[generations objectForKey:itemRelative]) || !PCLedgerRemoveAndConfirm(destination,&sourceError,&removed)) {
                BOOL rolledBack=(priorSourceChanged && !removed && !PCLedgerErrorMutatedWorkspace(sourceError) &&
                    [self restoreWorkspaceStateForRelativePaths:affectedPaths fromRoot:rollbackRoot generations:touched admitted:generations mutationRecords:recoveryEffects error:NULL]);
                if (rolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
                if (error!=NULL) *error=(rolledBack ? (sourceError?:PCLedgerError(20,@"Revert failed; the witnessed changes were restored.")) :
                    (priorSourceChanged ? PCLedgerDivergenceError(128,@"Earlier task source changes remain and a removal could not be confirmed; the revert intent and rollback copy were retained.",YES,YES) : (sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: the admitted workspace generation changed; the intent and copy were retained."))));
                return NO;
            }
            if (removed) {
                priorSourceChanged=YES;
                if (!PCLedgerRememberRevertWrite(self,destination,itemRelative,PCLedgerAbsentFileState,touched,recoveryEffects)) { sourceApplied=NO; break; }
            }
        } else {
            NSData *data = PCLedgerReadBoundRegularFile([item objectForKey:@"snapshotPath"]);
            if (data == nil || !PCLedgerStateTokenMatches(PCLedgerSHA256ForData(data),[taskTargetStates objectForKey:itemRelative]) ||
                ![self restoreSnapshotData:data toPath:destination generation:[generations objectForKey:itemRelative] error:&sourceError]) {
                sourceApplied = NO;
                break;
            }
            if (!PCLedgerStateTokenMatches([[generations objectForKey:itemRelative] objectForKey:@"state"],[taskTargetStates objectForKey:itemRelative])) {
                priorSourceChanged=YES;
                if (!PCLedgerRememberRevertWrite(self,destination,itemRelative,[taskTargetStates objectForKey:itemRelative],touched,recoveryEffects)) { sourceApplied=NO; break; }
            }
            NSString *expected = PCLedgerSHA256ForData(data);
            NSString *actual = [self sha256ForFileAtPath:destination];
            if (expected == nil || actual == nil ||
                [expected caseInsensitiveCompare:actual] != NSOrderedSame) {
                sourceError = PCLedgerError(97, @"Task rollback restoration could not be verified.");
                sourceApplied = NO;
                break;
            }
        }
    }

    if (!sourceApplied) {
        BOOL rolledBack=(priorSourceChanged && !PCLedgerErrorMutatedWorkspace(sourceError) &&
            [self restoreWorkspaceStateForRelativePaths:affectedPaths fromRoot:rollbackRoot generations:touched admitted:generations mutationRecords:recoveryEffects error:NULL]);
        if (rolledBack) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        if (error!=NULL) *error=(rolledBack ? (sourceError?:PCLedgerError(20,@"Revert failed; the witnessed changes were restored.")) :
            ((priorSourceChanged || PCLedgerErrorMutatedWorkspace(sourceError)) ? PCLedgerDivergenceError(128,@"Earlier source changes remain; the revert intent and copy were retained for reconciliation.",YES,YES) : (sourceError?:PCLedgerError(20,@"REVERT_CONFLICT: source authority could not be established; the intent and copy were retained."))));
        return NO;
    }

    NSDate *revertedAt = [NSDate date];
    NSError *metadataError = nil;
    if (![self markAllActiveEditsRevertedAt:revertedAt mutationRecords:recoveryEffects error:&metadataError]) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                                    fromRoot:rollbackRoot
                                                                generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                       error:NULL];
        BOOL metadataDiverged = [[[metadataError userInfo] objectForKey:@"reconciliation_required"] boolValue];
        if (error != NULL) {
            if (sourceRolledBack && !metadataDiverged)
                *error = metadataError;
            else
                *error = PCLedgerDivergenceError(100,
                    @"Task edit-authority update failed and complete rollback could not be proven. Reconciliation is required.",
                    !sourceRolledBack,
                    !sourceRolledBack);
        }
        if (sourceRolledBack && !metadataDiverged) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    NSError *journalError = nil;
    if (![self writeActiveEditManifest:&journalError]) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                              fromRoot:rollbackRoot
                                                          generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                 error:NULL];
        BOOL rollbackOK=sourceRolledBack;
        editEnumerator = [oldActive objectEnumerator];
        while ((editID = [editEnumerator nextObject]) != nil) {
            NSString *metadataPath =
                [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
            if (PCDurableWriteObjectStatus([originalEditMetadata objectForKey:editID],metadataPath)!=0) rollbackOK=NO;
            else if (![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        }
        [_activeEditIdentifiers removeAllObjects];
        [_activeEditIdentifiers addObjectsFromArray:oldActive];
        if (![self writeActiveEditManifest:NULL]) rollbackOK=NO;
        else { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

        if (error != NULL)
            *error = (rollbackOK
                ? (journalError != nil ? journalError :
                    PCLedgerError(101, @"Active-edit journal persistence failed; the task revert was rolled back."))
                : PCLedgerDivergenceError(102,
                    @"Active-edit journal persistence failed; source and audit rollback have different confirmation results. Reconciliation is required.",
                    !sourceRolledBack,!sourceRolledBack));
        if (rollbackOK) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }
    { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }

    NSMutableDictionary *taskManifest =
        [NSMutableDictionary dictionaryWithDictionary:validatedTaskManifest];
    /* "this task was reverted" is a workspace-mutation history fact
     * (revertedAt), not an execution-lifecycle state. */
    [taskManifest setObject:revertedAt forKey:@"revertedAt"];

    if (!PCDurableWriteObject(taskManifest, taskManifestPath)) {
        BOOL sourceRolledBack = [self restoreWorkspaceStateForRelativePaths:affectedPaths
                                                              fromRoot:rollbackRoot
                                                          generations:touched
                                                                    admitted:generations
                                                             mutationRecords:recoveryEffects
                                                                 error:NULL];
        BOOL rollbackOK=sourceRolledBack;
        editEnumerator = [oldActive objectEnumerator];
        while ((editID = [editEnumerator nextObject]) != nil) {
            NSString *metadataPath =
                [[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
            if (PCDurableWriteObjectStatus([originalEditMetadata objectForKey:editID],metadataPath)!=0) rollbackOK=NO;
            else if (![recoveryEffects containsObject:metadataPath]) [recoveryEffects addObject:metadataPath];
        }
        [_activeEditIdentifiers removeAllObjects];
        [_activeEditIdentifiers addObjectsFromArray:oldActive];
        if (![self writeActiveEditManifest:NULL]) rollbackOK=NO;
        else { NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]; if (![recoveryEffects containsObject:journal]) [recoveryEffects addObject:journal]; }
        if (PCDurableWriteObjectStatus(validatedTaskManifest,taskManifestPath)!=0) rollbackOK=NO;
        else if (![recoveryEffects containsObject:taskManifestPath]) [recoveryEffects addObject:taskManifestPath];

        if (error != NULL)
            *error = (rollbackOK
                ? PCLedgerError(21,
                    @"The task manifest could not be updated; the source and edit authority were restored.")
                : PCLedgerDivergenceError(103,
                    @"The task manifest update failed; source and audit rollback have different confirmation results. Reconciliation is required.",
                    !sourceRolledBack,!sourceRolledBack));
        if (rollbackOK) [self finishCompensatedRevertAtOperationPath:operationPath error:error];
        return NO;
    }

    if (![recoveryEffects containsObject:taskManifestPath]) [recoveryEffects addObject:taskManifestPath];

    if (![self commitRevertIntentAtOperationPath:operationPath sourceChanged:([touched count]>0U) error:error])
        return NO;
    [fm removeItemAtPath:operationPath error:NULL];
    return YES;
    } @finally {
        if (error && *error!=nil && [recoveryEffects count]>0U) *error=PCLedgerErrorWithEffects(*error,[NSArray array],[NSArray array],recoveryEffects);
        if (effects!=nil) {
            id reported=(error && *error!=nil ? [[*error userInfo] objectForKey:@"mutation_records"] : nil);
            NSArray *known=([reported isKindOfClass:[NSArray class]] ? reported : recoveryEffects);
            for (id item in known) if (![effects containsObject:item]) [effects addObject:item];
        }
    }
    return NO;
}


/* ------------------------------------------------------------------ */
/* retained-state integrity, pending-edit truth and revert      */
/* operation recovery.                                                 */

- (NSString *)snapshotIntegrityPath
{
    return (_currentTaskPath != nil
        ? [_currentTaskPath stringByAppendingPathComponent:@"snapshot-integrity.plist"]
        : nil);
}

/* Returns an empty dictionary when no integrity record exists yet, and nil
 * when one exists but cannot be read (which callers treat as unverifiable). */
- (NSDictionary *)snapshotIntegrityMap
{
    NSString *path = [self snapshotIntegrityPath];
    if (path == nil)
        return nil;
    struct stat st;
    if (lstat([path fileSystemRepresentation], &st) != 0)
        return (errno == ENOENT ? [NSDictionary dictionary] : nil);
    return PCLedgerReadBoundDictionaryPropertyList(path);
}

- (BOOL)recordSnapshotIntegrityHash:(NSString *)hash
                    forRelativePath:(NSString *)relativePath
                              error:(NSError **)error
{
    NSDictionary *existing = [self snapshotIntegrityMap];
    if (existing == nil || ![hash isKindOfClass:[NSString class]] || [hash length] != 64U ||
        !PCLedgerRelativePathLexicallySafe(relativePath)) {
        if (error != NULL)
            *error = PCLedgerError(118,
                @"Task-start retention integrity could not be recorded; nothing was changed.");
        return NO;
    }
    NSMutableDictionary *updated = [NSMutableDictionary dictionaryWithDictionary:existing];
    [updated setObject:hash forKey:relativePath];
    if (!PCDurableWriteObject(updated, [self snapshotIntegrityPath])) {
        if (error != NULL)
            *error = PCLedgerError(119,
                @"Unable to retain task-start snapshot integrity; nothing was changed.");
        return NO;
    }
    return YES;
}

/* Conservative: an unreadable edit record counts as a possible dependency. */
- (BOOL)taskHasEditMetadataForRelativePath:(NSString *)relativePath
{
    NSString *root = [self editsRoot];
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL];
    if (names==nil) return YES;
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil) {
        NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(
            [[root stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"edit.plist"]);
        if (metadata == nil)
            return YES;
        if ([[metadata objectForKey:@"relativePath"] isEqual:relativePath])
            return YES;
    }
    return NO;
}

- (BOOL)verifyTaskStartSnapshotForRelativePath:(NSString *)relativePath
                                  snapshotPath:(NSString *)snapshotPath
                                         error:(NSError **)error
{
    NSDictionary *map = [self snapshotIntegrityMap];
    if (map == nil) {
        if (error != NULL)
            *error = PCLedgerError(120,
                @"RETAINED_STATE_UNVERIFIABLE: the task-start retention integrity record is unreadable; refusing to restore from unverifiable retained state. Nothing was changed.");
        return NO;
    }
    NSString *recorded = [map objectForKey:relativePath];
    if (![recorded isKindOfClass:[NSString class]])
        return YES; 
    NSString *actual = [self sha256ForFileAtPath:snapshotPath];
    if (actual == nil || [actual caseInsensitiveCompare:recorded] != NSOrderedSame) {
        if (error != NULL)
            *error = PCLedgerError(121,
                [NSString stringWithFormat:
                    @"RETAINED_STATE_CORRUPT: the task-start copy of %@ no longer matches the SHA-256 recorded when it was retained; refusing to restore it. Nothing was changed.",
                    relativePath]);
        return NO;
    }
    return YES;
}

- (NSString *)originalStateForEditMetadata:(NSDictionary *)metadata
{ return PCLedgerOriginalStateForEdit(metadata,[self editPathForIdentifier:[metadata objectForKey:@"editIdentifier"]]); }

/* For an edit whose outcome was never recorded (no resultSHA256), the only
 * workspace states the edit itself can explain are its retained original and
 * the intended result it was about to write.  Returns nil for recorded edits. */
- (NSDictionary *)pendingEditAcceptableStatesForMetadata:(NSDictionary *)metadata
{
    if (![metadata isKindOfClass:[NSDictionary class]])
        return nil;
    NSString *result = [metadata objectForKey:@"resultSHA256"];
    if ([result isKindOfClass:[NSString class]] && [result length] > 0U)
        return nil;
    NSString *original = [self originalStateForEditMetadata:metadata];
    if (original==nil) return nil;
    NSString *intended = [metadata objectForKey:@"intendedResultSHA256"];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        ([original isKindOfClass:[NSString class]] ? original : @""), @"original",
        ([intended isKindOfClass:[NSString class]] ? intended : @""), @"intended", nil];
}

- (BOOL)writeRevertIntentWithKind:(NSString *)kind
                    operationPath:(NSString *)operationPath
                     rollbackRoot:(NSString *)rollbackRoot
                    affectedPaths:(NSArray *)affectedPaths
                      generations:(NSDictionary *)generations
                     targetStates:(NSDictionary *)targetStates
          originalLedgerRecords:(NSDictionary *)originalLedgerRecords
         expectedActiveEdits:(NSArray *)expectedActiveEdits
                            error:(NSError **)error
{
    NSMutableArray *entries = [NSMutableArray array];
    NSEnumerator *enumerator = [affectedPaths objectEnumerator];
    NSString *relative = nil;
    while ((relative = [enumerator nextObject]) != nil) {
        NSString *destination = [self canonicalWorkspacePathForRelativePath:relative error:NULL];
        NSDictionary *generation=[generations objectForKey:relative];
        NSString *preState = [generation objectForKey:@"state"];
        NSString *rollbackCopy = [rollbackRoot stringByAppendingPathComponent:relative];
        NSString *rollbackState = PCLedgerFileStateToken(rollbackCopy);
        NSString *targetState = [targetStates objectForKey:relative];
        if (destination == nil || preState == nil || !PCLedgerGenerationMatches(destination,generation) ||
            !PCLedgerStateTokenMatches(rollbackState, preState) ||
            ![targetState isKindOfClass:[NSString class]] || [targetState length] == 0U) {
            if (error != NULL)
                *error = PCLedgerError(122,
                    @"The pre-operation rollback copy could not be verified against the workspace; the revert was not started and nothing was changed.");
            return NO;
        }
        [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            relative, @"relativePath", preState, @"preState", targetState, @"targetState", nil]];
    }

    NSMutableDictionary *intent = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"pantheon.changeledger.revert-intent.v1", @"schema_id",
        (kind != nil ? kind : @"revert"), @"kind",
        @"STARTED", @"state",
        [NSNumber numberWithInt:(int)getpid()], @"ownerProcessIdentifier",
        PCLedgerProcessIncarnationToken(), @"ownerProcessIncarnation",
        (_currentTaskIdentifier != nil ? _currentTaskIdentifier : @""), @"taskIdentifier",
        [NSDate date], @"createdAt",
        entries, @"entries",
        (originalLedgerRecords != nil ? originalLedgerRecords : [NSDictionary dictionary]), @"originalLedgerRecords",
        nil];
    /* W4LIN-02 / I-03: the journal this operation's commit point will write.  Recovery calls the operation committed only when the
     * current journal EQUALS it (a journal that merely differs from the original, e.g. after a failed rollback, is not a commit). */
    if ([expectedActiveEdits isKindOfClass:[NSArray class]])
        [intent setObject:expectedActiveEdits forKey:@"expectedActiveEdits"];

    if (!PCDurableWriteObject(intent, [operationPath stringByAppendingPathComponent:@"intent.plist"])) {
        NSString *intentPath = [operationPath stringByAppendingPathComponent:@"intent.plist"];
        struct stat intentStat;
        if (error != NULL) {
            if (lstat([intentPath fileSystemRepresentation], &intentStat) != 0 && errno == ENOENT)
                *error = PCLedgerError(123,
                    @"The revert operation's durable recovery intent could not be written; the revert was not started and nothing was changed.");
            else
                *error = PCLedgerDivergenceError(128, @"The revert recovery intent may be present or unavailable and its rollback copy was retained; reconciliation is required.", NO, NO);
        }
        return NO;
    }
    return YES;
}

/* Withdraw only a settled intent; the caller still owns the rollback directory. */
- (BOOL)retireSettledRevertIntentAtOperationPath:(NSString *)operationPath error:(NSError **)error
{
    NSString *path = [operationPath stringByAppendingPathComponent:@"intent.plist"];
    struct stat st;
    if (lstat([path fileSystemRepresentation], &st) == 0) {
        if (!S_ISREG(st.st_mode) || PCLedgerReadBoundRegularFile(path) == nil ||
            unlink([path fileSystemRepresentation]) != 0) goto unsettled;
    } else if (errno != ENOENT) goto unsettled;
    if (pc_df_confirm_parent_directory([path fileSystemRepresentation]) != 0) goto unsettled;
    if (lstat([path fileSystemRepresentation], &st) == 0 || errno != ENOENT) goto unsettled;
    return YES;
unsettled:
    if (error != NULL) {
        NSError *original = *error;
        NSMutableDictionary *info = [NSMutableDictionary dictionaryWithDictionary:
            [PCLedgerDivergenceError(PCChangeLedgerRevertIntentUnrecoverableCode,
                @"The settled revert intent could not be durably withdrawn; reconciliation is required and retained evidence was preserved.", NO, NO) userInfo]];
        [info setObject:@"REVERT_INTENT_UNRECOVERABLE" forKey:@"change_ledger_truth_state"];
        if (original != nil) [info setObject:original forKey:NSUnderlyingErrorKey];
        *error = [NSError errorWithDomain:PCChangeLedgerErrorDomain code:PCChangeLedgerRevertIntentUnrecoverableCode userInfo:info];
    }
    return NO;
}

- (void)finishCompensatedRevertAtOperationPath:(NSString *)operationPath error:(NSError **)error
{
    if ([self retireSettledRevertIntentAtOperationPath:operationPath error:error])
        [[NSFileManager defaultManager] removeItemAtPath:operationPath error:NULL];
}

- (BOOL)commitRevertIntentAtOperationPath:(NSString *)operationPath
                            sourceChanged:(BOOL)sourceChanged
                                    error:(NSError **)error
{
    /* G5C9 CD-8: the commit point is a DURABLE COMMITTED intent, written before the caller withdraws the operation.  Merely
     * removing intent.plist (an unsynced directory change) let a power loss resurrect the STARTED intent, and recovery then
     * rolled the completed revert back over the user's result.  A COMMITTED intent is never rolled back. */
    NSString *intentPath = [operationPath stringByAppendingPathComponent:@"intent.plist"];
    NSDictionary *intent = PCLedgerReadBoundDictionaryPropertyList(intentPath);
    NSMutableDictionary *committed = nil;
    if (![[intent objectForKey:@"schema_id"] isEqual:@"pantheon.changeledger.revert-intent.v1"] ||
        !([[intent objectForKey:@"state"] isEqual:@"STARTED"] || [[intent objectForKey:@"state"] isEqual:@"COMMITTED"])) {
        if (error != NULL)
            *error = PCLedgerDivergenceError(PCChangeLedgerRevertCommitMarkerCode,
                @"The revert completed, but its durable recovery intent is missing or unreadable, so the commit cannot be recorded. Reconciliation is required.",
                sourceChanged, sourceChanged);
        if (error && *error!=nil) {
            NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[*error userInfo]];
            [info setObject:[NSNumber numberWithBool:YES] forKey:@"authority_committed"];
            [info setObject:[NSArray arrayWithObject:[operationPath lastPathComponent]] forKey:@"mutation_records"];
            *error=[NSError errorWithDomain:[*error domain] code:[*error code] userInfo:info];
        }
        return NO;
    }
    committed = [NSMutableDictionary dictionaryWithDictionary:intent];
    [committed setObject:@"COMMITTED" forKey:@"state"];
    [committed setObject:[NSDate date] forKey:@"committedAt"];
    {
        /* Rev5 closure S5 (W1-18-002): the tri-state is honoured and the marker retried once (-2: only the directory sync
         * failed; -1: nothing replaced).  If it still cannot be recorded, the STARTED intent is removed rather than left for a
         * restart to roll the committed revert back; recovery also recognises a STARTED intent whose active-edit journal has
         * already moved past its original (the authority commit happened), which covers a power loss here. */
        int written = PCDurableWriteObjectStatus(committed, intentPath);
        if (written == -2 && pc_df_sync_parent_directory([intentPath fileSystemRepresentation]) == 0) written = 0;
        if (written == -1) {
            written = PCDurableWriteObjectStatus(committed, intentPath);
            if (written == -2 && pc_df_sync_parent_directory([intentPath fileSystemRepresentation]) == 0) written = 0;
        }
        if (written == 0)
            return YES;
    }

    /* Rev5 closure S5 (W1-18-009): the revert completed (workspace and journal), so the failure is a partial commit with a
     * DECLARED mutation, not "reconciliation required, mutation unknown". */
    if (error != NULL)
        *error = PCLedgerDivergenceError(PCChangeLedgerRevertCommitMarkerCode,
            @"The revert completed, but its durable commit marker could not be recorded, so a later restart could mistake it for an interrupted operation. Reconciliation is required.",
            sourceChanged, sourceChanged);
    if (error && *error!=nil) {
        NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:[*error userInfo]];
        [info setObject:[NSNumber numberWithBool:YES] forKey:@"authority_committed"];
        [info setObject:[NSArray arrayWithObject:[operationPath lastPathComponent]] forKey:@"mutation_records"];
        *error=[NSError errorWithDomain:[*error domain] code:[*error code] userInfo:info];
    }
    return NO;
}

/* W4LIN-02 / I-03: a journal that moved is not by itself a commit.  The operation is committed only when every path it affected is
 * in the state the operation was to leave it in; a workspace still (or again) at its pre-state is an interrupted operation and is
 * left to the rollback rules, never withdrawn as housekeeping. */
- (BOOL)revertIntentEntriesAreAtTarget:(NSDictionary *)intent unconfirmed:(BOOL *)unconfirmed
{
    if (unconfirmed!=NULL) *unconfirmed=NO;
    NSArray *entries = [intent objectForKey:@"entries"];
    NSEnumerator *enumerator = nil;
    NSDictionary *entry = nil;
    if (![entries isKindOfClass:[NSArray class]]) return NO;
    enumerator = [entries objectEnumerator];
    while ((entry = [enumerator nextObject]) != nil) {
        NSString *relative = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"relativePath"] : nil);
        NSString *targetState = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"targetState"] : nil);
        NSString *destination = (PCLedgerRelativePathLexicallySafe(relative)
            ? [self canonicalWorkspacePathForRelativePath:relative error:NULL] : nil);
        NSString *actual=PCLedgerFileStateToken(destination);
        if (destination==nil || actual==nil) {
            if (unconfirmed!=NULL && [targetState isEqual:PCLedgerAbsentFileState]) *unconfirmed=YES;
            return NO;
        }
        if (!PCLedgerStateTokenMatches(actual,targetState)) return NO;
        if ([targetState isEqual:PCLedgerAbsentFileState]) {
            struct stat st;
            if (pc_df_sync_parent_directory([destination fileSystemRepresentation])!=0 ||
                lstat([destination fileSystemRepresentation],&st)==0 || errno!=ENOENT) { if (unconfirmed!=NULL) *unconfirmed=YES; return NO; }
        }
    }
    return YES;
}

static BOOL PCLedgerRecoverableRecordKey(id key)
{
    if (!PCLedgerRelativePathLexicallySafe(key))
        return NO;
    NSArray *components = [(NSString *)key pathComponents];
    if ([components count] == 1U)
        return ([key isEqualToString:@"active-edits.plist"] || [key isEqualToString:@"task.plist"]);
    if ([components count] == 3U) {
        NSString *container = [components objectAtIndex:0];
        NSString *identifier = [components objectAtIndex:1];
        NSString *leaf = [components objectAtIndex:2];
        return (PCLedgerSafeIdentifier(identifier) &&
                (([container isEqualToString:@"edits"] && [leaf isEqualToString:@"edit.plist"]) ||
                 ([container isEqualToString:@"checkpoints"] && [leaf isEqualToString:@"checkpoint.plist"])));
    }
    return NO;
}

/* A later journal can supersede a stale intent only when every affected byte
 * is explained by the ordered, completed suffix and retained records agree. */
- (BOOL)revertIntentHasProvenSuccessor:(NSDictionary *)intent operationPath:(NSString *)operationPath taskPath:(NSString *)taskPath journal:(NSArray *)journal
{
    NSDictionary *records = [intent objectForKey:@"originalLedgerRecords"];
    NSArray *original = ([records isKindOfClass:[NSDictionary class]] ? [records objectForKey:@"active-edits.plist"] : nil);
    NSArray *entries = [intent objectForKey:@"entries"];
    if (![records isKindOfClass:[NSDictionary class]] || ![original isKindOfClass:[NSArray class]] ||
        ![[intent objectForKey:@"expectedActiveEdits"] isKindOfClass:[NSArray class]] ||
        ![entries isKindOfClass:[NSArray class]] || ![journal isKindOfClass:[NSArray class]] ||
        [original count] >= [journal count] ||
        ![[journal subarrayWithRange:NSMakeRange(0U, [original count])] isEqualToArray:original] ||
        [self validatedActiveEditIdentifiersForTaskPath:taskPath expected:journal error:NULL] == nil) return NO;
    NSEnumerator *keys = [records keyEnumerator]; id key = nil;
    while ((key = [keys nextObject]) != nil) {
        id value = [records objectForKey:key];
        if (!PCLedgerRecoverableRecordKey(key)) return NO;
        if ([key isEqual:@"active-edits.plist"]) continue;
        if (![value isKindOfClass:[NSDictionary class]] ||
            ![value isEqual:PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:key])]) return NO;
    }
    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *ee = [entries objectEnumerator]; id entry = nil;
    while ((entry = [ee nextObject]) != nil) {
        if (![entry isKindOfClass:[NSDictionary class]]) return NO;
        NSString *relative = [entry objectForKey:@"relativePath"], *state = [entry objectForKey:@"preState"];
        NSString *target = [entry objectForKey:@"targetState"];
        if (!PCLedgerRelativePathLexicallySafe(relative) || [seen containsObject:relative] ||
            ![state isKindOfClass:[NSString class]] || [state length] == 0U ||
            ![target isKindOfClass:[NSString class]] || [target length] == 0U) return NO;
        [seen addObject:relative];
        NSString *destination = [self canonicalWorkspacePathForRelativePath:relative error:NULL];
        if (destination == nil || !PCLedgerRollbackEntryMatches(entry,entries,[operationPath stringByAppendingPathComponent:@"before"])) return NO;
        NSUInteger i;
        for (i = [original count]; i < [journal count]; i++) {
            NSString *identifier = [journal objectAtIndex:i];
            NSString *editPath = [[taskPath stringByAppendingPathComponent:@"edits"] stringByAppendingPathComponent:identifier];
            NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList([editPath stringByAppendingPathComponent:@"edit.plist"]);
            if (![[metadata objectForKey:@"relativePath"] isEqual:relative]) continue;
            NSString *result = [metadata objectForKey:@"resultSHA256"];
            if ([[metadata objectForKey:@"reverted"] boolValue] || ![result isKindOfClass:[NSString class]] || [result length] == 0U) return NO;
            NSString *previous=PCLedgerOriginalStateForEdit(metadata,editPath);
            if (!PCLedgerStateTokenMatches(state,previous)) return NO;
            state = result;
        }
        if (!PCLedgerStateTokenMatches(PCLedgerFileStateToken(destination),state)) return NO;
    }
    return YES;
}

/* Restart recovery for a revert interrupted by process death.  An operation is rolled back - exactly what its own
 * in-process failure handling does - but only when every affected path is in a state that operation itself could
 * have produced and the retained rollback copy still matches the recorded pre-state.
 *
 * FAIL_CLOSED_RECOVERY: the return value is the list of operations that could NOT be resolved
 * ("container/operation").  Nothing about an unresolved operation is ever changed or removed: its intent.plist and
 * its rollback copy are the durable recovery evidence, and the next call re-evaluates it from scratch (so it
 * resolves by itself once the workspace again holds a state the operation can explain).  The only operations that
 * are skipped without being listed are the ones that provably need no recovery: no intent file, an intent already
 * COMMITTED, or an intent owned by this very process (in flight).  An unreadable, unsupported or malformed intent
 * is NOT in that set. */
/* Settle only metadata justified by the retained intent and existing audit. */
- (BOOL)settleCommittedRevertIntent:(NSDictionary *)intent operationPath:(NSString *)operationPath taskPath:(NSString *)taskPath mutationRecords:(NSMutableArray *)effects
{
    NSDictionary *records=[intent objectForKey:@"originalLedgerRecords"];
    NSArray *original=[records objectForKey:@"active-edits.plist"], *expected=[intent objectForKey:@"expectedActiveEdits"];
    NSString *kind=[intent objectForKey:@"kind"], *identifier=[operationPath lastPathComponent];
    if (![original isKindOfClass:[NSArray class]] || ![expected isKindOfClass:[NSArray class]]) return NO;
    NSMutableArray *subset=[NSMutableArray array];
    for (id editID in original) if ([expected containsObject:editID]) [subset addObject:editID];
    if (![subset isEqual:expected]) return NO;
    NSDictionary *operation=nil; NSDate *auditDate=nil;
    if ([kind isEqual:@"revert_checkpoint"]) {
        operation=PCLedgerReadBoundDictionaryPropertyList([operationPath stringByAppendingPathComponent:@"operation.plist"]);
        if (![[operation objectForKey:@"type"] isEqual:@"revert_checkpoint"] || ![[operation objectForKey:@"operationIdentifier"] isEqual:identifier] ||
            !PCLedgerSafeIdentifier([operation objectForKey:@"checkpointIdentifier"]) || ![[operation objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] ||
            ![[operation objectForKey:@"affectedPaths"] isKindOfClass:[NSArray class]]) return NO;
        NSMutableSet *paths=[NSMutableSet set]; for (NSDictionary *entry in [intent objectForKey:@"entries"]) [paths addObject:[entry objectForKey:@"relativePath"]];
        if ([paths count]!=[[operation objectForKey:@"affectedPaths"] count] || ![paths isEqual:[NSSet setWithArray:[operation objectForKey:@"affectedPaths"]]]) return NO;
        auditDate=[operation objectForKey:@"createdAt"];
    }
    /* A whole-task revert used one owner date for every edit and the task label.
     * Reuse it only when retained affected annotations agree exactly. */
    if ([kind isEqual:@"revert_task"]) {
        NSDictionary *beforeTask=[self recoveryRecord:[records objectForKey:@"task.plist"] forKey:@"task.plist" reboundAtTaskPath:taskPath], *currentTask=PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:@"task.plist"]);
        if (![beforeTask isKindOfClass:[NSDictionary class]] || ![currentTask isKindOfClass:[NSDictionary class]]) return NO;
        NSMutableDictionary *a=[NSMutableDictionary dictionaryWithDictionary:beforeTask], *b=[NSMutableDictionary dictionaryWithDictionary:currentTask];
        [a removeObjectForKey:@"revertedAt"]; [b removeObjectForKey:@"revertedAt"];
        if (![a isEqual:b]) return NO;
        id recorded=[beforeTask objectForKey:@"revertedAt"], current=[currentTask objectForKey:@"revertedAt"];
        if ((recorded!=nil && ![recorded isKindOfClass:[NSDate class]]) || (current!=nil && ![current isKindOfClass:[NSDate class]])) return NO;
        if (current!=nil && ![current isEqual:recorded]) auditDate=current;
        for (NSString *editID in original) {
            if ([expected containsObject:editID]) continue;
            NSString *key=[[@"edits" stringByAppendingPathComponent:editID] stringByAppendingPathComponent:@"edit.plist"];
            NSDictionary *before=[records objectForKey:key], *current=PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:key]);
            if (![before isKindOfClass:[NSDictionary class]] || ![current isKindOfClass:[NSDictionary class]]) return NO;
            NSMutableDictionary *a=[NSMutableDictionary dictionaryWithDictionary:before], *b=[NSMutableDictionary dictionaryWithDictionary:current];
            [a removeObjectForKey:@"reverted"]; [a removeObjectForKey:@"revertedAt"]; [b removeObjectForKey:@"reverted"]; [b removeObjectForKey:@"revertedAt"];
            if (![a isEqual:b] || ([current objectForKey:@"reverted"]!=nil && ![[current objectForKey:@"reverted"] isKindOfClass:[NSNumber class]])) return NO;
            id date=[current objectForKey:@"revertedAt"];
            if (date!=nil && (![date isKindOfClass:[NSDate class]] || ![[current objectForKey:@"reverted"] boolValue])) return NO;
            if (date!=nil && auditDate!=nil && ![date isEqual:auditDate]) return NO;
            if (date!=nil) auditDate=date;
        }
    }
    BOOL missingDetail=NO;
    for (int annotationPass=0; annotationPass<2; annotationPass++) {
    for (NSString *editID in original) {
        if ([expected containsObject:editID]) continue;
        NSString *key=[[@"edits" stringByAppendingPathComponent:editID] stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *before=[records objectForKey:key], *current=PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:key]);
        if (![before isKindOfClass:[NSDictionary class]] || ![current isKindOfClass:[NSDictionary class]] ||
            ![[before objectForKey:@"editIdentifier"] isEqual:editID] || ![[current objectForKey:@"editIdentifier"] isEqual:editID] ||
            ([before objectForKey:@"reverted"]!=nil && ![[before objectForKey:@"reverted"] isKindOfClass:[NSNumber class]]) ||
            ([current objectForKey:@"reverted"]!=nil && ![[current objectForKey:@"reverted"] isKindOfClass:[NSNumber class]]) ||
            [[before objectForKey:@"reverted"] boolValue]) return NO;
        NSMutableDictionary *a=[NSMutableDictionary dictionaryWithDictionary:before], *b=[NSMutableDictionary dictionaryWithDictionary:current];
        [a removeObjectForKey:@"reverted"]; [a removeObjectForKey:@"revertedAt"];
        [b removeObjectForKey:@"reverted"]; [b removeObjectForKey:@"revertedAt"];
        if (![a isEqual:b]) return NO;
        BOOL affected=NO;
        for (NSDictionary *entry in [intent objectForKey:@"entries"]) if ([[entry objectForKey:@"relativePath"] isEqual:[before objectForKey:@"relativePath"]]) affected=YES;
        if (!affected) return NO;
        id existingDate=[current objectForKey:@"revertedAt"];
        if (existingDate!=nil && ![existingDate isKindOfClass:[NSDate class]]) return NO;
        if (![[current objectForKey:@"reverted"] boolValue]) {
            NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:current];
            [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
            if (auditDate!=nil) [updated setObject:auditDate forKey:@"revertedAt"];
            else if (existingDate==nil) missingDetail=YES;
            if (annotationPass==1) {
                NSString *path=[taskPath stringByAppendingPathComponent:key];
                if (PCDurableWriteObjectStatus(updated,path)!=0) return NO;
                if (effects!=nil && ![effects containsObject:path]) [effects addObject:path];
            }
        } else if (existingDate==nil && auditDate!=nil) {
            NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:current]; [updated setObject:auditDate forKey:@"revertedAt"];
            if (annotationPass==1) {
                NSString *path=[taskPath stringByAppendingPathComponent:key];
                if (PCDurableWriteObjectStatus(updated,path)!=0) return NO;
                if (effects!=nil && ![effects containsObject:path]) [effects addObject:path];
            }
        } else if (existingDate==nil) missingDetail=YES;
    }
    }
    if ([kind isEqual:@"revert_task"]) {
        NSString *taskFile=[taskPath stringByAppendingPathComponent:@"task.plist"];
        NSDictionary *task=PCLedgerReadBoundDictionaryPropertyList(taskFile), *before=[records objectForKey:@"task.plist"];
        if (![task isKindOfClass:[NSDictionary class]] || ![before isKindOfClass:[NSDictionary class]]) return NO;
        id oldDate=[task objectForKey:@"revertedAt"];
        if (oldDate!=nil && ![oldDate isKindOfClass:[NSDate class]]) return NO;
        if (auditDate==nil) missingDetail=YES;
        else if (oldDate==nil || [(NSDate *)oldDate compare:auditDate]==NSOrderedAscending) {
            NSMutableDictionary *a=[NSMutableDictionary dictionaryWithDictionary:before], *b=[NSMutableDictionary dictionaryWithDictionary:task];
            [a removeObjectForKey:@"revertedAt"]; [b removeObjectForKey:@"revertedAt"];
            if (![a isEqual:b]) return NO;
            [b setObject:auditDate forKey:@"revertedAt"];
            if (PCDurableWriteObjectStatus(b,taskFile)!=0) return NO;
            if (effects!=nil && ![effects containsObject:taskFile]) [effects addObject:taskFile];
        }
    }
    if (operation!=nil) {
        NSString *checkpointID=[operation objectForKey:@"checkpointIdentifier"];
        NSString *checkpointPath=[[[taskPath stringByAppendingPathComponent:@"checkpoints"] stringByAppendingPathComponent:checkpointID] stringByAppendingPathComponent:@"checkpoint.plist"];
        NSDictionary *checkpoint=PCLedgerReadBoundDictionaryPropertyList(checkpointPath);
        if (![[checkpoint objectForKey:@"checkpointIdentifier"] isEqual:checkpointID] || ![[checkpoint objectForKey:@"taskIdentifier"] isEqual:[taskPath lastPathComponent]] ||
            ![[checkpoint objectForKey:@"editIdentifiers"] isEqual:expected]) return NO;
        id oldDate=[checkpoint objectForKey:@"lastRevertedAt"];
        if (oldDate!=nil && ![oldDate isKindOfClass:[NSDate class]]) return NO;
        if (oldDate==nil || [(NSDate *)oldDate compare:auditDate]==NSOrderedAscending) {
            NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:checkpoint]; [updated setObject:auditDate forKey:@"lastRevertedAt"];
            if (PCDurableWriteObjectStatus(updated,checkpointPath)!=0) return NO;
            if (effects!=nil && ![effects containsObject:checkpointPath]) [effects addObject:checkpointPath];
        }
        NSString *manifestPath=[taskPath stringByAppendingPathComponent:@"task.plist"];
        NSDictionary *task=[self validatedTaskManifestAtPath:manifestPath expectedIdentifier:[taskPath lastPathComponent] error:NULL];
        if (task==nil) return NO;
        id existing=[task objectForKey:@"operations"];
        if (existing!=nil && ![existing isKindOfClass:[NSArray class]]) return NO;
        NSMutableArray *operations=[NSMutableArray arrayWithArray:(existing?:[NSArray array])]; BOOL found=NO;
        for (id row in operations) if ([row isKindOfClass:[NSDictionary class]] && [[row objectForKey:@"operationIdentifier"] isEqual:identifier]) {
            if (found || ![row isEqual:operation]) return NO; found=YES;
        }
        if (!found) {
            [operations addObject:operation]; NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:task];
            [updated setObject:operations forKey:@"operations"]; [updated setObject:operation forKey:@"lastOperation"];
            if (PCDurableWriteObjectStatus(updated,manifestPath)!=0) return NO;
            if (effects!=nil && ![effects containsObject:manifestPath]) [effects addObject:manifestPath];
        }
    }
    return !missingDetail;
}

- (NSArray *)recoverInterruptedRevertOperationsAtTaskPath:(NSString *)taskPath conflictPath:(NSString **)conflictPath mutationRecords:(NSMutableArray *)effects
{
    if (conflictPath) *conflictPath=nil;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray *unresolved = [NSMutableArray array];
    NSArray *containers = [NSArray arrayWithObjects:@"revert-operations", @"checkpoint-reverts", nil];
    /* Validate the census before mutation; settle STARTED metadata before audit projections. */
    for (int pass=0; pass<3; pass++) {
    if (pass>0 && [unresolved count]>0U) break;
    NSEnumerator *containerEnumerator = [containers objectEnumerator];
    NSString *container = nil;
    while ((container = [containerEnumerator nextObject]) != nil) {
        NSString *root = [taskPath stringByAppendingPathComponent:container];
        struct stat rootStat;
        NSArray *operations;
        if (lstat([root fileSystemRepresentation], &rootStat) != 0) {
            if (errno != ENOENT) [unresolved addObject:container];
            continue;
        }
        if (!S_ISDIR(rootStat.st_mode)) { [unresolved addObject:container]; continue; }
        operations = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (operations == nil) { [unresolved addObject:container]; continue; }
        operations = [operations sortedArrayUsingSelector:@selector(compare:)];
        NSEnumerator *operationEnumerator = [operations objectEnumerator];
        NSString *operationIdentifier = nil;
        while ((operationIdentifier = [operationEnumerator nextObject]) != nil) {
            int issued=PCIdentityIssuedAtRoot(@"REVERTOP",taskPath,operationIdentifier);
            if (issued<0) { [unresolved addObject:container]; continue; }
            if (issued==0) continue;
            NSString *operationPath = [root stringByAppendingPathComponent:operationIdentifier];
            NSString *intentPath = [operationPath stringByAppendingPathComponent:@"intent.plist"];
            NSString *label = [NSString stringWithFormat:@"%@/%@", container, operationIdentifier];
            struct stat intentStat, operationStat;
            if (lstat([operationPath fileSystemRepresentation], &operationStat) != 0 || !S_ISDIR(operationStat.st_mode)) {
                [unresolved addObject:label]; continue;
            }
            if (lstat([intentPath fileSystemRepresentation], &intentStat) != 0 && errno == ENOENT) {
                if (pc_df_confirm_parent_directory([intentPath fileSystemRepresentation]) != 0 ||
                    lstat([intentPath fileSystemRepresentation], &intentStat) == 0 || errno != ENOENT)
                    [unresolved addObject:label];
                continue;
            }
            NSDictionary *intent = PCLedgerReadBoundDictionaryPropertyList(intentPath);
            if (intent == nil) {
                [unresolved addObject:label]; /* intent present but unreadable / not a regular file / not a property list */
                continue;
            }
            if (![self revertIntentHasValidStructure:intent taskPath:taskPath]) {
                [unresolved addObject:label]; continue;
            }
            BOOL owned=PCLedgerIntentOwnedByThisProcess(intent);
            BOOL committed=[[intent objectForKey:@"state"] isEqual:@"COMMITTED"];
            if (pass==0) {
                if (committed) {
                    NSData *bytes=PCLedgerReadBoundRegularFile(intentPath);
                    if (bytes==nil || pc_df_sync_file([intentPath fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([intentPath fileSystemRepresentation])!=0 ||
                        ![bytes isEqual:PCLedgerReadBoundRegularFile(intentPath)] ||
                        ![intent isEqual:[NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL]]) [unresolved addObject:label];
                }
                continue;
            }
            if (owned) continue; /* A live owner retains its own operation. */
            if (pass==1 && committed) continue;
            if (committed) {
                NSData *bytes=PCLedgerReadBoundRegularFile(intentPath);
                if (bytes==nil || pc_df_sync_file([intentPath fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([intentPath fileSystemRepresentation])!=0 ||
                    ![bytes isEqual:PCLedgerReadBoundRegularFile(intentPath)] ||
                    ![intent isEqual:[NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL]] ||
                    ![self settleCommittedRevertIntent:intent operationPath:operationPath taskPath:taskPath mutationRecords:effects] ||
                    ![self retireSettledRevertIntentAtOperationPath:operationPath error:NULL]) [unresolved addObject:label];
                else if ([[intent objectForKey:@"kind"] isEqual:@"revert_checkpoint"]) [fm removeItemAtPath:[operationPath stringByAppendingPathComponent:@"before"] error:NULL];
                else [fm removeItemAtPath:operationPath error:NULL];
                continue;
            }
            id recordsForJournal = [intent objectForKey:@"originalLedgerRecords"];
            id recordedJournal = ([recordsForJournal isKindOfClass:[NSDictionary class]] ? [recordsForJournal objectForKey:@"active-edits.plist"] : nil);
            id expectedJournal = [intent objectForKey:@"expectedActiveEdits"];
            NSArray *currentJournal = PCLedgerReadBoundArrayPropertyList([taskPath stringByAppendingPathComponent:@"active-edits.plist"]);
            if ([expectedJournal isKindOfClass:[NSArray class]] &&
                PCLedgerIntentPassedCommitPoint(recordedJournal, expectedJournal, currentJournal)) {
                BOOL unconfirmed=NO;
                if ([self revertIntentEntriesAreAtTarget:intent unconfirmed:&unconfirmed]) {
                    if (pass==1) continue;
                    if ([self settleCommittedRevertIntent:intent operationPath:operationPath taskPath:taskPath mutationRecords:effects] &&
                        [self retireSettledRevertIntentAtOperationPath:operationPath error:NULL]) {
                        if ([[intent objectForKey:@"kind"] isEqual:@"revert_checkpoint"]) [fm removeItemAtPath:[operationPath stringByAppendingPathComponent:@"before"] error:NULL];
                        else [fm removeItemAtPath:operationPath error:NULL];
                    } else [unresolved addObject:label];
                    continue;
                }
                if (unconfirmed) { [unresolved addObject:label]; continue; }
            }
            if (![recordedJournal isKindOfClass:[NSArray class]] || ![currentJournal isKindOfClass:[NSArray class]]) {
                [unresolved addObject:label]; continue;
            }
            if (![currentJournal isEqual:recordedJournal] &&
                !([expectedJournal isKindOfClass:[NSArray class]] && [currentJournal isEqual:expectedJournal])) {
                BOOL successor=[self revertIntentHasProvenSuccessor:intent operationPath:operationPath taskPath:taskPath journal:currentJournal];
                if (pass==1 && successor) continue;
                /* A proven successor starts from the original pre-state and retains the original records.
                 * It proves the old revert was compensated, not that it committed. */
                if (successor && [self retireSettledRevertIntentAtOperationPath:operationPath error:NULL]) {
                    if ([[intent objectForKey:@"kind"] isEqual:@"revert_checkpoint"]) [fm removeItemAtPath:[operationPath stringByAppendingPathComponent:@"before"] error:NULL];
                    else [fm removeItemAtPath:operationPath error:NULL];
                }
                else [unresolved addObject:label];
                continue;
            }
            NSArray *entries = [intent objectForKey:@"entries"];
            NSDictionary *records = [intent objectForKey:@"originalLedgerRecords"];
            if (![entries isKindOfClass:[NSArray class]] || ![records isKindOfClass:[NSDictionary class]]) {
                [unresolved addObject:label]; /* malformed intent */
                continue;
            }

            NSString *rollbackRoot = [operationPath stringByAppendingPathComponent:@"before"];
            NSMutableArray *relativePaths = [NSMutableArray array];
            BOOL recoverable = YES;
            NSEnumerator *entryEnumerator = [entries objectEnumerator];
            NSDictionary *entry = nil;
            while (recoverable && (entry = [entryEnumerator nextObject]) != nil) {
                NSString *relative = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"relativePath"] : nil);
                NSString *preState = [entry objectForKey:@"preState"];
                NSString *destination = (PCLedgerRelativePathLexicallySafe(relative)
                    ? [self canonicalWorkspacePathForRelativePath:relative error:NULL] : nil);
                NSString *current = PCLedgerFileStateToken(destination);
                BOOL rollbackValid=PCLedgerRollbackEntryMatches(entry,entries,rollbackRoot);
                if (destination == nil ||
                    !PCLedgerStateTokenMatches(current, preState) ||
                    !rollbackValid) {
                    if (conflictPath && *conflictPath==nil && PCLedgerRelativePathLexicallySafe(relative) &&
                        (destination==nil || !PCLedgerStateTokenMatches(current,preState))) {
                        NSUInteger end=[relative length];
                        if (end>256U) end=[relative rangeOfComposedCharacterSequenceAtIndex:256U].location;
                        *conflictPath=(end<[relative length] ? [[relative substringToIndex:end] stringByAppendingString:@"..."] : relative);
                    }
                    recoverable = NO;
                }
                else
                    [relativePaths addObject:relative];
            }
            NSEnumerator *keyEnumerator = [records keyEnumerator];
            id key = nil;
            while (recoverable && (key = [keyEnumerator nextObject]) != nil) {
                id value = [records objectForKey:key];
                if (!PCLedgerRecoverableRecordKey(key) ||
                    ([key isEqual:@"active-edits.plist"] ? ![value isKindOfClass:[NSArray class]] : ![value isKindOfClass:[NSDictionary class]]))
                    recoverable = NO;
            }
            if (!recoverable) {
                [unresolved addObject:label]; /* bytes the operation cannot explain: evidence kept, nothing changed */
                continue;
            }

            if ([relativePaths count] > 0U &&
                ![self restoreWorkspaceStateForRelativePaths:relativePaths fromRoot:rollbackRoot generations:nil admitted:nil mutationRecords:effects error:NULL]) {
                [unresolved addObject:label];
                continue;
            }

            BOOL recordsRestored = YES;
            keyEnumerator = [records keyEnumerator];
            while ((key = [keyEnumerator nextObject]) != nil) {
                NSString *path=[taskPath stringByAppendingPathComponent:key];
                if (PCDurableWriteObjectStatus([self recoveryRecord:[records objectForKey:key] forKey:key reboundAtTaskPath:taskPath],path)!=0) { recordsRestored=NO; continue; }
                if (effects!=nil && ![effects containsObject:path]) [effects addObject:path];
            }
            if (!recordsRestored) {
                [unresolved addObject:label];
                continue;
            }

            /* Never discard the rollback evidence before withdrawal is durable. */
            if ([self retireSettledRevertIntentAtOperationPath:operationPath error:NULL])
                [fm removeItemAtPath:operationPath error:NULL];
            else [unresolved addObject:label];
        }
    }
    }
    return unresolved;
}

- (BOOL)abandonUnappliedEditIdentifier:(NSString *)editIdentifier error:(NSError **)error
{ return [self abandonUnappliedEditIdentifier:editIdentifier knownUnapplied:YES error:error]; }

/* Audit DEV-03: a recovery intent embeds the task manifest as it was.  If the workspace has since been moved, the authorised
 * relocation has already rebound the live manifest to this ledger's root; the embedded copy takes that root and nothing else,
 * so recovery neither reinstates the previous root nor refuses for it.  Any other difference is still a difference. */
- (id)recoveryRecord:(id)embedded forKey:(NSString *)key reboundAtTaskPath:(NSString *)taskPath
{
    if (![key isEqual:@"task.plist"] || ![embedded isKindOfClass:[NSDictionary class]] || taskPath==nil) return embedded;
    NSDictionary *live=PCLedgerReadBoundDictionaryPropertyList([taskPath stringByAppendingPathComponent:@"task.plist"]);
    id liveRoot=[live objectForKey:@"workspaceRoot"], embeddedRoot=[(NSDictionary *)embedded objectForKey:@"workspaceRoot"];
    if (![liveRoot isKindOfClass:[NSString class]] || ![embeddedRoot isKindOfClass:[NSString class]] || [liveRoot isEqual:embeddedRoot]) return embedded;
    NSString *canonicalLive=[[[(NSString *)liveRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![canonicalLive isEqualToString:_workspaceRoot] ||
        ![[(NSDictionary *)embedded objectForKey:@"taskIdentifier"] isEqual:[live objectForKey:@"taskIdentifier"]]) return embedded;
    NSMutableDictionary *rebound=[NSMutableDictionary dictionaryWithDictionary:(NSDictionary *)embedded];
    [rebound setObject:liveRoot forKey:@"workspaceRoot"];
    return rebound;
}

- (BOOL)abandonNeverWrittenEditIdentifier:(NSString *)editIdentifier error:(NSError **)error
{ return [self abandonUnappliedEditIdentifier:editIdentifier knownUnapplied:YES requireOriginal:NO error:error]; }

- (BOOL)abandonUnappliedEditIdentifier:(NSString *)editIdentifier knownUnapplied:(BOOL)knownUnapplied error:(NSError **)error
{ return [self abandonUnappliedEditIdentifier:editIdentifier knownUnapplied:knownUnapplied requireOriginal:YES error:error]; }

- (BOOL)abandonUnappliedEditIdentifier:(NSString *)editIdentifier knownUnapplied:(BOOL)knownUnapplied requireOriginal:(BOOL)requireOriginal error:(NSError **)error
{
    if (![self requireCurrentExecutionEpoch:error]) return NO;
    if (![self revalidateCurrentTaskAuthority:error])
        return NO;

    if (!PCLedgerSafeIdentifier(editIdentifier) ||
        ![[_activeEditIdentifiers lastObject] isEqual:editIdentifier]) {
        if (error != NULL)
            *error = PCLedgerError(112,
                @"Only the most recent retained edit can be withdrawn as not applied.");
        return NO;
    }

    NSString *metadataPath = [[self editPathForIdentifier:editIdentifier]
        stringByAppendingPathComponent:@"edit.plist"];
    NSDictionary *metadata = PCLedgerReadBoundDictionaryPropertyList(metadataPath);
    NSDictionary *acceptable = [self pendingEditAcceptableStatesForMetadata:metadata];
    NSString *relative = [metadata objectForKey:@"relativePath"];
    NSString *destination = (PCLedgerRelativePathLexicallySafe(relative)
        ? [self canonicalWorkspacePathForRelativePath:relative error:NULL] : nil);
    if (acceptable == nil || destination == nil) {
        if (error != NULL)
            *error = PCLedgerError(113,
                @"The retained edit already recorded an applied result or has malformed authority; it cannot be withdrawn as not applied.");
        return NO;
    }
    if (requireOriginal && !PCLedgerStateTokenMatches(PCLedgerFileStateToken(destination), [acceptable objectForKey:@"original"])) {
        if (error != NULL)
            *error = PCLedgerDivergenceError(114,
                @"The file no longer matches the retained pre-edit state, so the edit cannot be proven not applied. Reconciliation is required.",
                NO, NO);
        return NO;
    }

    /* Journal first: once the edit is no longer active it has no mutation
     * authority, whether or not the informational metadata update lands. */
    [_activeEditIdentifiers removeLastObject];
    NSError *journalError = nil;
    if (![self writeActiveEditManifest:&journalError]) {
        [_activeEditIdentifiers addObject:editIdentifier];
        if (error != NULL)
            *error = (journalError != nil ? journalError :
                PCLedgerError(115, @"The not-applied edit could not be withdrawn from the active-edit journal."));
        return NO;
    }

    NSMutableDictionary *updated = [NSMutableDictionary dictionaryWithDictionary:metadata];
    [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
    if (knownUnapplied) {
        [updated setObject:[NSNumber numberWithBool:YES] forKey:@"abandoned"];
        [updated setObject:@"NOT_APPLIED" forKey:@"outcome"];
        [updated setObject:[NSDate date] forKey:@"abandonedAt"];
    } else [updated setObject:[NSDate date] forKey:@"reconciledAt"];
    /* G5C16 F37-06 CHECKED: a silent failure here would let taskChangesProjection present a withdrawn edit as
     * APPLIED/PENDING_UNRECORDED.  The journal withdrawal above stands (authority committed); the failure is error 126. */
    if (!PCDurableWriteObject(updated, metadataPath)) {
        if (error != NULL)
            *error = PCLedgerWithdrawalAnnotationError(editIdentifier, [NSArray arrayWithObject:editIdentifier],[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"]);
        return NO;
    }
    return YES;
}

- (NSDictionary *)reconcilePendingEdits:(NSError **)error
{
    NSMutableArray *landed=[NSMutableArray array], *withdrawn=[NSMutableArray array], *records=[NSMutableArray array], *decisions=[NSMutableArray array];
    if (error) *error=nil;
    @try {
    if (![self requireCurrentExecutionEpoch:error]) return nil;
    if (_currentTaskPath==nil) return [NSDictionary dictionaryWithObjectsAndKeys:landed,@"landed",withdrawn,@"withdrawn",records,@"mutation_records",nil];
    if (![self revalidateCurrentTaskAuthority:error]) return nil;
    NSUInteger count=[_activeEditIdentifiers count];
    /* All member decisions precede all owner writes. */
    for (NSUInteger i=0U;i<count;i++) {
        NSString *editID=[_activeEditIdentifiers objectAtIndex:i];
        NSDictionary *metadata=[self metadataForEditIdentifier:editID];
        if (![metadata isKindOfClass:[NSDictionary class]]) { if(error)*error=PCLedgerError(117,@"Pending edit metadata is unavailable; no reconciliation was written."); return nil; }
        NSDictionary *acceptable=[self pendingEditAcceptableStatesForMetadata:metadata];
        NSString *relative=[metadata objectForKey:@"relativePath"], *observed=nil; BOOL followed=NO;
        if (acceptable==nil) {
            if ([[metadata objectForKey:@"resultSHA256"] isKindOfClass:[NSString class]] && [[metadata objectForKey:@"resultSHA256"] length]>0U) continue;
            if(error)*error=PCLedgerError(117,@"RETAINED_STATE_CORRUPT: the pending edit original cannot be established."); return nil;
        }
        if (!PCLedgerRelativePathLexicallySafe(relative)) { if(error)*error=PCLedgerDivergenceError(117,@"A pending agent edit has malformed retained authority; it cannot be reconciled.",NO,NO); return nil; }
        for (NSUInteger j=i+1U;j<count && !followed;j++) {
            NSDictionary *later=[self metadataForEditIdentifier:[_activeEditIdentifiers objectAtIndex:j]];
            if (![later isKindOfClass:[NSDictionary class]]) { if(error)*error=PCLedgerError(117,@"A later edit's metadata is unavailable; no reconciliation was written."); return nil; }
            if (![[later objectForKey:@"relativePath"] isEqual:relative]) continue;
            followed=YES; observed=[self originalStateForEditMetadata:later];
        }
        if (!followed) { NSString *destination=[self canonicalWorkspacePathForRelativePath:relative error:NULL]; observed=(destination!=nil ? PCLedgerFileStateToken(destination) : nil); }
        NSString *outcome=nil;
        if (PCLedgerStateTokenMatches(observed,[acceptable objectForKey:@"original"])) outcome=@"ORIGINAL_BYTES_REMAIN";
        else if (PCLedgerStateTokenMatches(observed,[acceptable objectForKey:@"intended"])) outcome=@"INTENDED_BYTES_LANDED";
        if (outcome==nil) {
            if (error) {
                NSMutableDictionary *info=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSString stringWithFormat:@"The pending agent edit of %@ has an unavailable or divergent current state. No workspace bytes were changed; reconciliation is required.",relative],NSLocalizedDescriptionKey,
                    [NSNumber numberWithBool:NO],@"workspace_mutated",[NSNumber numberWithBool:YES],@"reconciliation_required",[NSNumber numberWithBool:NO],@"rebuild_required",
                    @"PENDING_EDIT_DIVERGENT",@"change_ledger_truth_state",editID,@"edit_identifier",relative,@"path",nil];
                *error=[NSError errorWithDomain:PCChangeLedgerErrorDomain code:118 userInfo:info];
            }
            return nil;
        }
        [decisions addObject:[NSArray arrayWithObjects:editID,outcome,metadata,nil]];
    }
    for (NSArray *decision in decisions) {
        NSString *editID=[decision objectAtIndex:0U], *outcome=[decision objectAtIndex:1U];
        NSString *metadataPath=[[self editPathForIdentifier:editID] stringByAppendingPathComponent:@"edit.plist"];
        NSDictionary *current=PCLedgerReadBoundDictionaryPropertyList(metadataPath);
        if (![current isKindOfClass:[NSDictionary class]] || ![current isEqual:[decision objectAtIndex:2U]]) {
            if(error)*error=PCLedgerErrorWithEffects(PCLedgerError(117,@"Pending edit metadata changed or became unavailable during reconciliation."),landed,withdrawn,records); return nil;
        }
        NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:current];
        [updated setObject:[NSDate date] forKey:@"reconciledAt"];
        if ([outcome isEqual:@"INTENDED_BYTES_LANDED"]) {
            [updated setObject:outcome forKey:@"outcome"];
            [updated setObject:[updated objectForKey:@"intendedResultSHA256"] forKey:@"resultSHA256"];
            [updated setObject:[NSNumber numberWithBool:NO] forKey:@"reverted"];
            if (![updated objectForKey:@"diff"]) [updated setObject:@"" forKey:@"diff"];
            int status=PCDurableWriteObjectStatus(updated,metadataPath);
            if (status!=0) { if(error)*error=PCLedgerErrorWithEffects(PCLedgerDivergenceError(119,@"The pending edit outcome could not be confirmed; retained history requires reconciliation.",NO,NO),landed,withdrawn,records); return nil; }
            [records addObject:metadataPath]; [landed addObject:editID];
        } else {
            [_activeEditIdentifiers removeObject:editID]; NSError *journalError=nil;
            if (![self writeActiveEditManifest:&journalError]) {
                NSArray *restored=[self validatedActiveEditIdentifiersForTaskPath:_currentTaskPath expected:nil error:NULL];
                if (restored!=nil) { [_activeEditIdentifiers removeAllObjects]; [_activeEditIdentifiers addObjectsFromArray:restored]; }
                if(error)*error=PCLedgerErrorWithEffects(PCLedgerDivergenceError(119,(journalError?[journalError localizedDescription]:@"The active-edit withdrawal is unconfirmed."),NO,NO),landed,withdrawn,records); return nil;
            }
            NSString *journal=[_currentTaskPath stringByAppendingPathComponent:@"active-edits.plist"];
            if (![records containsObject:journal]) [records addObject:journal];
            if (![records containsObject:editID]) [records addObject:editID];
            [withdrawn addObject:editID];
            [updated setObject:[NSNumber numberWithBool:YES] forKey:@"reverted"];
            /* Current original bytes do not establish the historical outcome. */
            int status=PCDurableWriteObjectStatus(updated,metadataPath);
            if (status!=0) {
                if(error)*error=PCLedgerErrorWithEffects(PCLedgerWithdrawalAnnotationError(editID,withdrawn,journal),landed,withdrawn,records); return nil;
            }
            [records addObject:metadataPath];
        }
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:landed,@"landed",withdrawn,@"withdrawn",records,@"mutation_records",
        @"Withdrawn original-byte observations do not establish whether an edit previously ran.",@"detail",nil];
    } @finally {
        if (error && *error!=nil && [records count]>0U) *error=PCLedgerErrorWithEffects(*error,landed,withdrawn,records);
    }
    return nil;
}

- (void)dealloc
{
    [_executionFenceLineageIdentifier release];
    [_executionFenceSegmentIdentifier release];
    [_workspaceRoot release];
    [_workspaceIdentifier release];
    [_currentTaskPath release];
    [_currentTaskIdentifier release];
    [_activeEditIdentifiers release];
    [_executionFenceLockPath release];
    [_taskBindingRecords release];
    [super dealloc];
}

@end
