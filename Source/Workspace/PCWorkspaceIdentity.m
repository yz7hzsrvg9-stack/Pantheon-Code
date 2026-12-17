#import "PCWorkspaceIdentity.h"
#import "../Stage16/PCIdentityBridge.h"
#import <CommonCrypto/CommonDigest.h>
#import "../Stage16/PCLineageHistory.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <sys/file.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#include "../Stage16/PCLineageCore.h"        /* pc_ln_lineage_subpath: read-only path of the lineage's conductor store */
#include "../Conductor/PCConductorCore.h"    /* pc_cond_record_read: the conductor's own durable investigation record (read only) */
#include "../Stage16/PCFaultPoint.h"    /* Debug-only named fault points; ((void)0) in Release */

/* The activated name must be durable before any retained lineage is moved. */
static BOOL PCWorkspaceIdentityConfirmActivatedHistory(NSString *root)
{
    pc_ln_lease lease; pc_ln_status status; int ok;
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U) return NO;
    pc_ln_lease_init(&lease);
    status = pc_ln_workspace_lease_acquire([root fileSystemRepresentation], &lease);
    if (status != PC_LN_OK) return NO;
    ok = pc_ln_fence_check(&lease) == PC_LN_OK && pc_df_sync_parent_directory([root fileSystemRepresentation]) == 0 &&
         pc_ln_fence_check(&lease) == PC_LN_OK;
    pc_ln_lease_release(&lease);
    return ok ? YES : NO;
}

static id PCWorkspaceIdentityReadBoundPropertyList(NSString *path)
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

static NSString *PCWorkspaceIdentityErrorDomain =
    @"PantheonCode.WorkspaceIdentity";

static NSError *PCWorkspaceIdentityError(
    NSInteger code,
    NSString *message)
{
    return [NSError errorWithDomain:PCWorkspaceIdentityErrorDomain
                               code:code
                           userInfo:
        [NSDictionary dictionaryWithObject:
            (message != nil
                ? message
                : @"Workspace identity error.")
                                  forKey:NSLocalizedDescriptionKey]];
}

static NSString *PCWorkspaceIdentitySHA256(NSString *string)
{
    NSData *data =
        [string dataUsingEncoding:NSUTF8StringEncoding
             allowLossyConversion:NO];

    if (data == nil)
        return nil;

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];

    CC_SHA256([data bytes],
              (CC_LONG)[data length],
              digest);

    NSMutableString *hex =
        [NSMutableString stringWithCapacity:
            (CC_SHA256_DIGEST_LENGTH * 2)];

    unsigned int index;

    for (index = 0;
         index < CC_SHA256_DIGEST_LENGTH;
         index++) {
        [hex appendFormat:@"%02x", digest[index]];
    }

    return hex;
}

static NSString *PCWorkspaceIdentityShortHash(NSString *string)
{
    NSString *digest =
        PCWorkspaceIdentitySHA256(string);

    if ([digest length] <= 24)
        return digest;

    return [digest substringToIndex:24];
}

static BOOL PCWorkspaceIdentitySafeHistoryIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]])
        return NO;

    NSString *identifier = (NSString *)value;
    if ([identifier length] == 0U ||
        [identifier isAbsolutePath] ||
        [identifier isEqualToString:@"."] ||
        [identifier isEqualToString:@".."] ||
        [identifier hasPrefix:@"."] ||
        ![[identifier lastPathComponent] isEqualToString:identifier]) {
        return NO;
    }

    return YES;
}

static NSString *PCWorkspaceIdentityCanonicalOwnedPath(id value)
{
    if (![value isKindOfClass:[NSString class]] ||
        [(NSString *)value length] == 0U) {
        return nil;
    }

    return [[[(NSString *)value stringByStandardizingPath]
        stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
}

/*
 * Retained-history nested child ownership fence. Existing children must be
 * real entries of the required type and remain beneath a real resolved parent.
 * allowMissing is only for a direct child Pantheon is about to create/write;
 * callers revalidate the resulting entry before treating it as retained truth.
 */
static NSString *PCWorkspaceIdentityOwnedDirectChild(
    NSString *root,
    id childName,
    NSString *requiredType,
    BOOL allowMissing)
{
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        !PCWorkspaceIdentitySafeHistoryIdentifier(childName) ||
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

    NSString *resolvedRoot = PCWorkspaceIdentityCanonicalOwnedPath(root);
    if ([resolvedRoot length] == 0U)
        return nil;

    NSString *candidate =
        [[resolvedRoot stringByAppendingPathComponent:(NSString *)childName]
            stringByStandardizingPath];
    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            fileAttributesAtPath:candidate
                    traverseLink:NO];
    if (attributes == nil) {
        if (!allowMissing)
            return nil;

        NSString *prefix =
            ([resolvedRoot hasSuffix:@"/"]
                ? resolvedRoot
                : [resolvedRoot stringByAppendingString:@"/"]);
        return ([candidate hasPrefix:prefix] ? candidate : nil);
    }

    if (![[attributes objectForKey:NSFileType] isEqualToString:requiredType])
        return nil;

    NSString *resolvedCandidate =
        PCWorkspaceIdentityCanonicalOwnedPath(candidate);
    NSString *prefix =
        ([resolvedRoot hasSuffix:@"/"]
            ? resolvedRoot
            : [resolvedRoot stringByAppendingString:@"/"]);
    if ([resolvedCandidate length] == 0U ||
        ![resolvedCandidate hasPrefix:prefix]) {
        return nil;
    }

    return resolvedCandidate;
}

static BOOL PCWorkspaceIdentityValidTaskState(id value)
{
    if (![value isKindOfClass:[NSString class]])
        return NO;

    static NSArray *states = nil;
    if (states == nil) {
        /* The Stage 16 execution vocabulary (Contract 05): PREFLIGHT is the
         * presentation state before a lineage exists; the rest are the arbiter's
         * states. There are no investigation-level waiting states: a wait is a
         * request-level scientific state plus the Contract 05 dependency index. */
        states = [[NSArray alloc] initWithObjects:
            @"PREFLIGHT", @"RUNNING", @"WAITING", @"PAUSED",
            @"INTERRUPTED", @"ENDED", nil];
    }

    return [states containsObject:value];
}

static BOOL PCWorkspaceIdentityValidTaskStateHistory(
    id value,
    NSString *currentState)
{
    if (![value isKindOfClass:[NSArray class]] ||
        !PCWorkspaceIdentityValidTaskState(currentState)) {
        return NO;
    }

    NSArray *history = (NSArray *)value;
    if ([history count] == 0U)
        return NO;

    NSEnumerator *enumerator = [history objectEnumerator];
    id entry = nil;
    NSString *lastState = nil;
    while ((entry = [enumerator nextObject]) != nil) {
        if (![entry isKindOfClass:[NSDictionary class]])
            return NO;

        id state = [entry objectForKey:@"state"];
        id timestamp = [entry objectForKey:@"timestamp"];
        if (!PCWorkspaceIdentityValidTaskState(state) ||
            ![timestamp isKindOfClass:[NSNumber class]]) {
            return NO;
        }
        lastState = (NSString *)state;
    }

    return [lastState isEqualToString:currentState];
}

static BOOL PCWorkspaceIdentityTaskManifestHasAuthority(
    id value,
    NSString *directoryIdentifier,
    NSString *workspaceRoot)
{
    if (![value isKindOfClass:[NSDictionary class]] ||
        !PCWorkspaceIdentitySafeHistoryIdentifier(directoryIdentifier)) {
        return NO;
    }

    NSDictionary *task = (NSDictionary *)value;
    id manifestIdentifier = [task objectForKey:@"taskIdentifier"];
    id manifestWorkspace = [task objectForKey:@"workspaceRoot"];
    id state = [task objectForKey:@"state"];
    id stateHistory = [task objectForKey:@"stateHistory"];

    if (!PCWorkspaceIdentitySafeHistoryIdentifier(manifestIdentifier) ||
        ![(NSString *)manifestIdentifier isEqualToString:directoryIdentifier] ||
        ![manifestWorkspace isKindOfClass:[NSString class]] ||
        !PCWorkspaceIdentityValidTaskState(state) ||
        !PCWorkspaceIdentityValidTaskStateHistory(stateHistory,(NSString *)state)) {
        return NO;
    }

    NSString *retainedWorkspace =
        PCWorkspaceIdentityCanonicalOwnedPath(manifestWorkspace);
    NSString *currentWorkspace =
        PCWorkspaceIdentityCanonicalOwnedPath(workspaceRoot);
    if ([retainedWorkspace length] == 0U ||
        [currentWorkspace length] == 0U ||
        ![retainedWorkspace isEqualToString:currentWorkspace]) {
        return NO;
    }

    return YES;
}

static NSInteger PCWorkspaceIdentityCompareIncarnations(
    id left,
    id right,
    void *context)
{
    NSDate *leftDate = [left objectForKey:@"date"];
    NSDate *rightDate = [right objectForKey:@"date"];

    if (leftDate == nil && rightDate == nil)
        return NSOrderedSame;

    if (leftDate == nil)
        return NSOrderedDescending;

    if (rightDate == nil)
        return NSOrderedAscending;

    NSComparisonResult dateResult = [rightDate compare:leftDate];
    if (dateResult != NSOrderedSame)
        return dateResult;

    BOOL leftCurrent = [[left objectForKey:@"isCurrent"] boolValue];
    BOOL rightCurrent = [[right objectForKey:@"isCurrent"] boolValue];
    if (leftCurrent != rightCurrent)
        return (leftCurrent ? NSOrderedAscending : NSOrderedDescending);

    NSString *leftIdentifier = [left objectForKey:@"historyIdentifier"];
    NSString *rightIdentifier = [right objectForKey:@"historyIdentifier"];
    if (leftIdentifier != nil && rightIdentifier != nil)
        return [leftIdentifier compare:rightIdentifier];

    return NSOrderedSame;
}

@interface PCWorkspaceIdentity (Private)

/* Host-only relocation, before a new location-scoped history may be created. */
+ (BOOL)reconcileRelocatedHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                                            error:(NSError **)error;

+ (NSString *)applicationSupportWorkspacesRoot;

+ (NSString *)locationRootForWorkspaceRoot:(NSString *)workspaceRoot;

+ (NSString *)incarnationsRootForWorkspaceRoot:(NSString *)workspaceRoot;

+ (NSString *)existingOwnedIncarnationRootForWorkspaceRoot:
    (NSString *)workspaceRoot
     historyIdentifier:(NSString *)historyIdentifier
     error:(NSError **)error;

+ (NSString *)currentIncarnationRootWithoutCreating:
    (NSString *)workspaceRoot
     error:(NSError **)error;

+ (NSString *)filesystemFingerprintForWorkspaceRoot:(NSString *)workspaceRoot
                                               error:(NSError **)error;


+ (NSArray *)historyPayloadNames;

+ (NSString *)mostRecentPreviousIncarnationRootForWorkspaceRoot:
    (NSString *)workspaceRoot;

+ (NSDate *)mostRecentTaskActivityAtHistoryRoot:(NSString *)historyRoot
                                      latestTask:(NSDictionary **)latestTask
                                       taskCount:(NSUInteger *)taskCount;

+ (NSArray *)binaryLabInvestigationIdentifiersInTask:(NSDictionary *)task;
+ (NSArray *)binaryLabInvestigationIdentifiersAtHistoryRoot:(NSString *)historyRoot
                                              workspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)taskIdentifiersAtHistoryRoot:(NSString *)historyRoot
                            workspaceRoot:(NSString *)workspaceRoot;

+ (BOOL)copyCompleteHistoryContentsFromRoot:(NSString *)sourceRoot
                                      toRoot:(NSString *)destinationRoot
                                       error:(NSError **)error;

+ (BOOL)copyHistoryPayloadFromRoot:(NSString *)sourceRoot
                            toRoot:(NSString *)destinationRoot
                             error:(NSError **)error;

/* (RC1 PC-13, R-6, D-14; Contract 04 §5.5, C27): the single route by which adoption carries lineages. */
+ (BOOL)moveLineagesFromRetainedHistoryRoot:(NSString *)sourceRoot
                   intoActivatedHistoryRoot:(NSString *)destinationRoot
                          releasingSourceLock:(int *)sourceLockFD
                                    receipt:(NSDictionary **)receipt
                                      error:(NSError **)error;


+ (BOOL)writeIdentityManifestAtRoot:(NSString *)historyRoot
                      workspaceRoot:(NSString *)workspaceRoot
                        disposition:(NSString *)disposition
                        adoptedFrom:(NSString *)adoptedFrom
                              error:(NSError **)error;

+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot;
+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                              lineageLost:(BOOL *)lost;
+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                              lineageLost:(BOOL *)lost scanUnavailable:(BOOL *)scanUnavailable receipts:(NSMutableArray *)receipts;
+ (NSString *)completeInterruptedLineageMoveIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                                lineageLost:(BOOL *)lost;
+ (NSString *)completeInterruptedLineageMoveIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                                lineageLost:(BOOL *)lost scanUnavailable:(BOOL *)scanUnavailable receipts:(NSMutableArray *)receipts;

@end

/* Rev5 closure S5 (B7-005): does a path-keyed record (its canonical workspace root and date) belong to this workspace?  Yes for the
 * current canonical root; yes for an earlier root of this same incarnation when the record is dated no later than the moment that
 * root stopped being this workspace's (a later workspace created at the old path is a different workspace). */
BOOL PCWorkspaceIdentityRecordRootMatches(NSString *canonicalWorkspaceRoot, NSArray *previousRoots,
                                          NSString *recordCanonicalRoot, NSDate *recordDate)
{
    NSUInteger i;
    if (![recordCanonicalRoot isKindOfClass:[NSString class]] || [recordCanonicalRoot length] == 0U) return NO;
    if ([canonicalWorkspaceRoot isKindOfClass:[NSString class]] && [recordCanonicalRoot isEqualToString:canonicalWorkspaceRoot])
        return YES;
    if (![recordDate isKindOfClass:[NSDate class]] || ![previousRoots isKindOfClass:[NSArray class]]) return NO;
    for (i = 0U; i < [previousRoots count]; i++) {
        NSDictionary *entry = [previousRoots objectAtIndex:i];
        if (![entry isKindOfClass:[NSDictionary class]]) continue;
        if ([[entry objectForKey:@"canonicalWorkspaceRoot"] isKindOfClass:[NSString class]] &&
            [[entry objectForKey:@"canonicalWorkspaceRoot"] isEqualToString:recordCanonicalRoot] &&
            [[entry objectForKey:@"until"] isKindOfClass:[NSDate class]] &&
            [recordDate compare:[entry objectForKey:@"until"]] != NSOrderedDescending)
            return YES;
    }
    return NO;
}

/* Rev5 closure S5 (W1-29-008; D17-14 / UI-01): the ONE presentation of a retained task's state - the lineage's own recorded state
 * read lease-free and read-only, or UNRESOLVED.  The task.plist state mirror is not authority and is never shown.
 *
 * RE-HOMED (Charter migration rules 2/4; savepoint 2.4): the state is now the single conductor's durable investigation record
 * (<lineage>/conductor/investigation, the record PCConductor persists under the lineage lease), read with pc_cond_record_read,
 * which is strict and fails closed: a missing, damaged or foreign-version record is UNRESOLVED, nothing is inferred.  The retired
 * execution engine's separate STATE record is no longer read.
 * Mapping: ACTIVE -> RUNNING, WAITING -> WAITING, PAUSED -> PAUSED, ENDED -> ENDED.  The conductor record has no INTERRUPTED
 * state (the old engine recorded it at recovery), and a lease-free read cannot tell a live ACTIVE run from one whose process died;
 * both read RUNNING here.  UNVERIFIED (Objective-C is not executed on the build host). */
NSString *PCWorkspaceLineageStateName(NSString *historyRoot, NSString *lineageIdentifier)
{
    char store[1024];
    char path[1100];
    pc_cond_record *record;
    NSString *name;
    if (![historyRoot isKindOfClass:[NSString class]] || [historyRoot length] == 0U ||
        ![lineageIdentifier isKindOfClass:[NSString class]] || [lineageIdentifier length] == 0U)
        return @"UNRESOLVED";
    if (pc_ln_lineage_subpath([historyRoot fileSystemRepresentation], [lineageIdentifier UTF8String], "conductor", store, sizeof(store)) != PC_LN_OK ||
        snprintf(path, sizeof(path), "%s/investigation", store) >= (int)sizeof(path))
        return @"UNRESOLVED";
    record = (pc_cond_record *)malloc(sizeof(*record));   /* about 13 KB: not on the stack */
    if (record == NULL) return @"UNRESOLVED";
    memset(record, 0, sizeof(*record));
    if (pc_cond_record_read(path, record) != PC_IO_OK) {
        free(record);
        return @"UNRESOLVED";
    }
    switch (record->state) {
        case PC_ST_ACTIVE: name = @"INTERRUPTED"; break;
        case PC_ST_WAITING: name = @"WAITING"; break;
        case PC_ST_PAUSED: name = @"PAUSED"; break;
        case PC_ST_ENDED: name = @"ENDED"; break;
        default: name = @"UNRESOLVED"; break;
    }
    free(record);
    return name;
}

NSString *PCWorkspaceIdentityResolvedDirectory(NSString *parent, NSString *name, BOOL createIfMissing)
{
    if (![parent isKindOfClass:[NSString class]] || [parent length] == 0U ||
        ![name isKindOfClass:[NSString class]] || [name length] == 0U ||
        ![[name lastPathComponent] isEqualToString:name] || [name hasPrefix:@"."]) return nil;
    NSString *resolvedParent=[[[parent stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSDictionary *parentAttributes=[[NSFileManager defaultManager] fileAttributesAtPath:resolvedParent traverseLink:NO];
    if (![[parentAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *candidate=[[resolvedParent stringByAppendingPathComponent:name] stringByStandardizingPath];
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes == nil && createIfMissing) {
        /* F37-24 store-root directory creation (best-effort): the following attribute check and every later
         * record write are checked and fail if the directory is missing (amend-provenance §10). */
        (void)[[NSFileManager defaultManager] createDirectoryAtPath:candidate attributes:nil];   /* G5C16-BEST-EFFORT: F37-24 */
        attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    }
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedCandidate=[[[candidate stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[resolvedParent hasSuffix:@"/"] ? resolvedParent : [resolvedParent stringByAppendingString:@"/"];
    return ([resolvedCandidate hasPrefix:prefix] ? resolvedCandidate : nil);
}

NSString *PCWorkspaceIdentityRegularChild(NSString *root, id name, BOOL allowMissing)
{
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        ![name isKindOfClass:[NSString class]] || [(NSString *)name length] == 0U ||
        ![[(NSString *)name lastPathComponent] isEqualToString:(NSString *)name] ||
        [(NSString *)name hasPrefix:@"."]) return nil;
    NSDictionary *rootAttributes=[[NSFileManager defaultManager] fileAttributesAtPath:root traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *candidate=[[resolvedRoot stringByAppendingPathComponent:(NSString *)name] stringByStandardizingPath];
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes == nil) return (allowMissing ? candidate : nil);
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return nil;
    NSString *resolvedCandidate=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[resolvedRoot hasSuffix:@"/"] ? resolvedRoot : [resolvedRoot stringByAppendingString:@"/"];
    return ([resolvedCandidate hasPrefix:prefix] ? resolvedCandidate : nil);
}

NSString *PCWorkspaceIdentityExistingRegularDescendant(NSString *root, id value)
{
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U ||
        ![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U ||
        ![(NSString *)value isAbsolutePath]) return nil;
    NSDictionary *rootAttributes=[[NSFileManager defaultManager] fileAttributesAtPath:root traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *candidate=[(NSString *)value stringByStandardizingPath];
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return nil;
    NSString *resolvedCandidate=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[resolvedRoot hasSuffix:@"/"] ? resolvedRoot : [resolvedRoot stringByAppendingString:@"/"];
    return ([resolvedCandidate hasPrefix:prefix] ? resolvedCandidate : nil);
}

@implementation PCWorkspaceIdentity

+ (NSString *)canonicalWorkspaceRoot:(NSString *)workspaceRoot
{
    if ([workspaceRoot length] == 0)
        return nil;

    return [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
}

+ (NSString *)applicationSupportWorkspacesRoot
{
    NSArray *paths =
        NSSearchPathForDirectoriesInDomains(
            NSApplicationSupportDirectory,
            NSUserDomainMask,
            YES);

    NSString *support =
        ([paths count] > 0
            ? [paths objectAtIndex:0]
            : [NSHomeDirectory()
                stringByAppendingPathComponent:
                    @"Library/Application Support"]);

    return [[support
        stringByAppendingPathComponent:@"Pantheon Code"]
        stringByAppendingPathComponent:@"Workspaces"];
}

+ (NSString *)locationIdentifierForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *canonical =
        [self canonicalWorkspaceRoot:workspaceRoot];

    if ([canonical length] == 0)
        return nil;

    return PCWorkspaceIdentityShortHash(canonical);
}

+ (NSString *)locationRootForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *identifier =
        [self locationIdentifierForWorkspaceRoot:workspaceRoot];

    if ([identifier length] == 0)
        return nil;

    return [[self applicationSupportWorkspacesRoot]
        stringByAppendingPathComponent:identifier];
}

+ (NSString *)incarnationsRootForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *locationRoot =
        [self locationRootForWorkspaceRoot:workspaceRoot];

    if ([locationRoot length] == 0)
        return nil;

    return [locationRoot
        stringByAppendingPathComponent:@"Incarnations"];
}

+ (NSString *)existingOwnedIncarnationRootForWorkspaceRoot:
    (NSString *)workspaceRoot
     historyIdentifier:(NSString *)historyIdentifier
     error:(NSError **)error
{
    if (!PCWorkspaceIdentitySafeHistoryIdentifier(historyIdentifier)) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(13, @"Invalid retained history identifier.");
        return nil;
    }

    NSString *incarnationsRoot =
        [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    if ([incarnationsRoot length] == 0U)
        return nil;

    BOOL rootIsDirectory = NO;
    if (![[NSFileManager defaultManager]
            fileExistsAtPath:incarnationsRoot
                 isDirectory:&rootIsDirectory] ||
        !rootIsDirectory) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(14, @"The retained workspace-history location is not an owned directory.");
        return nil;
    }

    NSString *resolvedRoot =
        [[[incarnationsRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];
    NSString *candidate =
        [[incarnationsRoot stringByAppendingPathComponent:historyIdentifier]
            stringByStandardizingPath];
    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            fileAttributesAtPath:candidate
                    traverseLink:NO];
    if (![[attributes objectForKey:NSFileType]
            isEqualToString:NSFileTypeDirectory]) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(15, @"The retained history entry is not an owned directory.");
        return nil;
    }

    NSString *resolvedCandidate =
        [[[candidate stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];
    NSString *prefix =
        ([resolvedRoot hasSuffix:@"/"]
            ? resolvedRoot
            : [resolvedRoot stringByAppendingString:@"/"]);
    if ([resolvedCandidate length] == 0U ||
        ![resolvedCandidate hasPrefix:prefix]) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(16, @"The retained history entry escapes Pantheon-owned history storage.");
        return nil;
    }

    if (![[resolvedCandidate lastPathComponent] isEqualToString:historyIdentifier]) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(17, @"The retained history entry does not match its identifier.");
        return nil;
    }

    return resolvedCandidate;
}

+ (NSString *)filesystemFingerprintForWorkspaceRoot:(NSString *)workspaceRoot
                                               error:(NSError **)error
{
    NSString *canonical =
        [self canonicalWorkspaceRoot:workspaceRoot];

    if ([canonical length] == 0) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                1,
                @"Pantheon Code could not canonicalise the workspace path.");
        }

        return nil;
    }

    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            attributesOfItemAtPath:canonical
                             error:error];

    if (attributes == nil)
        return nil;

    NSNumber *fileSystemNumber =
        [attributes objectForKey:NSFileSystemNumber];

    NSNumber *fileNumber =
        [attributes objectForKey:NSFileSystemFileNumber];

    NSDate *creationDate =
        [attributes objectForKey:NSFileCreationDate];

    if (fileSystemNumber == nil ||
        fileNumber == nil) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                2,
                @"The workspace filesystem did not provide stable directory identity information.");
        }

        return nil;
    }

    NSTimeInterval creation =
        (creationDate != nil
            ? [creationDate timeIntervalSinceReferenceDate]
            : 0.0);

    return [NSString stringWithFormat:
        @"%@|%@|%.6f",
        fileSystemNumber,
        fileNumber,
        creation];
}

+ (NSString *)incarnationIdentifierForWorkspaceRoot:(NSString *)workspaceRoot
                                               error:(NSError **)error
{
    /* The incarnation is the workspace directory object itself (its file number and creation date). The folder's path
     * and the volume's device number are deliberately absent: a rename or move keeps the incarnation, and so its
     * Binary Lab store and its lineages. */
    NSString *canonical =
        [self canonicalWorkspaceRoot:workspaceRoot];

    if ([canonical length] == 0) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(1, @"Pantheon Code could not canonicalise the workspace path.");
        return nil;
    }

    NSDictionary *attributes =
        [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:error];
    NSNumber *fileNumber = [attributes objectForKey:NSFileSystemFileNumber];
    NSDate *creationDate = [attributes objectForKey:NSFileCreationDate];

    if (attributes == nil || fileNumber == nil || creationDate == nil) {
        if (error != NULL && attributes != nil)
            *error = PCWorkspaceIdentityError(2, @"The workspace filesystem did not provide stable directory identity information.");
        return nil;
    }

    return PCWorkspaceIdentityShortHash(
        [NSString stringWithFormat:@"incarnation|%@|%.6f",
            fileNumber, [creationDate timeIntervalSinceReferenceDate]]);
}

+ (NSString *)currentIncarnationRootWithoutCreating:
    (NSString *)workspaceRoot
     error:(NSError **)error
{
    NSString *identifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:error];

    if ([identifier length] == 0)
        return nil;

    NSString *candidate =
        [[self incarnationsRootForWorkspaceRoot:workspaceRoot]
            stringByAppendingPathComponent:identifier];

    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            fileAttributesAtPath:candidate
                    traverseLink:NO];
    if (attributes != nil) {
        return [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                                historyIdentifier:identifier
                                                             error:error];
    }

    return candidate;
}

+ (BOOL)writeIdentityManifestAtRoot:(NSString *)historyRoot
                      workspaceRoot:(NSString *)workspaceRoot
                        disposition:(NSString *)disposition
                        adoptedFrom:(NSString *)adoptedFrom
                              error:(NSError **)error
{
    NSString *canonical =
        [self canonicalWorkspaceRoot:workspaceRoot];

    NSString *locationIdentifier =
        [self locationIdentifierForWorkspaceRoot:workspaceRoot];

    NSString *incarnationIdentifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:error];

    NSString *fingerprint =
        [self filesystemFingerprintForWorkspaceRoot:workspaceRoot
                                               error:error];

    if ([canonical length] == 0 ||
        [locationIdentifier length] == 0 ||
        [incarnationIdentifier length] == 0 ||
        [fingerprint length] == 0) {
        return NO;
    }

    NSString *manifestPath =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"identity.plist",NSFileTypeRegular,YES);
    if ([manifestPath length] == 0U) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                18,
                @"The workspace identity manifest path is not owned by this history.");
        }
        return NO;
    }

    NSDictionary *existing =
        (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath);
    {   /* G5C9 DH-10: a present-but-unreadable identity manifest is evidence (its provenance); it is never overwritten */
        struct stat manifestStat;
        if (![existing isKindOfClass:[NSDictionary class]] &&
            (lstat([manifestPath fileSystemRepresentation], &manifestStat) == 0 || errno != ENOENT)) {
            if (error != NULL)
                *error = PCWorkspaceIdentityError(3,
                    @"The workspace identity manifest exists but cannot be read; it was not overwritten.");
            return NO;
        }
    }

    NSMutableDictionary *manifest =
        [NSMutableDictionary dictionaryWithDictionary:
            (existing != nil
                ? existing
                : [NSDictionary dictionary])];

    /* Rev5 closure S5 (B7-005): when this incarnation's canonical root changes (relocation, adoption) the earlier root is kept with
     * the time it stopped being this workspace's.  Path-keyed stores outside the history (crash evidence, debugger, runtime and command
     * history) then still recognise records written there before that time, instead of losing them after a move. */
    {
        id priorRoot = [existing objectForKey:@"canonicalWorkspaceRoot"];
        if ([priorRoot isKindOfClass:[NSString class]] && [(NSString *)priorRoot length] > 0U &&
            ![(NSString *)priorRoot isEqualToString:canonical]) {
            id earlier = [existing objectForKey:@"previousWorkspaceRoots"];
            NSMutableArray *previous = [NSMutableArray arrayWithArray:
                ([earlier isKindOfClass:[NSArray class]] ? (NSArray *)earlier : [NSArray array])];
            [previous addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                priorRoot, @"canonicalWorkspaceRoot", [NSDate date], @"until", nil]];
            [manifest setObject:previous forKey:@"previousWorkspaceRoots"];
        }
    }

    [manifest setObject:canonical
                 forKey:@"canonicalWorkspaceRoot"];

    [manifest setObject:locationIdentifier
                 forKey:@"locationIdentifier"];

    [manifest setObject:incarnationIdentifier
                 forKey:@"incarnationIdentifier"];

    [manifest setObject:fingerprint
                 forKey:@"filesystemFingerprint"];

    if ([manifest objectForKey:@"createdAt"] == nil)
        [manifest setObject:[NSDate date] forKey:@"createdAt"];

    [manifest setObject:[NSDate date] forKey:@"lastOpenedAt"];

    if ([disposition length] > 0)
        [manifest setObject:disposition forKey:@"historyDisposition"];

    if ([adoptedFrom length] > 0)
        [manifest setObject:adoptedFrom forKey:@"adoptedFrom"];

    if (!PCDurableWriteObject(manifest, manifestPath)) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                3,
                @"Pantheon Code could not persist the workspace identity manifest.");
        }

        return NO;
    }

    if (PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"identity.plist",NSFileTypeRegular,NO) == nil) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                3,
                @"Pantheon Code could not prove ownership of the persisted workspace identity manifest.");
        }
        return NO;
    }

    return YES;
}

/*
 * F-ACQ-03.  A directory move preserves the workspace's incarnation but
 * changes its location-scoped history path. Only the workspace-open owner may
 * reconcile that change. Read-only lookups never discover or adopt histories.
 *
 * Exclusive Workspaces-level locking serialises relocation discovery with
 * other relocations. The Stage16 workspace lease lock fences active execution.
 * The history directory moves with one rename; the identity manifest is
 * published LAST, after path-bound task/build authority records have been
 * durably rebound. An interruption leaves a mismatching identity manifest,
 * which the same owner operation replays on the next open. Readers fail closed.
 */
static BOOL PCWorkspaceIdentityEntryPresent(NSString *path)
{
    struct stat st;
    if (lstat([path fileSystemRepresentation], &st) == 0) return YES;
    return errno != ENOENT;
}

static BOOL PCWorkspaceIdentitySyncDirectory(NSString *directory)
{
    const char *path = [directory fileSystemRepresentation];
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NO;
    struct stat st;
    BOOL valid = (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode));
    BOOL synced = (valid && fsync(fd) == 0);
    int closed = close(fd);
    return (synced && closed == 0);
}

static BOOL PCWorkspaceIdentityClaimRelocationLock(NSString *root, int *heldFD)
{
    NSDictionary *attributes = [[NSFileManager defaultManager]
        fileAttributesAtPath:root traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return NO;
    NSString *lock = [root stringByAppendingPathComponent:@".workspace-relocation.lock"];
    int fd = open([lock fileSystemRepresentation], O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return NO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return NO;
    }
    *heldFD = fd;
    return YES;
}

static BOOL PCWorkspaceIdentityLockUnoccupiedHistory(NSString *history, int *heldFD)
{
    *heldFD = -1;
    NSString *stage = PCWorkspaceIdentityOwnedDirectChild(
        history, @"Stage16", NSFileTypeDirectory, NO);
    if (stage == nil) {
        NSString *candidate = [history stringByAppendingPathComponent:@"Stage16"];
        if (PCWorkspaceIdentityEntryPresent(candidate)) return NO;
        return YES;
    }
    NSString *lock = PCWorkspaceIdentityOwnedDirectChild(
        stage, @"workspace.lock", NSFileTypeRegular, NO);
    if (lock == nil) {
        NSString *candidate = [stage stringByAppendingPathComponent:@"workspace.lock"];
        return !PCWorkspaceIdentityEntryPresent(candidate);
    }
    int fd = open([lock fileSystemRepresentation], O_RDWR | O_NOFOLLOW);
    if (fd < 0) return NO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return NO;
    }
    *heldFD = fd;
    return YES;
}

/* Rev5 closure S5 (B7-007): a dot-named directory entry (never a task, build or scenario record name). */
static BOOL PCWorkspaceIdentityIsHiddenEntryName(NSString *name)
{
    return ([name isKindOfClass:[NSString class]] && [name length] > 0U && [name characterAtIndex:0] == '.') ? YES : NO;
}

/* Rev5 closure S5 (B7-006): the contents of an incarnation directory created but never given its identity.plist: nothing, or only
 * hidden entries (the durable writer's ".identity.plist.pcdf.<pid>.<tid>" temporary, Finder metadata).  nil (unlistable) is not. */
static BOOL PCWorkspaceIdentityEntriesAreCreationResidue(NSArray *entries)
{
    NSUInteger i;
    if (entries == nil) return NO;
    for (i = 0U; i < [entries count]; i++)
        if (!PCWorkspaceIdentityIsHiddenEntryName([entries objectAtIndex:i])) return NO;
    return YES;
}

/* Validate every path-authoritative record before changing any. A partial
 * durable write can be repeated; the old and new exact paths are the only
 * admissible values. Never rewrite scientific evidence or historical claims. */
static BOOL PCWorkspaceIdentityRebindPathRecords(
    NSString *history, NSString *previous, NSString *current, BOOL publish)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray *changes = [NSMutableArray array];
    /* Rev5 closure S5 (B7-003): RuntimeScenarios records move with the incarnation and carry workspace_root too. */
    NSArray *collections = [NSArray arrayWithObjects:@"AgentTasks", @"Tasks", @"Builds", @"RuntimeScenarios", nil];
    NSEnumerator *collectionEnumerator = [collections objectEnumerator];
    NSString *collection = nil;
    while ((collection = [collectionEnumerator nextObject]) != nil) {
        NSString *root = PCWorkspaceIdentityOwnedDirectChild(
            history, collection, NSFileTypeDirectory, NO);
        if (root == nil) {
            if ([collection isEqualToString:@"RuntimeScenarios"]) continue;   /* B7-003: never a relocation blocker */
            if (PCWorkspaceIdentityEntryPresent([history stringByAppendingPathComponent:collection])) return NO;
            continue;
        }
        NSArray *names = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (names == nil) return NO;
        NSEnumerator *enumerator = [names objectEnumerator];
        NSString *name = nil;
        while ((name = [enumerator nextObject]) != nil) {
            /* .PantheonIdentityClaims is the reserved identifier-claim store
             * (Stage16/PCIdentity.c). It holds name reservations only and no
             * workspace-root bindings, so it is not a task or record to rebind. */
            if ([name isEqualToString:@".PantheonIdentityClaims"]) continue;
            /* Rev5 closure S5 (B7-007): no task, build or scenario record has a dot name; dot entries (an interrupted durable
             * write's ".<name>.pcdf.<pid>.<tid>" temporary, .DS_Store, AppleDouble "._x") carry no workspace binding and made
             * every relocation fail closed. */
            if (PCWorkspaceIdentityIsHiddenEntryName(name)) continue;
            NSString *record = nil;
            NSString *key = nil;
            if ([collection isEqualToString:@"AgentTasks"] ||
                [collection isEqualToString:@"Tasks"]) {
                if ([collection isEqualToString:@"AgentTasks"] &&
                    [name isEqualToString:@"latest.plist"]) continue;
                NSString *task = PCWorkspaceIdentityOwnedDirectChild(
                    root, name, NSFileTypeDirectory, NO);
                if (task == nil) return NO;
                record = PCWorkspaceIdentityOwnedDirectChild(
                    task, @"task.plist", NSFileTypeRegular, NO);
                key = @"workspaceRoot";
            } else {
                if (![[name pathExtension] isEqualToString:@"plist"]) continue;
                record = PCWorkspaceIdentityOwnedDirectChild(
                    root, name, NSFileTypeRegular, NO);
                key = @"workspace_root";
            }
            if ([collection isEqualToString:@"RuntimeScenarios"]) {
                /* Rev5 closure S5 (B7-003): a scenario record is rebound from the previous root; one the scenario store itself
                 * would not list (unreadable, misnamed, undated) or that names another root is left exactly as it is - it is
                 * not scientific authority, and it never blocks the relocation. */
                id scenario = (record != nil ? PCWorkspaceIdentityReadBoundPropertyList(record) : nil);
                id scenarioRoot = ([scenario isKindOfClass:[NSDictionary class]] ? [scenario objectForKey:@"workspace_root"] : nil);
                if ([scenario isKindOfClass:[NSDictionary class]] &&
                    [[scenario objectForKey:@"scenario_identifier"] isKindOfClass:[NSString class]] &&
                    [[[scenario objectForKey:@"scenario_identifier"] stringByAppendingPathExtension:@"plist"] isEqualToString:name] &&
                    [[scenario objectForKey:@"created_at"] isKindOfClass:[NSDate class]] &&
                    [scenarioRoot isKindOfClass:[NSString class]] && [(NSString *)scenarioRoot isEqualToString:previous]) {
                    NSMutableDictionary *revised = [NSMutableDictionary dictionaryWithDictionary:scenario];
                    [revised setObject:current forKey:key];
                    [changes addObject:[NSDictionary dictionaryWithObjectsAndKeys:record, @"path", revised, @"record", nil]];
                }
                continue;
            }
            if (record == nil) return NO;
            id object = PCWorkspaceIdentityReadBoundPropertyList(record);
            if (![object isKindOfClass:[NSDictionary class]]) return NO;
            id value = [(NSDictionary *)object objectForKey:key];
            if (![value isKindOfClass:[NSString class]]) return NO;
            if (![(NSString *)value isEqualToString:previous] &&
                ![(NSString *)value isEqualToString:current]) {
                BOOL knownEarlier = NO;
                if ([collection isEqualToString:@"Builds"]) {
                    NSString *identityPath=PCWorkspaceIdentityOwnedDirectChild(history,@"identity.plist",NSFileTypeRegular,NO);
                    NSDictionary *identity=(identityPath!=nil ? PCWorkspaceIdentityReadBoundPropertyList(identityPath) : nil);
                    id predecessors=([identity isKindOfClass:[NSDictionary class]] ? [identity objectForKey:@"previousWorkspaceRoots"] : nil);
                    if (![predecessors isKindOfClass:[NSArray class]]) return NO;
                    for (id predecessor in predecessors) {
                        id root=([predecessor isKindOfClass:[NSDictionary class]] ? [predecessor objectForKey:@"canonicalWorkspaceRoot"] : nil);
                        if (![root isKindOfClass:[NSString class]] || ![root isAbsolutePath] ||
                            ![[predecessor objectForKey:@"until"] isKindOfClass:[NSDate class]]) return NO;
                        if ([root isEqualToString:value]) knownEarlier=YES;
                    }
                }
                if (!knownEarlier) return NO;
            }
            if ([collection isEqualToString:@"AgentTasks"] &&
                !PCWorkspaceIdentityTaskManifestHasAuthority(object, name, (NSString *)value)) return NO;
            /* The Change Ledger task manifest's canonical identity is its
             * taskIdentifier and workspaceRoot. workspaceIdentifier belongs to
             * workspace.plist, not Tasks/<id>/task.plist. Requiring it here
             * rejected correctly retained tasks after a directory move. */
            if ([collection isEqualToString:@"Tasks"] &&
                ![[object objectForKey:@"taskIdentifier"] isEqualToString:name]) return NO;
            if ([collection isEqualToString:@"Builds"] &&
                (![[object objectForKey:@"recorded_at"] isKindOfClass:[NSDate class]] ||
                 ![[object objectForKey:@"build_identifier"] isKindOfClass:[NSString class]] ||
                 ![[name stringByDeletingPathExtension] isEqualToString:
                       [object objectForKey:@"build_identifier"]])) return NO;
            if (!([collection isEqualToString:@"Builds"]) && [(NSString *)value isEqualToString:previous]) {
                NSMutableDictionary *revised = [NSMutableDictionary dictionaryWithDictionary:object];
                [revised setObject:current forKey:key];
                [changes addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    record, @"path", revised, @"record", nil]];
            }
        }
    }
    /* The Change Ledger retains its workspace authority in workspace.plist
     * as well as Tasks/<TASK>/task.plist. Rebind both before publication. */
    NSString *workspaceManifest = PCWorkspaceIdentityOwnedDirectChild(
        history, @"workspace.plist", NSFileTypeRegular, NO);
    if (workspaceManifest == nil) {
        if (PCWorkspaceIdentityEntryPresent([history stringByAppendingPathComponent:@"workspace.plist"])) return NO;
    } else {
        id object = PCWorkspaceIdentityReadBoundPropertyList(workspaceManifest);
        if (![object isKindOfClass:[NSDictionary class]]) return NO;
        id value = [object objectForKey:@"workspaceRoot"];
        if (![value isKindOfClass:[NSString class]] ||
            (![(NSString *)value isEqualToString:previous] &&
             ![(NSString *)value isEqualToString:current])) return NO;
        if ([(NSString *)value isEqualToString:previous]) {
            NSMutableDictionary *revised = [NSMutableDictionary dictionaryWithDictionary:object];
            [revised setObject:current forKey:@"workspaceRoot"];
            [changes addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                workspaceManifest, @"path", revised, @"record", nil]];
        }
    }
    /* Validation must be possible without writing or creating a location.
     * Invoke it before the directory rename; a rejected history leaves no
     * empty destination and no migrated or rewritten owner records. */
    if (!publish) return YES;
    NSEnumerator *changesEnumerator = [changes objectEnumerator];
    NSDictionary *change = nil;
    while ((change = [changesEnumerator nextObject]) != nil) {
        if (!PCDurableWriteObject([change objectForKey:@"record"],
                                  [change objectForKey:@"path"])) return NO;
    }
    return YES;
}

+ (BOOL)reconcileRelocatedHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                                            error:(NSError **)error
{
    NSString *incarnation = [self incarnationIdentifierForWorkspaceRoot:workspaceRoot error:error];
    NSString *location = [self locationIdentifierForWorkspaceRoot:workspaceRoot];
    NSString *canonical = [self canonicalWorkspaceRoot:workspaceRoot];
    NSString *workspaces = [self applicationSupportWorkspacesRoot];
    if ([incarnation length] == 0U || [location length] == 0U ||
        [canonical length] == 0U) return NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm createDirectoryAtPath:workspaces withIntermediateDirectories:YES
                       attributes:nil error:error]) return NO;
    int globalFD = -1, ownerFD = -1;
    if (!PCWorkspaceIdentityClaimRelocationLock(workspaces, &globalFD)) {
        if (error != NULL) *error = PCWorkspaceIdentityError(19,
            @"Workspace relocation authority is unavailable; the history was not adopted.");
        return NO;
    }
    BOOL ok = NO;
    NSString *destinationParent = [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    NSString *destination = [destinationParent stringByAppendingPathComponent:incarnation];
    NSMutableArray *matches = [NSMutableArray array];
    NSArray *locations = [fm contentsOfDirectoryAtPath:workspaces error:NULL];
    if (locations == nil) goto finish; /* unreadable inventory is never an empty inventory */
    NSEnumerator *enumerator = [locations objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil) {
        if (![name isKindOfClass:[NSString class]] || [name length] != 24U ||
            [name rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:
                @"0123456789abcdef"] invertedSet]].location != NSNotFound) continue;
        NSString *locationRoot = PCWorkspaceIdentityOwnedDirectChild(
            workspaces, name, NSFileTypeDirectory, NO);
        if (locationRoot == nil) goto finish;
        NSString *incarnations = PCWorkspaceIdentityOwnedDirectChild(
            locationRoot, @"Incarnations", NSFileTypeDirectory, NO);
        if (incarnations == nil) {
            if (PCWorkspaceIdentityEntryPresent([locationRoot stringByAppendingPathComponent:@"Incarnations"])) goto finish;
            continue;
        }
        NSString *candidate = PCWorkspaceIdentityOwnedDirectChild(
            incarnations, incarnation, NSFileTypeDirectory, NO);
        if (candidate == nil) {
            if (PCWorkspaceIdentityEntryPresent([incarnations stringByAppendingPathComponent:incarnation])) goto finish;
            continue;
        }
        NSString *manifestPath = PCWorkspaceIdentityOwnedDirectChild(
            candidate, @"identity.plist", NSFileTypeRegular, NO);
        /* Rev5 closure S5 (B7-006): a crash after an incarnation directory was created and before its identity.plist was written
         * leaves a directory with no manifest and nothing else (at most the writer's dot temporary).  It holds no history, so it
         * is neither a match nor a competing authority; failing closed on it made every later open fail with code 20.  A
         * directory with any other content and no readable manifest still fails closed. */
        if ([manifestPath length] == 0U &&
            !PCWorkspaceIdentityEntryPresent([candidate stringByAppendingPathComponent:@"identity.plist"]) &&
            PCWorkspaceIdentityEntriesAreCreationResidue([fm contentsOfDirectoryAtPath:candidate error:NULL]))
            continue;
        NSDictionary *manifest = (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath);
        if (![manifest isKindOfClass:[NSDictionary class]] ||
            ![[manifest objectForKey:@"incarnationIdentifier"] isEqualToString:incarnation]) goto finish;
        NSString *storedLocation = [manifest objectForKey:@"locationIdentifier"];
        NSString *storedPath = [manifest objectForKey:@"canonicalWorkspaceRoot"];
        if (![storedLocation isKindOfClass:[NSString class]] ||
            ![storedPath isKindOfClass:[NSString class]] ||
            ![storedPath isAbsolutePath] || [storedPath length] == 0U) goto finish;
        /* A destination identity manifest from a crash after rename is
         * allowed to retain the previous location, not an arbitrary third one. */
        if (![[self locationIdentifierForWorkspaceRoot:storedPath] isEqualToString:storedLocation]) goto finish;
        if (![name isEqualToString:location] && ![storedLocation isEqualToString:name]) goto finish;
        [matches addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            candidate, @"path", manifest, @"manifest", name, @"location", nil]];
    }
    if ([matches count] > 1U) goto finish; /* identity collision or competing authority */
    if ([matches count] == 0U) { ok = YES; goto finish; } /* first open */
    NSDictionary *match = [matches objectAtIndex:0];
    NSString *source = [match objectForKey:@"path"];
    NSDictionary *manifest = [match objectForKey:@"manifest"];
    NSString *previous = [manifest objectForKey:@"canonicalWorkspaceRoot"];
    NSString *sourceParent = nil;
    if (![source isEqualToString:destination] && PCWorkspaceIdentityEntryPresent(destination)) goto finish;
    if ([previous isEqualToString:canonical] && [source isEqualToString:destination] &&
        [[manifest objectForKey:@"locationIdentifier"] isEqualToString:location]) {
        ok = YES; goto finish;
    }
    if (!PCWorkspaceIdentityLockUnoccupiedHistory(source, &ownerFD)) goto finish;
    if ([source isEqualToString:destination]) {
        NSString *oldLocation=PCWorkspaceIdentityOwnedDirectChild(workspaces,[manifest objectForKey:@"locationIdentifier"],NSFileTypeDirectory,NO);
        sourceParent=PCWorkspaceIdentityOwnedDirectChild(oldLocation,@"Incarnations",NSFileTypeDirectory,NO);
        if (sourceParent==nil) goto finish;
    } else sourceParent=[source stringByDeletingLastPathComponent];
    /* Check the exact canonical Change Ledger and Agent records before creating
     * a second location or moving the sole retained incarnation. */
    if (!PCWorkspaceIdentityRebindPathRecords(source, previous, canonical, NO)) goto finish;
    if (![source isEqualToString:destination]) {
        /* A symbolic-link workspace root must not relocate history into a
         * second location: a relocation resumes only at the canonical path.
         * Refused before any write. */
        {
            struct stat leafStat;
            if (lstat([workspaceRoot fileSystemRepresentation], &leafStat) == 0 &&
                S_ISLNK(leafStat.st_mode)) {
                if (error != NULL)
                    *error = PCWorkspaceIdentityError(21,
                        @"The workspace root is a symbolic link to a relocated history; resume at the canonical path. No history was created.");
                goto finish;
            }
        }
        if (![fm createDirectoryAtPath:destinationParent
             withIntermediateDirectories:YES attributes:nil error:error]) goto finish;
        NSString *ownedLocation = PCWorkspaceIdentityOwnedDirectChild(
            workspaces, location, NSFileTypeDirectory, NO);
        NSString *ownedParent = PCWorkspaceIdentityOwnedDirectChild(
            ownedLocation, @"Incarnations", NSFileTypeDirectory, NO);
        if ([ownedParent length] == 0U || ![ownedParent isEqualToString:
            PCWorkspaceIdentityCanonicalOwnedPath(destinationParent)]) goto finish;
        /* A single same-filesystem directory rename preserves exactly one
         * published lineage tree. No staged copy may expose a second owner. */
        PC_FAULT_POINT("F03.RELOCATE.BEFORE_RENAME");   /* Debug-only interruption point; no-op in Release */
        if (rename([source fileSystemRepresentation], [destination fileSystemRepresentation]) != 0) goto finish;
        PC_FAULT_POINT("F03.RELOCATE.AFTER_RENAME");    /* Debug-only interruption point; no-op in Release */
        if (PCWorkspaceIdentityOwnedDirectChild(destinationParent, incarnation,
                NSFileTypeDirectory, NO) == nil) goto finish;
    }
    if (!PCWorkspaceIdentitySyncDirectory(sourceParent) || !PCWorkspaceIdentitySyncDirectory(destinationParent)) goto finish;
    if (!PCWorkspaceIdentityRebindPathRecords(destination, previous, canonical, YES)) goto finish;
    if (![self writeIdentityManifestAtRoot:destination workspaceRoot:workspaceRoot
                               disposition:nil adoptedFrom:nil error:error]) goto finish;
    /* Preserve the old parent until the manifest commits, so an interrupted
     * relocation can confirm both sides of its rename on retry. */
    {
        NSString *oldLocation=[sourceParent stringByDeletingLastPathComponent];
        if ([[fm contentsOfDirectoryAtPath:sourceParent error:NULL] count]==0U) (void)rmdir([sourceParent fileSystemRepresentation]);
        if ([[oldLocation stringByDeletingLastPathComponent] isEqualToString:workspaces] &&
            [[fm contentsOfDirectoryAtPath:oldLocation error:NULL] count]==0U) (void)rmdir([oldLocation fileSystemRepresentation]);
    }
    ok = YES;
finish:
    if (ownerFD >= 0) { (void)flock(ownerFD, LOCK_UN); close(ownerFD); }
    (void)flock(globalFD, LOCK_UN);
    close(globalFD);
    if (!ok && error != NULL && *error == nil) {
        *error = PCWorkspaceIdentityError(20,
            @"Retained workspace history is ambiguous, locked, malformed or incompletely relocated; no replacement history was created.");
    }
    return ok;
}

/* G5C16 B2 (owner decision 9 Oct, third set): READ-ONLY workspace identity resolution.  This is the resolver every read / model-scope
 * caller uses.  It performs the same identity checks the creating path always performed, in the same order and with the same typed
 * errors, and it WRITES NOTHING: no directory is created, identity.plist is never opened for writing and lastOpenedAt is not touched.
 *   1. the live incarnation identifier is derived (same errors as before);
 *   2. the incarnation root must already exist and pass the nofollow / type / containment fence (existing codes 14-17; before B2 a
 *      missing root was created here);
 *   3. identity.plist must already exist as an owned regular direct child (code 18) and must read as a dictionary (code 3); before B2
 *      a missing manifest was written here, an unreadable one already failed closed with code 3 and was never overwritten.
 *   4. its stored incarnationIdentifier and locationIdentifier must be strings equal to the live ones (code 17, never repaired).
 * Creation and refresh belong to the host entries only: +refreshHistoryRootForWorkspaceRoot:error: and the history-resolution entries. */
/* Rev5 closure S5 (B7-005): read-only - the earlier canonical roots recorded in this workspace's identity manifest (empty when none,
 * or when the history cannot be resolved). */
+ (NSArray *)previousWorkspaceRootsForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *historyRoot=[self historyRootForWorkspaceRoot:workspaceRoot error:NULL];
    NSString *manifestPath=([historyRoot length]>0U ? PCWorkspaceIdentityOwnedDirectChild(historyRoot,@"identity.plist",NSFileTypeRegular,NO) : nil);
    NSDictionary *manifest=([manifestPath length]>0U ? (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath) : nil);
    id previous=([manifest isKindOfClass:[NSDictionary class]] ? [manifest objectForKey:@"previousWorkspaceRoots"] : nil);
    return ([previous isKindOfClass:[NSArray class]] ? previous : [NSArray array]);
}

+ (NSArray *)previousWorkspaceRootsForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    if (failure!=NULL) *failure=nil;
    NSError *historyError=nil;
    NSString *historyRoot=[self historyRootForWorkspaceRoot:workspaceRoot error:&historyError];
    NSString *manifestPath=([historyRoot length]>0U ? PCWorkspaceIdentityOwnedDirectChild(historyRoot,@"identity.plist",NSFileTypeRegular,NO) : nil);
    NSDictionary *manifest=([manifestPath length]>0U ? (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath) : nil);
    if (![manifest isKindOfClass:[NSDictionary class]]) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"workspace predecessor identity unavailable at %@ (%@)",(manifestPath ?: historyRoot ?: workspaceRoot),([historyError localizedDescription] ?: @"identity read or binding failed")]; return nil; }
    id previous=[manifest objectForKey:@"previousWorkspaceRoots"];
    if (previous==nil) return [NSArray array];
    if (![previous isKindOfClass:[NSArray class]]) { if (failure!=NULL) *failure=@"workspace predecessor identity malformed"; return nil; }
    for (id entry in previous) {
        id root=[entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"canonicalWorkspaceRoot"] : nil;
        if (![root isKindOfClass:[NSString class]] || ![root isAbsolutePath] || ![[entry objectForKey:@"until"] isKindOfClass:[NSDate class]]) {
            if (failure!=NULL) *failure=@"workspace predecessor identity malformed"; return nil;
        }
    }
    return previous;
}

+ (NSString *)historyRootForWorkspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error
{
    NSString *identifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:error];
    if ([identifier length] == 0U)
        return nil;

    NSString *historyRoot =
        [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                         historyIdentifier:identifier
                                                      error:error];
    if ([historyRoot length] == 0U)
        return nil;

    NSString *manifestPath =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"identity.plist",NSFileTypeRegular,NO);
    if ([manifestPath length] == 0U) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                18,
                @"The workspace identity manifest path is not owned by this history.");
        }
        return nil;
    }

    id stored = (id)PCWorkspaceIdentityReadBoundPropertyList(manifestPath);
    if (![stored isKindOfClass:[NSDictionary class]]) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(3,
                @"The workspace identity manifest exists but cannot be read; it was not overwritten.");
        return nil;
    }

    /* G5C16 B2 identity agreement (owner decision 9 Oct, fourth set, item 3): the stored incarnation and location identity must be
     * present, well formed and equal to the live workspace's.  A missing, malformed or conflicting field fails closed with the existing
     * code 17 ("does not match its identifier") and is NEVER repaired here: only the host-owned entries (refresh, adopt, relocation)
     * rewrite identity.plist.  filesystemFingerprint and canonicalWorkspaceRoot are deliberately not compared: the fingerprint carries
     * the volume's device number, which a remount legitimately changes, and the canonical path is already bound by locationIdentifier. */
    {
        NSString *liveLocation =
            [self locationIdentifierForWorkspaceRoot:workspaceRoot];
        id storedIncarnation = [(NSDictionary *)stored objectForKey:@"incarnationIdentifier"];
        id storedLocation = [(NSDictionary *)stored objectForKey:@"locationIdentifier"];

        if ([liveLocation length] == 0U ||
            ![storedIncarnation isKindOfClass:[NSString class]] ||
            ![storedLocation isKindOfClass:[NSString class]] ||
            ![(NSString *)storedIncarnation isEqualToString:identifier] ||
            ![(NSString *)storedLocation isEqualToString:liveLocation]) {
            if (error != NULL)
                *error = PCWorkspaceIdentityError(17,
                    @"The retained history entry does not match its identifier: its identity manifest is missing, malformed or disagrees with the live workspace incarnation or location. It was not repaired.");
            return nil;
        }
    }

    return historyRoot;
}

/* HOST-OWNED creation / refresh of the workspace identity (G5C16 B2).  Callers: workspace open (PCMainWindowController
 * openWorkspaceRootPath:), +resolveHistoryForWorkspaceRoot:usePreviousHistory:error: and the qualification harnesses that stand in for
 * the host open.  Creates the incarnation root when absent, recomputes the identity fields and sets lastOpenedAt.  A failed
 * persistence returns nil with the error. */
+ (NSString *)refreshHistoryRootForWorkspaceRoot:(NSString *)workspaceRoot
                                         error:(NSError **)error
{
    if (![self reconcileRelocatedHistoryForWorkspaceRoot:workspaceRoot error:error]) return nil;
    NSString *historyRoot =
        [self currentIncarnationRootWithoutCreating:workspaceRoot
                                               error:error];

    if ([historyRoot length] == 0)
        return nil;

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:historyRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return nil;
    }

    NSString *identifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:error];
    historyRoot =
        [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                         historyIdentifier:identifier
                                                      error:error];
    if ([historyRoot length] == 0U)
        return nil;

    if (![self writeIdentityManifestAtRoot:historyRoot
                             workspaceRoot:workspaceRoot
                               disposition:nil
                               adoptedFrom:nil
                                     error:error]) {
        return nil;
    }

    return historyRoot;
}

+ (NSString *)ownedHistoryDirectoryForWorkspaceRoot:(NSString *)workspaceRoot
                                          childName:(NSString *)childName
                                     createIfMissing:(BOOL)createIfMissing
                                              error:(NSError **)error
{
    NSString *historyRoot =
        [self historyRootForWorkspaceRoot:workspaceRoot error:error];
    if ([historyRoot length] == 0U)
        return nil;

    NSString *existing =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,
            childName,
            NSFileTypeDirectory,
            NO);
    if ([existing length] > 0U)
        return existing;
    if (!createIfMissing)
        return nil;

    NSString *candidate =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,
            childName,
            NSFileTypeDirectory,
            YES);
    if ([candidate length] == 0U) {
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                4,
                @"Retained-history directory is not an owned direct child.");
        }
        return nil;
    }

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:candidate
                       attributes:nil]) {
        existing = PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,
            childName,
            NSFileTypeDirectory,
            NO);
        if ([existing length] > 0U)
            return existing;
        if (error != NULL) {
            *error = PCWorkspaceIdentityError(
                4,
                @"Pantheon Code could not create an owned retained-history directory.");
        }
        return nil;
    }

    existing = PCWorkspaceIdentityOwnedDirectChild(
        historyRoot,
        childName,
        NSFileTypeDirectory,
        NO);
    if ([existing length] == 0U && error != NULL) {
        *error = PCWorkspaceIdentityError(
            4,
            @"Pantheon Code could not prove ownership of the retained-history directory after creation.");
    }
    return existing;
}

+ (NSString *)ownedHistoryFilePathForWorkspaceRoot:(NSString *)workspaceRoot
                                         childName:(NSString *)childName
                                      allowMissing:(BOOL)allowMissing
                                             error:(NSError **)error
{
    NSString *historyRoot =
        [self historyRootForWorkspaceRoot:workspaceRoot error:error];
    if ([historyRoot length] == 0U)
        return nil;

    NSString *path =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,
            childName,
            NSFileTypeRegular,
            allowMissing);
    if ([path length] == 0U && error != NULL) {
        *error = PCWorkspaceIdentityError(
            5,
            @"Retained-history file is not an owned regular direct child.");
    }
    return path;
}

+ (NSArray *)historyPayloadNames
{
    return [NSArray arrayWithObjects:
        @"AgentTasks",
        @"Tasks",
        @"Builds",
        @"BuildLogs",
        @"workspace.plist",
        nil];
}



+ (NSString *)mostRecentPreviousIncarnationRootForWorkspaceRoot:
    (NSString *)workspaceRoot
{
    NSString *incarnationsRoot =
        [self incarnationsRootForWorkspaceRoot:workspaceRoot];

    NSString *currentIdentifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:NULL];

    NSArray *names =
        [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:incarnationsRoot
                                error:NULL];

    NSMutableArray *candidates =
        [NSMutableArray array];

    NSEnumerator *enumerator =
        [names objectEnumerator];

    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (!PCWorkspaceIdentitySafeHistoryIdentifier(name) ||
            [name isEqualToString:currentIdentifier]) {
            continue;
        }

        NSString *root =
            [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                             historyIdentifier:name
                                                          error:NULL];
        if ([root length] == 0U)
            continue;

        NSString *identityPath =
            PCWorkspaceIdentityOwnedDirectChild(
                root,@"identity.plist",NSFileTypeRegular,NO);
        NSDictionary *manifest =
            ([identityPath length] > 0U
                ? (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(identityPath)
                : nil);

        id dateValue = [manifest objectForKey:@"lastOpenedAt"];
        NSDate *date =
            ([dateValue isKindOfClass:[NSDate class]] ? dateValue : nil);

        if (date == nil) {
            dateValue = [manifest objectForKey:@"createdAt"];
            if ([dateValue isKindOfClass:[NSDate class]])
                date = dateValue;
        }

        if (date == nil) {
            NSDictionary *attributes =
                [[NSFileManager defaultManager]
                    attributesOfItemAtPath:root
                                     error:NULL];

            date =
                [attributes objectForKey:NSFileModificationDate];
        }

        [candidates addObject:
            [NSDictionary dictionaryWithObjectsAndKeys:
                root, @"root",
                (date != nil ? date : [NSDate distantPast]), @"date",
                nil]];
    }

    [candidates sortUsingFunction:
        PCWorkspaceIdentityCompareIncarnations
                        context:NULL];

    if ([candidates count] == 0)
        return nil;

    return [[candidates objectAtIndex:0]
        objectForKey:@"root"];
}



+ (NSArray *)binaryLabInvestigationIdentifiersInTask:(NSDictionary *)task
{
    if (![task isKindOfClass:[NSDictionary class]])
        return [NSArray array];

    NSMutableArray *identifiers = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];

    NSDictionary *proofs = [task objectForKey:@"hostBindings"];
    if ([proofs isKindOfClass:[NSDictionary class]]) {
        NSArray *proofKeys = [NSArray arrayWithObjects:
            @"__fresh_investigation_begin",
            @"__fresh_investigation_status",
            nil];
        NSEnumerator *proofKeyEnumerator = [proofKeys objectEnumerator];
        NSString *proofKey = nil;
        while ((proofKey = [proofKeyEnumerator nextObject]) != nil) {
            id proof = [proofs objectForKey:proofKey];
            if (![proof isKindOfClass:[NSDictionary class]])
                continue;
            id identifier = [proof objectForKey:@"investigationIdentifier"];
            if (![identifier isKindOfClass:[NSString class]] ||
                [identifier length] == 0U ||
                [seen containsObject:identifier]) {
                continue;
            }
            [seen addObject:identifier];
            [identifiers addObject:identifier];
        }
    }

    id toolHistory = [task objectForKey:@"toolHistory"];
    if ([toolHistory isKindOfClass:[NSArray class]]) {
        NSEnumerator *toolEnumerator = [toolHistory objectEnumerator];
        id toolRecord = nil;
        while ((toolRecord = [toolEnumerator nextObject]) != nil) {
            if (![toolRecord isKindOfClass:[NSDictionary class]])
                continue;
            id resultIdentity = [toolRecord objectForKey:@"result_identity"];
            if (![resultIdentity isKindOfClass:[NSDictionary class]])
                continue;
            id identifier = [resultIdentity objectForKey:@"investigationIdentifier"];
            if (![identifier isKindOfClass:[NSString class]] ||
                [identifier length] == 0U ||
                [seen containsObject:identifier]) {
                continue;
            }
            [seen addObject:identifier];
            [identifiers addObject:identifier];
        }
    }

    return identifiers;
}

+ (NSArray *)binaryLabInvestigationIdentifiersAtHistoryRoot:(NSString *)historyRoot
                                              workspaceRoot:(NSString *)workspaceRoot
{
    if (![historyRoot isKindOfClass:[NSString class]] || [historyRoot length] == 0U)
        return [NSArray array];

    NSString *agentTasksRoot =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"AgentTasks",NSFileTypeDirectory,NO);
    if ([agentTasksRoot length] == 0U)
        return [NSArray array];

    NSArray *names = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:agentTasksRoot
                            error:NULL];
    if (![names isKindOfClass:[NSArray class]])
        return [NSArray array];

    NSMutableArray *identifiers = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *nameEnumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [nameEnumerator nextObject]) != nil) {
        if (!PCWorkspaceIdentitySafeHistoryIdentifier(name) ||
            [name isEqualToString:@"latest.plist"]) {
            continue;
        }

        NSString *taskDirectory =
            PCWorkspaceIdentityOwnedDirectChild(
                agentTasksRoot,name,NSFileTypeDirectory,NO);
        NSString *taskPath =
            PCWorkspaceIdentityOwnedDirectChild(
                taskDirectory,@"task.plist",NSFileTypeRegular,NO);
        if ([taskPath length] == 0U)
            continue;

        NSDictionary *task = (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(taskPath);
        if (!PCWorkspaceIdentityTaskManifestHasAuthority(task,name,workspaceRoot))
            continue;

        NSArray *taskIdentifiers = [self binaryLabInvestigationIdentifiersInTask:task];
        NSEnumerator *identifierEnumerator = [taskIdentifiers objectEnumerator];
        NSString *identifier = nil;
        while ((identifier = [identifierEnumerator nextObject]) != nil) {
            if ([seen containsObject:identifier])
                continue;
            [seen addObject:identifier];
            [identifiers addObject:identifier];
        }
    }

    [identifiers sortUsingSelector:@selector(compare:)];
    return identifiers;
}

+ (NSArray *)taskIdentifiersAtHistoryRoot:(NSString *)historyRoot
                            workspaceRoot:(NSString *)workspaceRoot
{
    if (![historyRoot isKindOfClass:[NSString class]] || [historyRoot length] == 0U)
        return [NSArray array];

    NSString *agentTasksRoot =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"AgentTasks",NSFileTypeDirectory,NO);
    if ([agentTasksRoot length] == 0U)
        return [NSArray array];

    NSArray *names = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:agentTasksRoot
                            error:NULL];
    if (![names isKindOfClass:[NSArray class]])
        return [NSArray array];

    NSMutableArray *identifiers = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *nameEnumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [nameEnumerator nextObject]) != nil) {
        if (!PCWorkspaceIdentitySafeHistoryIdentifier(name) ||
            [name isEqualToString:@"latest.plist"]) {
            continue;
        }

        NSString *taskDirectory =
            PCWorkspaceIdentityOwnedDirectChild(
                agentTasksRoot,name,NSFileTypeDirectory,NO);
        NSString *taskPath =
            PCWorkspaceIdentityOwnedDirectChild(
                taskDirectory,@"task.plist",NSFileTypeRegular,NO);
        if ([taskPath length] == 0U)
            continue;

        NSDictionary *task = (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(taskPath);
        if (!PCWorkspaceIdentityTaskManifestHasAuthority(task,name,workspaceRoot))
            continue;

        NSString *taskIdentifier = [task objectForKey:@"taskIdentifier"];
        if ([seen containsObject:taskIdentifier])
            continue;
        [seen addObject:taskIdentifier];
        [identifiers addObject:taskIdentifier];
    }

    [identifiers sortUsingSelector:@selector(compare:)];
    return identifiers;
}


+ (NSDate *)mostRecentTaskActivityAtHistoryRoot:(NSString *)historyRoot
                                      latestTask:(NSDictionary **)latestTask
                                       taskCount:(NSUInteger *)taskCount
{
    if (latestTask != NULL)
        *latestTask = nil;

    if (taskCount != NULL)
        *taskCount = 0U;

    if ([historyRoot length] == 0)
        return nil;

    NSString *agentTasksRoot =
        PCWorkspaceIdentityOwnedDirectChild(
            historyRoot,@"AgentTasks",NSFileTypeDirectory,NO);
    if ([agentTasksRoot length] == 0U)
        return nil;

    NSArray *names =
        [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:agentTasksRoot
                                error:NULL];

    NSDate *mostRecentDate = nil;
    NSDictionary *mostRecentTask = nil;
    NSUInteger count = 0U;

    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (!PCWorkspaceIdentitySafeHistoryIdentifier(name) ||
            [name isEqualToString:@"latest.plist"]) {
            continue;
        }

        NSString *taskDirectory =
            PCWorkspaceIdentityOwnedDirectChild(
                agentTasksRoot,name,NSFileTypeDirectory,NO);
        NSString *manifestPath =
            PCWorkspaceIdentityOwnedDirectChild(
                taskDirectory,@"task.plist",NSFileTypeRegular,NO);
        if ([manifestPath length] == 0U)
            continue;

        NSDictionary *task =
            (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath);

        if (![task isKindOfClass:[NSDictionary class]])
            continue;

        count++;

        id dateValue = [task objectForKey:@"finishedAt"];
        NSDate *date =
            ([dateValue isKindOfClass:[NSDate class]] ? dateValue : nil);
        if (date == nil) {
            dateValue = [task objectForKey:@"startedAt"];
            if ([dateValue isKindOfClass:[NSDate class]])
                date = dateValue;
        }

        if (date == nil) {
            NSDictionary *attributes =
                [[NSFileManager defaultManager]
                    attributesOfItemAtPath:manifestPath
                                     error:NULL];
            id modificationDate =
                [attributes objectForKey:NSFileModificationDate];
            if ([modificationDate isKindOfClass:[NSDate class]])
                date = modificationDate;
        }

        if (date != nil &&
            (mostRecentDate == nil ||
             [date compare:mostRecentDate] == NSOrderedDescending)) {
            mostRecentDate = date;
            mostRecentTask = task;
        }
    }

    if (taskCount != NULL)
        *taskCount = count;

    if (latestTask != NULL)
        *latestTask = mostRecentTask;

    return mostRecentDate;
}

+ (NSArray *)retainedHistoryChoicesForWorkspaceRoot:(NSString *)workspaceRoot
                                                error:(NSError **)error
{
    NSString *incarnationsRoot =
        [self incarnationsRootForWorkspaceRoot:workspaceRoot];

    NSString *currentIdentifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot
                                               error:error];

    if ([incarnationsRoot length] == 0 ||
        [currentIdentifier length] == 0) {
        return [NSArray array];
    }

    BOOL incarnationsIsDirectory = NO;
    if (![[NSFileManager defaultManager]
            fileExistsAtPath:incarnationsRoot
                 isDirectory:&incarnationsIsDirectory]) {
        /* First open: no retained history exists yet. */
        return [NSArray array];
    }
    if (!incarnationsIsDirectory) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(10, @"The retained workspace-history location is not a directory.");
        return [NSArray array];
    }

    NSArray *names =
        [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:incarnationsRoot
                                error:error];

    if (names == nil)
        return [NSArray array];

    NSMutableArray *choices = [NSMutableArray array];
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (!PCWorkspaceIdentitySafeHistoryIdentifier(name))
            continue;

        NSString *root =
            [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                             historyIdentifier:name
                                                          error:NULL];
        if ([root length] == 0U)
            continue;

        NSString *identityPath =
            PCWorkspaceIdentityOwnedDirectChild(
                root,@"identity.plist",NSFileTypeRegular,NO);
        NSDictionary *identity =
            ([identityPath length] > 0U
                ? (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(identityPath)
                : nil);

        NSDictionary *latestTask = nil;
        NSUInteger taskCount = 0U;
        NSDate *activityDate =
            [self mostRecentTaskActivityAtHistoryRoot:root
                                           latestTask:&latestTask
                                            taskCount:&taskCount];

        if (activityDate == nil) {
            id createdAt = [identity objectForKey:@"createdAt"];
            if ([createdAt isKindOfClass:[NSDate class]])
                activityDate = createdAt;
        }

        if (activityDate == nil) {
            NSDictionary *attributes =
                [[NSFileManager defaultManager]
                    attributesOfItemAtPath:root
                                     error:NULL];
            activityDate = [attributes objectForKey:NSFileModificationDate];
        }

        NSMutableDictionary *choice =
            [NSMutableDictionary dictionaryWithObjectsAndKeys:
                name, @"historyIdentifier",
                root, @"historyRoot",
                (activityDate != nil ? activityDate : [NSDate distantPast]), @"date",
                (activityDate != nil ? activityDate : [NSDate distantPast]), @"activityDate",
                [NSNumber numberWithUnsignedInt:(unsigned int)taskCount], @"taskCount",
                [NSNumber numberWithBool:[name isEqualToString:currentIdentifier]], @"isCurrent",
                nil];

        if ([latestTask isKindOfClass:[NSDictionary class]]) {
            NSString *prompt = [latestTask objectForKey:@"prompt"];
            NSString *state = [latestTask objectForKey:@"state"];
            NSString *taskIdentifier = [latestTask objectForKey:@"taskIdentifier"];

            if ([prompt isKindOfClass:[NSString class]] && [prompt length] > 0)
                [choice setObject:prompt forKey:@"latestTaskPrompt"];
            /* Rev5 closure S5 (W1-29-008): the chooser shows the lineage's own recorded state (the Tasks pane rule), never the
             * task.plist mirror written at journal-persist time. */
            {
                NSString *lineage = [latestTask objectForKey:@"lineageIdentifier"];
                (void)state;
                [choice setObject:PCWorkspaceLineageStateName(root, lineage) forKey:@"latestTaskState"];
            }
            if ([taskIdentifier isKindOfClass:[NSString class]] && [taskIdentifier length] > 0)
                [choice setObject:taskIdentifier forKey:@"latestTaskIdentifier"];
        }

        NSArray *taskIdentifiers =
            [self taskIdentifiersAtHistoryRoot:root workspaceRoot:workspaceRoot];
        if ([taskIdentifiers count] > 0U)
            [choice setObject:taskIdentifiers forKey:@"taskIdentifiers"];

        NSArray *binaryLabInvestigationIdentifiers=
            [self binaryLabInvestigationIdentifiersAtHistoryRoot:root
                                                workspaceRoot:workspaceRoot];
        if ([binaryLabInvestigationIdentifiers count] > 0U) {
            [choice setObject:binaryLabInvestigationIdentifiers
                       forKey:@"binaryLabInvestigationIdentifiers"];
            [choice setObject:[NSNumber numberWithUnsignedInt:
                (unsigned int)[binaryLabInvestigationIdentifiers count]]
                       forKey:@"binaryLabInvestigationCount"];
            if ([binaryLabInvestigationIdentifiers count] == 1U) {
                [choice setObject:[binaryLabInvestigationIdentifiers objectAtIndex:0]
                           forKey:@"binaryLabInvestigationIdentifier"];
            }
        }

        id disposition = [identity objectForKey:@"historyDisposition"];
        id adoptedFrom = [identity objectForKey:@"adoptedFrom"];
        if ([disposition isKindOfClass:[NSString class]] && [disposition length] > 0)
            [choice setObject:disposition forKey:@"historyDisposition"];
        if ([adoptedFrom isKindOfClass:[NSString class]] && [adoptedFrom length] > 0)
            [choice setObject:adoptedFrom forKey:@"adoptedFrom"];

        [choices addObject:choice];
    }

    [choices sortUsingFunction:PCWorkspaceIdentityCompareIncarnations
                       context:NULL];

    NSMutableArray *result = [NSMutableArray arrayWithCapacity:[choices count]];
    NSUInteger index;
    for (index = 0U; index < [choices count]; index++) {
        NSMutableDictionary *choice =
            [NSMutableDictionary dictionaryWithDictionary:
                [choices objectAtIndex:index]];
        [choice setObject:[NSNumber numberWithBool:(index == 0U)]
                   forKey:@"isLatest"];
        [result addObject:choice];
    }

    return result;
}

+ (BOOL)copyCompleteHistoryContentsFromRoot:(NSString *)sourceRoot
                                      toRoot:(NSString *)destinationRoot
                                       error:(NSError **)error
{
    if ([sourceRoot length] == 0 || [destinationRoot length] == 0) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(6, @"Invalid retained history path.");
        return NO;
    }

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:destinationRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    NSArray *names =
        [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:sourceRoot
                                error:error];

    if (names == nil)
        return NO;

    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        /* RC1 PC-13 / R-6: a lineage lives in exactly one history. Stage16 (the lineages) is never copied: it is moved,
         * after activation, by PCLineageHistory. */
        if ([name hasPrefix:@"."] ||
            [name isEqualToString:@"identity.plist"] ||
            [name isEqualToString:@"Stage16"]) {
            continue;
        }

        NSString *source = [sourceRoot stringByAppendingPathComponent:name];
        NSString *destination = [destinationRoot stringByAppendingPathComponent:name];

        if (![[NSFileManager defaultManager]
                copyItemAtPath:source
                        toPath:destination
                         error:error]) {
            return NO;
        }
        /* RC585 Rev5 (Haiku B7-008): an adopted history is authority, so the copy must be shown whole, not merely free of a
         * reported error (the lineages are byte-verified by C04; the payload was not). */
        if (![[NSFileManager defaultManager] contentsEqualAtPath:source andPath:destination]) {
            if (error != NULL)
                *error = PCWorkspaceIdentityError(22, [NSString stringWithFormat:
                    @"The copied history item %@ does not match its source; the history was not adopted.", name]);
            return NO;
        }
    }

    if (pc_df_sync_tree([destinationRoot fileSystemRepresentation]) != 0 ||
        pc_df_sync_parent_directory([destinationRoot fileSystemRepresentation]) != 0) {
        if (error != NULL) *error = PCWorkspaceIdentityError(22, @"The copied history payload could not be confirmed durable; the history was not adopted.");
        return NO;
    }
    return YES;
}

+ (BOOL)pcUnlockedAdoptRetainedHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                           historyIdentifier:(NSString *)historyIdentifier
                                  sourceLock:(int *)sourceLockFD
                                     receipt:(NSDictionary **)receipt
                                       error:(NSError **)error
{
    if ([workspaceRoot length] == 0 ||
        !PCWorkspaceIdentitySafeHistoryIdentifier(historyIdentifier)) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(7, @"Invalid retained history selection.");
        return NO;
    }

    NSString *incarnationsRoot =
        [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    NSString *currentIdentifier =
        [self incarnationIdentifierForWorkspaceRoot:workspaceRoot error:error];
    NSString *currentRoot =
        [self currentIncarnationRootWithoutCreating:workspaceRoot error:error];

    if ([incarnationsRoot length] == 0 ||
        [currentIdentifier length] == 0 ||
        [currentRoot length] == 0) {
        return NO;
    }

    if ([historyIdentifier isEqualToString:currentIdentifier])
        return YES;

    NSString *selectedRoot =
        [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                         historyIdentifier:historyIdentifier
                                                      error:error];
    if ([selectedRoot length] == 0U) {
        if (error != NULL && *error == nil)
            *error = PCWorkspaceIdentityError(8, @"The selected retained history no longer exists.");
        return NO;
    }

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:incarnationsRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    NSString *unique = [[NSProcessInfo processInfo] globallyUniqueString];
    NSString *temporary =
        [incarnationsRoot stringByAppendingPathComponent:
            [NSString stringWithFormat:@".Switch-%@", unique]];

    if (![self copyCompleteHistoryContentsFromRoot:selectedRoot
                                            toRoot:temporary
                                             error:error]) {
        [[NSFileManager defaultManager] removeItemAtPath:temporary error:NULL];
        return NO;
    }

    if (![self writeIdentityManifestAtRoot:temporary
                             workspaceRoot:workspaceRoot
                               disposition:@"user-selected-retained-history"
                               adoptedFrom:historyIdentifier
                                     error:error]) {
        [[NSFileManager defaultManager] removeItemAtPath:temporary error:NULL];
        return NO;
    }

    BOOL currentExists =
        [[NSFileManager defaultManager] fileExistsAtPath:currentRoot];
    NSString *archiveRoot = nil;

    if (currentExists) {
        NSString *archiveIdentity=PCIdentityMintAtRoot(@"HISTORYARC",[self locationRootForWorkspaceRoot:workspaceRoot]);
        if (archiveIdentity==nil) {
            [[NSFileManager defaultManager] removeItemAtPath:temporary error:NULL];
            if (error != NULL) *error=PCWorkspaceIdentityError(18, @"Could not durably reserve the retained history archive identity.");
            return NO;
        }
        archiveRoot =
            [incarnationsRoot stringByAppendingPathComponent:
                [NSString stringWithFormat:@"Retained-%@", archiveIdentity]];

        if (![[NSFileManager defaultManager]
                moveItemAtPath:currentRoot
                        toPath:archiveRoot
                         error:error]) {
            [[NSFileManager defaultManager] removeItemAtPath:temporary error:NULL];
            return NO;
        }
    }

    NSError *activationError = nil;
    if (![[NSFileManager defaultManager]
            moveItemAtPath:temporary
                    toPath:currentRoot
                     error:&activationError]) {
        BOOL rollbackOK = YES;
        if (currentExists) {
            rollbackOK =
                [[NSFileManager defaultManager]
                    moveItemAtPath:archiveRoot
                            toPath:currentRoot
                             error:NULL];
        }

        if (error != NULL) {
            if (!rollbackOK) {
                *error = PCWorkspaceIdentityError(
                    9,
                    @"Pantheon Code could not activate the selected history and could not automatically restore the prior current history. The retained archive remains intact in Application Support.");
            }
            else {
                *error = activationError;
            }
        }

        [[NSFileManager defaultManager] removeItemAtPath:temporary error:NULL];
        return NO;
    }

    if (!PCWorkspaceIdentityConfirmActivatedHistory(currentRoot)) {
        if (error != NULL) *error = PCWorkspaceIdentityError(22, @"The selected history is visible but activation durability is unconfirmed; retained histories remain available for recovery.");
        return NO;
    }
    PC_FAULT_POINT("REV6.ADOPT.AFTER_ACTIVATION");   /* Debug only: death after the activation rename, before any lineage moved */
    return [self moveLineagesFromRetainedHistoryRoot:selectedRoot
                            intoActivatedHistoryRoot:currentRoot
                                 releasingSourceLock:sourceLockFD
                                            receipt:receipt
                                               error:error];
}

static void PCWorkspaceIdentityReleaseHistoryLock(int fd);   /* defined with the B7-011 entry points below */

/* PC-13: the lineages MOVE into the activated history (the source is archived and non-continuable). An
 * interrupted earlier move is completed first. A lineage that cannot be moved stays whole in the retained history.
 * Every adoption route (explicit selection and the open-time "Use Previous History") ends here. */
+ (BOOL)moveLineagesFromRetainedHistoryRoot:(NSString *)sourceRoot
                   intoActivatedHistoryRoot:(NSString *)destinationRoot
                          releasingSourceLock:(int *)sourceLockFD
                                    receipt:(NSDictionary **)receipt
                                      error:(NSError **)error
{
    NSString *moveReason = nil, *failedIdentifier = nil;
    unsigned int moved = 0U;
    BOOL success;
    /* Rev5 (W2-P7-1): the entry point holds the source history's Stage16/workspace.lock (B7-011) for the copy and the activation.
     * flock belongs to the open file description, so the move's own lease on that same file (pc_lo_move_begin -> pc_ln_lock_open,
     * a second open) would be refused as an active executor.  The entry point's lock is released here, before the move; the exclusion
     * is not given up: the move takes the same workspace lease and each lineage's lease per lineage and refuses (nothing changed) when
     * any other process holds them. */
    if (sourceLockFD != NULL && *sourceLockFD >= 0) { PCWorkspaceIdentityReleaseHistoryLock(*sourceLockFD); *sourceLockFD = -1; }
    /* F37-23: completion of interrupted history moves is idempotent recovery; the following full move is checked and fails
     * on any remaining inconsistency (amend-provenance §10). */
    /* Rev5 (B7-002): move_all itself now completes a pending move into this destination first and fails when it cannot, so the
     * "checked and fails" premise above holds; this call also finds a destination relocated since the move was recorded. */
    success=[PCLineageHistory moveAllLineagesFromHistoryRoot:sourceRoot
                                              toHistoryRoot:destinationRoot
                                                      moved:&moved
                                           failedIdentifier:&failedIdentifier
                                                     reason:&moveReason];
    if (receipt!=NULL) {
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:sourceRoot,@"source",destinationRoot,@"destination",[sourceRoot lastPathComponent],@"history_identifier",[NSNumber numberWithUnsignedInt:moved],@"completed",[NSNumber numberWithBool:YES],@"activated",nil];
        if (failedIdentifier!=nil) [facts setObject:failedIdentifier forKey:@"pending_identifier"];
        if ([[*receipt objectForKey:@"prior_receipts"] isKindOfClass:[NSArray class]]) [facts setObject:[*receipt objectForKey:@"prior_receipts"] forKey:@"prior_receipts"];
        *receipt=[NSDictionary dictionaryWithDictionary:facts];
    }
    if (!success) {
        if (error != NULL) *error=PCWorkspaceIdentityError(10,[NSString stringWithFormat:@"The selected history is active, but not every task could be moved into it. %@",(moveReason ?: @"")]);
        return NO;
    }

    return YES;
}

+ (BOOL)pcUnlockedStartFreshHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                                    error:(NSError **)error
{
    if ([workspaceRoot length] == 0) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(11, @"Invalid workspace path for fresh history.");
        return NO;
    }

    NSString *incarnationsRoot =
        [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    NSString *currentRoot =
        [self currentIncarnationRootWithoutCreating:workspaceRoot error:error];

    if ([incarnationsRoot length] == 0 || [currentRoot length] == 0)
        return NO;

    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:incarnationsRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    BOOL currentExists =
        [[NSFileManager defaultManager] fileExistsAtPath:currentRoot];
    NSString *archiveRoot = nil;

    if (currentExists) {
        NSString *archiveIdentity=PCIdentityMintAtRoot(@"HISTORYARC",[self locationRootForWorkspaceRoot:workspaceRoot]);
        if (archiveIdentity==nil) {
            if (error != NULL) *error=PCWorkspaceIdentityError(18, @"Could not durably reserve the retained history archive identity.");
            return NO;
        }
        archiveRoot =
            [incarnationsRoot stringByAppendingPathComponent:
                [NSString stringWithFormat:@"Retained-%@", archiveIdentity]];

        if (![[NSFileManager defaultManager]
                moveItemAtPath:currentRoot
                        toPath:archiveRoot
                         error:error]) {
            return NO;
        }
    }

    NSError *freshError = nil;
    BOOL freshCreated =
        [[NSFileManager defaultManager]
            createDirectoryAtPath:currentRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:&freshError];
    /* LT2 W1-29-025: the owned-root re-resolution below may return nil; the rollback must still remove the directory created here
     * and restore the archive to the current location (it was passed nil, so the prior history stayed archived). */
    NSString *createdRoot = currentRoot;
    NSString *freshRoot = nil;

    if (freshCreated) {
        NSString *currentIdentifier =
            [self incarnationIdentifierForWorkspaceRoot:workspaceRoot error:&freshError];
        freshRoot =
            [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot
                                             historyIdentifier:currentIdentifier
                                                          error:&freshError];
        freshCreated = ([freshRoot length] > 0U);
    }

    if (freshCreated) {
        freshCreated =
            [self writeIdentityManifestAtRoot:freshRoot
                                 workspaceRoot:workspaceRoot
                                   disposition:@"user-started-fresh-history"
                                   adoptedFrom:nil
                                         error:&freshError];
    }

    if (!freshCreated) {
        [[NSFileManager defaultManager] removeItemAtPath:createdRoot error:NULL];
        BOOL rollbackOK = YES;
        if (currentExists) {
            rollbackOK =
                [[NSFileManager defaultManager]
                    moveItemAtPath:archiveRoot
                            toPath:createdRoot
                             error:NULL];
        }

        if (error != NULL) {
            if (!rollbackOK) {
                *error = PCWorkspaceIdentityError(12,
                    @"Pantheon Code could not create a fresh history and could not automatically restore the prior current history. The retained archive remains intact in Application Support.");
            } else {
                *error = freshError;
            }
        }
        return NO;
    }

    return YES;
}

/* B7-009: one retained identity manifest is a possibly-previous history of the workspace being opened when it is at another
 * location, of another filesystem identity (an identical one is relocated, not reported), under the same folder name, and its
 * recorded root no longer exists.  Returns that recorded root, or nil. */
static NSString *PCWorkspaceIdentityUnreachablePreviousRoot(NSDictionary *manifest, NSString *currentLocation,
                                                           NSString *currentIncarnation, NSString *currentCanonicalRoot,
                                                           BOOL storedRootExists)
{
    NSString *storedPath, *storedLocation, *storedIncarnation;
    if (![manifest isKindOfClass:[NSDictionary class]] || storedRootExists) return nil;
    storedPath = [manifest objectForKey:@"canonicalWorkspaceRoot"];
    storedLocation = [manifest objectForKey:@"locationIdentifier"];
    storedIncarnation = [manifest objectForKey:@"incarnationIdentifier"];
    if (![storedPath isKindOfClass:[NSString class]] || ![storedPath isAbsolutePath] ||
        ![storedLocation isKindOfClass:[NSString class]] || ![storedIncarnation isKindOfClass:[NSString class]]) return nil;
    if ([storedLocation isEqualToString:currentLocation] || [storedIncarnation isEqualToString:currentIncarnation] ||
        [storedPath isEqualToString:currentCanonicalRoot]) return nil;
    if (![[storedPath lastPathComponent] isEqualToString:[currentCanonicalRoot lastPathComponent]]) return nil;
    return storedPath;
}

+ (NSArray *)unreachablePreviousHistoryRootsForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *canonical = [self canonicalWorkspaceRoot:workspaceRoot];
    NSString *location = [self locationIdentifierForWorkspaceRoot:workspaceRoot];
    NSString *incarnation = [self incarnationIdentifierForWorkspaceRoot:workspaceRoot error:NULL];
    NSString *workspaces = [self applicationSupportWorkspacesRoot];
    NSMutableArray *found = [NSMutableArray array];
    NSEnumerator *locations;
    NSString *name;
    if ([canonical length] == 0U || [location length] == 0U || [incarnation length] == 0U) return found;
    if ([fm fileExistsAtPath:[self incarnationsRootForWorkspaceRoot:workspaceRoot]]) return found;   /* not a first open here */
    locations = [[fm contentsOfDirectoryAtPath:workspaces error:NULL] objectEnumerator];
    while ((name = [locations nextObject]) != nil && [found count] < 8U) {
        NSString *incarnations = [[workspaces stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"Incarnations"];
        NSEnumerator *entries;
        NSString *entry;
        if ([name hasPrefix:@"."] || [name isEqualToString:location]) continue;
        entries = [[fm contentsOfDirectoryAtPath:incarnations error:NULL] objectEnumerator];
        while ((entry = [entries nextObject]) != nil && [found count] < 8U) {
            NSString *manifestPath, *root;
            NSDictionary *manifest;
            if (!PCWorkspaceIdentitySafeHistoryIdentifier(entry)) continue;
            manifestPath = PCWorkspaceIdentityOwnedDirectChild([incarnations stringByAppendingPathComponent:entry],
                                                               @"identity.plist", NSFileTypeRegular, NO);
            if ([manifestPath length] == 0U) continue;
            manifest = (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList(manifestPath);
            root = ([manifest isKindOfClass:[NSDictionary class]] ? [manifest objectForKey:@"canonicalWorkspaceRoot"] : nil);
            root = PCWorkspaceIdentityUnreachablePreviousRoot(manifest, location, incarnation, canonical,
                ([root isKindOfClass:[NSString class]] && [fm fileExistsAtPath:root]));
            if (root != nil && ![found containsObject:root]) [found addObject:root];
        }
    }
    return found;
}

+ (PCWorkspaceHistoryConflict)historyConflictForWorkspaceRoot:
    (NSString *)workspaceRoot
{
    NSString *currentRoot =
        [self currentIncarnationRootWithoutCreating:workspaceRoot
                                               error:NULL];

    if ([currentRoot length] > 0 &&
        [[NSFileManager defaultManager]
            fileExistsAtPath:currentRoot]) {
        return PCWorkspaceHistoryConflictNone;
    }

    if ([[self mostRecentPreviousIncarnationRootForWorkspaceRoot:workspaceRoot]
            length] > 0) {
        return PCWorkspaceHistoryConflictPreviousIncarnation;
    }

    return PCWorkspaceHistoryConflictNone;
}

+ (BOOL)copyHistoryPayloadFromRoot:(NSString *)sourceRoot
                            toRoot:(NSString *)destinationRoot
                             error:(NSError **)error
{
    if (![[NSFileManager defaultManager]
            createDirectoryAtPath:destinationRoot
       withIntermediateDirectories:YES
                        attributes:nil
                             error:error]) {
        return NO;
    }

    NSEnumerator *enumerator =
        [[self historyPayloadNames] objectEnumerator];

    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        NSString *source =
            [sourceRoot stringByAppendingPathComponent:name];

        if (![[NSFileManager defaultManager]
                fileExistsAtPath:source]) {
            continue;
        }

        NSString *destinationName =
            ([name isEqualToString:@"workspace.plist"]
                ? @"adopted-workspace.plist"
                : name);

        NSString *destination =
            [destinationRoot
                stringByAppendingPathComponent:destinationName];

        if ([[NSFileManager defaultManager]
                fileExistsAtPath:destination]) {
            if (error != NULL) {
                *error = PCWorkspaceIdentityError(
                    4,
                    [NSString stringWithFormat:
                        @"The destination history already contains %@.",
                        destinationName]);
            }

            return NO;
        }

        if (![[NSFileManager defaultManager]
                copyItemAtPath:source
                        toPath:destination
                         error:error]) {
            return NO;
        }
        /* RC585 Rev5 (Haiku B7-008): an adopted history is authority, so the copy must be shown whole, not merely free of a
         * reported error (the lineages are byte-verified by C04; the payload was not). */
        if (![[NSFileManager defaultManager] contentsEqualAtPath:source andPath:destination]) {
            if (error != NULL)
                *error = PCWorkspaceIdentityError(22, [NSString stringWithFormat:
                    @"The copied history item %@ does not match its source; the history was not adopted.", name]);
            return NO;
        }
    }

    if (pc_df_sync_tree([destinationRoot fileSystemRepresentation]) != 0 ||
        pc_df_sync_parent_directory([destinationRoot fileSystemRepresentation]) != 0) {
        if (error != NULL) *error = PCWorkspaceIdentityError(22, @"The copied history payload could not be confirmed durable; the history was not adopted.");
        return NO;
    }
    return YES;
}



/* RC585 Rev5 (Haiku B7-001): an adoption interrupted after the activation rename leaves lineages ARCHIVED in a retained history with a
 * hidden incoming copy in the current one.  The next open finds the current history, so no conflict is offered and nothing re-ran
 * the move: those lineages were executable in no history.  Every open now completes such moves into the current history (the same
 * idempotent C04 recovery adoption uses).  Moves into other histories are not touched. */
+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
{
    return [self completeInterruptedAdoptionsIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:NULL];
}

/* Rev6 V4b: `*lost` = YES only when every unresolved move is PC_LO_UNRESOLVED (archived, no copy anywhere); NO when any is transient or
 * mid-recovery (lock, I/O, verification) or the histories cannot be listed. */
+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                              lineageLost:(BOOL *)lost
{
    return [self completeInterruptedAdoptionsIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:lost scanUnavailable:NULL receipts:nil];
}

+ (NSString *)completeInterruptedAdoptionsIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                              lineageLost:(BOOL *)lost scanUnavailable:(BOOL *)scanUnavailable receipts:(NSMutableArray *)receipts
{
    NSString *unresolved = nil;
    NSString *incarnationsRoot = [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    NSArray *names = nil;
    NSEnumerator *entries = nil;
    NSString *name = nil;
    BOOL isDirectory = NO, allLost = YES, scanIssue = NO, otherIssue = NO;
    if (lost != NULL) *lost = NO;
    if (scanUnavailable != NULL) *scanUnavailable = NO;
    if ([incarnationsRoot length] == 0U || [currentRoot length] == 0U) return nil;
    if (![[NSFileManager defaultManager] fileExistsAtPath:currentRoot isDirectory:&isDirectory] || !isDirectory) return nil;
    names = [[NSFileManager defaultManager] directoryContentsAtPath:incarnationsRoot];
    if (names == nil) { /* Rev6 V4b: an unlistable Incarnations directory is never "nothing pending" */
        if (scanUnavailable != NULL) *scanUnavailable = YES;
        return @"The workspace's histories cannot be listed, so an interrupted history adoption cannot be checked.";
    }
    entries = [names objectEnumerator];
    while ((name = [entries nextObject]) != nil) {
        NSString *candidate = nil;
        if ([name length] == 0U || [name hasPrefix:@"."]) continue;
        candidate = [incarnationsRoot stringByAppendingPathComponent:name];
        if ([[candidate stringByStandardizingPath] isEqualToString:[currentRoot stringByStandardizingPath]]) continue;
        {
            NSString *archived=[candidate stringByAppendingPathComponent:@"Stage16/Archived"];
            struct stat st;
            if (lstat([archived fileSystemRepresentation],&st)!=0) {
                if (errno==ENOENT) continue;
                allLost=NO; scanIssue=YES;
                unresolved=(unresolved?:@"An archived history cannot be inspected; interrupted recovery remains unavailable.");
                continue;
            }
            if (!S_ISDIR(st.st_mode)) {
                allLost=NO; scanIssue=YES;
                unresolved=(unresolved?:@"An archived history is not a readable directory; interrupted recovery remains unavailable.");
                continue;
            }
        }
        {   /* Rev5 (P7-02): the recovery status is kept and returned (the first unresolved move), not discarded. */
            NSString *why = nil;
            BOOL candidateLost = NO;
            unsigned int completed;
            if (!PCWorkspaceIdentityConfirmActivatedHistory(currentRoot)) return @"The current history's activation could not be confirmed durable; pending lineage recovery was not started.";
            completed=[PCLineageHistory completePendingMovesFromHistoryRoot:candidate intoHistoryRoot:currentRoot unresolvedReason:&why
                                                            lineageLost:&candidateLost];
            if (completed>0U && receipts!=nil) [receipts addObject:[NSDictionary dictionaryWithObjectsAndKeys:candidate,@"source",currentRoot,@"destination",[candidate lastPathComponent],@"history_identifier",[NSNumber numberWithUnsignedInt:completed],@"completed",nil]];
            if (why != nil) {
                otherIssue=YES;
                if (!candidateLost) allLost = NO;
                if (candidateLost)   /* V4b: say where the archived copy is kept */
                    why = [NSString stringWithFormat:@"%@ Its archived copy is kept untouched in %@.", why,
                        [[candidate stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Archived"]];
                unresolved = (unresolved == nil ? why : [NSString stringWithFormat:@"%@\n%@", unresolved, why]);
            }
        }
    }
    if (unresolved != nil && lost != NULL) *lost = allLost;
    if (scanUnavailable != NULL) *scanUnavailable=(scanIssue && !otherIssue);
    return unresolved;
}

/* Rev6 V4 (B7-001 family, crash mid-move): an adoption interrupted after the activation rename and BEFORE every lineage of the adopted
 * history was archived leaves those lineages whole in the retained source while the current history already carries the source's task
 * records (copied with the payload), so those tasks are executable in no current history and nothing ever finished the move (the
 * archived-record completion above sees only lineages whose move had begun).  The current history's identity manifest names the
 * history it was adopted from; Pantheon never executes in, or moves lineages into, a retained history, so any lineage still in that
 * source's Lineages is one the adoption had not moved yet.  The same move (every lineage, each under its leases, refusing a live
 * executor) is finished here.  Idempotent: once the source holds no lineage this does nothing.  Returns nil, or the reason.
 * V4b: a lost pending move of that source (archived, no copy anywhere) does not stop the others; `*lost` says it was the only failure. */
+ (NSString *)completeInterruptedLineageMoveIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                                lineageLost:(BOOL *)lost
{
    return [self completeInterruptedLineageMoveIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:lost scanUnavailable:NULL receipts:nil];
}

+ (NSString *)completeInterruptedLineageMoveIntoHistoryRoot:(NSString *)currentRoot workspaceRoot:(NSString *)workspaceRoot
                                                lineageLost:(BOOL *)lost scanUnavailable:(BOOL *)scanUnavailable receipts:(NSMutableArray *)receipts
{
    NSString *incarnationsRoot = [self incarnationsRootForWorkspaceRoot:workspaceRoot];
    NSDictionary *identity = nil;
    NSString *from = nil, *sourceRoot = nil, *lineages = nil, *name = nil, *moveReason = nil;
    NSEnumerator *entries = nil;
    NSArray *names = nil;
    unsigned int moved = 0U;
    BOOL pending = NO, moveLost = NO, movedAll = NO;
    if (lost != NULL) *lost = NO;
    if (scanUnavailable != NULL) *scanUnavailable = NO;
    if ([incarnationsRoot length] == 0U || [currentRoot length] == 0U) return nil;
    identity = (NSDictionary *)PCWorkspaceIdentityReadBoundPropertyList([currentRoot stringByAppendingPathComponent:@"identity.plist"]);
    from = ([identity isKindOfClass:[NSDictionary class]] ? [identity objectForKey:@"adoptedFrom"] : nil);
    if (!PCWorkspaceIdentitySafeHistoryIdentifier(from)) return nil;          /* not adopted (fresh, current, relocated): nothing */
    sourceRoot = [incarnationsRoot stringByAppendingPathComponent:from];
    if ([[sourceRoot stringByStandardizingPath] isEqualToString:[currentRoot stringByStandardizingPath]]) return nil;
    lineages = [[sourceRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"];
    {
        struct stat st;
        if (lstat([lineages fileSystemRepresentation],&st)!=0) {
            if (errno==ENOENT) return nil;
            if (scanUnavailable != NULL) *scanUnavailable = YES;
            return [NSString stringWithFormat:@"The lineages of the history %@ cannot be inspected; interrupted adoption remains unavailable.",from];
        }
        if (!S_ISDIR(st.st_mode)) { if (scanUnavailable != NULL) *scanUnavailable = YES; return [NSString stringWithFormat:@"The lineages of the history %@ are not a readable directory; interrupted adoption remains unavailable.",from]; }
    }
    names = [[NSFileManager defaultManager] directoryContentsAtPath:lineages];
    if (names == nil) { if (scanUnavailable != NULL) *scanUnavailable = YES; return [NSString stringWithFormat:@"The lineages of the history %@ this history was adopted from cannot be listed; an interrupted adoption cannot be checked.", from]; }
    entries = [names objectEnumerator];
    while (!pending && (name = [entries nextObject]) != nil)
        if ([name length] > 0U && ![name hasPrefix:@"."]) pending = YES;          /* hidden: .incoming-/.retiring- staging, never a lineage */
    if (!pending) return nil;
    if (!PCWorkspaceIdentityConfirmActivatedHistory(currentRoot)) return @"The current history's activation could not be confirmed durable; pending lineage recovery was not started.";
    movedAll=[PCLineageHistory moveRemainingLineagesFromHistoryRoot:sourceRoot toHistoryRoot:currentRoot moved:&moved reason:&moveReason lineageLost:&moveLost];
    if (moved>0U && receipts!=nil) [receipts addObject:[NSDictionary dictionaryWithObjectsAndKeys:sourceRoot,@"source",currentRoot,@"destination",from,@"history_identifier",[NSNumber numberWithUnsignedInt:moved],@"completed",nil]];
    if (movedAll) return nil;
    if (lost != NULL) *lost = moveLost;
    if (moveLost)
        return [NSString stringWithFormat:@"An interrupted adoption of the history %@ left a task whose lineage was archived and has no copy in any history (%@). Its archived copy is kept untouched in %@.",
            from, (moveReason != nil ? moveReason : @""), [[sourceRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Archived"]];
    return [NSString stringWithFormat:@"An interrupted adoption of the history %@ could not be finished: %@ The move is retried the next time this workspace is opened.",
        from, (moveReason != nil ? moveReason : @"")];
}

/* Rev6 V4b (chief decision, option A; Charter A4 "while state is mid-recovery", A5): a lineage archived with no copy anywhere
 * (PC_LO_UNRESOLVED) is not mid-recovery, and refusing the open would leave the user no remedy.  Then this returns NO with error 32
 * (PCWorkspaceIdentityLostLineageNoticeCode): an informational notice, and the caller OPENS the workspace.  Every transient or
 * mid-recovery failure (live executor, lock, I/O, verification, an unlistable directory) is error 31 and the open is refused as before.
 * Nothing is deleted or rewritten: the archived copy and its ARCHIVED record stay, and recovery is retried on every open. */
+ (BOOL)completeInterruptedAdoptionsForWorkspaceRoot:(NSString *)workspaceRoot receipts:(NSArray **)outReceipts error:(NSError **)error
{
    NSMutableArray *receipts=[NSMutableArray array];
    NSString *currentRoot = ([workspaceRoot length] > 0U ? [self currentIncarnationRootWithoutCreating:workspaceRoot error:NULL] : nil);
    NSString *unresolved = nil, *lostNotice = nil, *scanNotice = nil;
    BOOL isDirectory = NO, lost = NO, scanUnavailable = NO;
    if (outReceipts!=NULL) *outReceipts=receipts;
    if ([currentRoot length] == 0U) return YES;
    unresolved = [self completeInterruptedAdoptionsIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:&lost scanUnavailable:&scanUnavailable receipts:receipts];
    if (unresolved != nil) {
        if (scanUnavailable && [[self historyRootForWorkspaceRoot:workspaceRoot error:NULL] isEqual:currentRoot]) scanNotice=unresolved;
        else {
        if (!lost) {
            if (error != NULL) *error = PCWorkspaceIdentityError(31, [unresolved stringByAppendingString:@" Any completed moves remain in effect."]);
            return NO;
        }
        lostNotice = unresolved;
        }
    }
    /* Rev6 V4: only on open (no history lock is held here, unlike the resolve/adopt entry points, whose own source lock would make
     * the move refuse itself, W2-P7-1). */
    if ([[NSFileManager defaultManager] fileExistsAtPath:currentRoot isDirectory:&isDirectory] && isDirectory) {
        lost = NO;
        scanUnavailable=NO;
        unresolved = [self completeInterruptedLineageMoveIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:&lost scanUnavailable:&scanUnavailable receipts:receipts];
        if (unresolved != nil) {
            if (scanUnavailable && [[self historyRootForWorkspaceRoot:workspaceRoot error:NULL] isEqual:currentRoot])
                scanNotice=(scanNotice==nil ? unresolved : [NSString stringWithFormat:@"%@\n%@",scanNotice,unresolved]);
            else {
            if (!lost) {
                if (error != NULL) *error = PCWorkspaceIdentityError(31, unresolved);
                return NO;
            }
            lostNotice = (lostNotice == nil ? unresolved : [NSString stringWithFormat:@"%@\n%@", lostNotice, unresolved]);
            }
        }
    }
    if (scanNotice != nil) {
        NSString *message=(lostNotice!=nil ? [NSString stringWithFormat:@"%@\n%@",scanNotice,lostNotice] : scanNotice);
        if (error != NULL) *error=[NSError errorWithDomain:PCWorkspaceIdentityErrorDomain code:31 userInfo:
            [NSDictionary dictionaryWithObjectsAndKeys:message,NSLocalizedDescriptionKey,[NSNumber numberWithBool:YES],@"PCWorkspaceHistorySourceUnavailable",nil]];
        return NO;
    }
    if (lostNotice != nil) {
        if (error != NULL)
            *error = PCWorkspaceIdentityError(PCWorkspaceIdentityLostLineageNoticeCode, [NSString stringWithFormat:
                @"%@\n\nThat task cannot be continued until its lineage is restored. Nothing was deleted or rewritten, and Pantheon Code retries the recovery every time this workspace is opened.",
                lostNotice]);
        return NO;
    }
    return YES;
}

+ (BOOL)pcUnlockedResolveHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                   usePreviousHistory:(BOOL)usePreviousHistory
                           sourceLock:(int *)sourceLockFD
                              receipt:(NSDictionary **)receipt
                                error:(NSError **)error
{
    BOOL written;
    if (![self reconcileRelocatedHistoryForWorkspaceRoot:workspaceRoot error:error]) return NO;
    PCWorkspaceHistoryConflict conflict =
        [self historyConflictForWorkspaceRoot:workspaceRoot];

    NSString *currentRoot =
        [self currentIncarnationRootWithoutCreating:workspaceRoot
                                               error:error];

    if ([currentRoot length] == 0)
        return NO;

    {   /* Rev5 B7-001; P7-02: an interrupted adoption that cannot be completed is reported through the error path, before any
         * change is made by this call, instead of leaving the user with silently missing tasks. */
        NSMutableArray *recovered=[NSMutableArray array];
        NSString *unresolved = [self completeInterruptedAdoptionsIntoHistoryRoot:currentRoot workspaceRoot:workspaceRoot lineageLost:NULL scanUnavailable:NULL receipts:recovered];
        if (receipt!=NULL && [recovered count]>0U) *receipt=[NSDictionary dictionaryWithObject:[NSArray arrayWithArray:recovered] forKey:@"prior_receipts"];
        if (unresolved != nil) {
            if (error != NULL) *error = PCWorkspaceIdentityError(31, [unresolved stringByAppendingString:@" Any completed moves remain in effect."]);
            return NO;
        }
    }

    NSString *adoptedFrom = nil;


    if (conflict == PCWorkspaceHistoryConflictPreviousIncarnation &&
        usePreviousHistory) {
        NSString *previousRoot =
            [self mostRecentPreviousIncarnationRootForWorkspaceRoot:
                workspaceRoot];

        if ([previousRoot length] == 0) {
            if (error != NULL) {
                *error = PCWorkspaceIdentityError(
                    5,
                    @"Pantheon Code could not locate the previous workspace history.");
            }

            return NO;
        }

        NSString *incarnationsRoot =
            [self incarnationsRootForWorkspaceRoot:workspaceRoot];

        if (![[NSFileManager defaultManager]
                createDirectoryAtPath:incarnationsRoot
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:error]) {
            return NO;
        }

        NSString *temporary =
            [incarnationsRoot stringByAppendingPathComponent:
                [NSString stringWithFormat:
                    @".Import-%@",
                    [[NSProcessInfo processInfo]
                        globallyUniqueString]]];

        if (![self copyHistoryPayloadFromRoot:previousRoot
                                       toRoot:temporary
                                        error:error]) {
            return NO;
        }

        adoptedFrom = [previousRoot lastPathComponent];

        if (![self writeIdentityManifestAtRoot:temporary
                                 workspaceRoot:workspaceRoot
                                   disposition:@"adopted-previous-incarnation"
                                   adoptedFrom:adoptedFrom
                                         error:error]) {
            return NO;
        }

        if (![[NSFileManager defaultManager]
                moveItemAtPath:temporary
                       toPath:currentRoot
                        error:error]) {
            return NO;
        }

        if (!PCWorkspaceIdentityConfirmActivatedHistory(currentRoot)) {
            if (error != NULL) *error = PCWorkspaceIdentityError(22, @"The adopted history is visible but activation durability is unconfirmed; retained histories remain available for recovery.");
            return NO;
        }
        PC_FAULT_POINT("REV6.ADOPT.AFTER_ACTIVATION");   /* Debug only: death after the activation rename, before any lineage moved */
        /* this is the open-time "Use Previous History" the change list names (PC-13). The payload copy
         * above never carries Stage16; the lineages move, so each lives in exactly one history (C27). */
        return [self moveLineagesFromRetainedHistoryRoot:previousRoot
                                intoActivatedHistoryRoot:currentRoot
                                     releasingSourceLock:sourceLockFD
                                                receipt:receipt
                                                   error:error];
    }

    NSString *root =
        [self refreshHistoryRootForWorkspaceRoot:workspaceRoot
                                         error:error];

    if ([root length] == 0)
        return NO;

    written=[self writeIdentityManifestAtRoot:root
                               workspaceRoot:workspaceRoot
                                 disposition:
            (conflict == PCWorkspaceHistoryConflictPreviousIncarnation
                ? @"fresh-after-replacement"
                : @"current")
                                 adoptedFrom:nil
                                       error:error];
    if (written && conflict==PCWorkspaceHistoryConflictPreviousIncarnation && receipt!=NULL) {
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithDictionary:(*receipt ?: [NSDictionary dictionary])];
        [facts setObject:[NSNumber numberWithBool:YES] forKey:@"fresh"];
        *receipt=[NSDictionary dictionaryWithDictionary:facts];
    }
    return written;
}


/* RC585 Rev5 (Haiku B7-011): adoption, fresh start and Use-Previous rename or copy whole history directories.  Only in-process
 * activity was checked; a second Pantheon process holding a lineage lease (history_root is a path string) would keep writing into
 * the renamed history.  Each entry point now holds Stage16/workspace.lock - the same advisory lock every C02/lineage writer takes -
 * on every history it renames or copies, for the whole operation, and refuses when another process holds it.  The bodies are
 * unchanged. */
static NSError *PCWorkspaceIdentityHistoryBusyError(void)
{
    return PCWorkspaceIdentityError(30, @"This workspace's history is in use: its workspace lock is held (by another Pantheon Code process, or an operation that is still finishing). Close the other instance or wait, then try again; nothing was changed.");
}
static void PCWorkspaceIdentityReleaseHistoryLock(int fd) { if (fd >= 0) { (void)flock(fd, LOCK_UN); close(fd); } }

+ (BOOL)adoptRetainedHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                           historyIdentifier:(NSString *)historyIdentifier
                                     receipt:(NSDictionary **)receipt
                                       error:(NSError **)error
{
    int currentFD = -1, selectedFD = -1;
    BOOL ok;
    NSString *currentRoot = ([workspaceRoot length] > 0U ? [self currentIncarnationRootWithoutCreating:workspaceRoot error:NULL] : nil);
    NSString *selectedRoot = (([workspaceRoot length] > 0U && PCWorkspaceIdentitySafeHistoryIdentifier(historyIdentifier))
        ? [self existingOwnedIncarnationRootForWorkspaceRoot:workspaceRoot historyIdentifier:historyIdentifier error:NULL] : nil);
    if (receipt!=NULL) *receipt=nil;
    if (([currentRoot length] > 0U && !PCWorkspaceIdentityLockUnoccupiedHistory(currentRoot, &currentFD)) ||
        ([selectedRoot length] > 0U && ![selectedRoot isEqualToString:currentRoot] &&
         !PCWorkspaceIdentityLockUnoccupiedHistory(selectedRoot, &selectedFD))) {
        PCWorkspaceIdentityReleaseHistoryLock(currentFD); PCWorkspaceIdentityReleaseHistoryLock(selectedFD);
        if (error != NULL) *error = PCWorkspaceIdentityHistoryBusyError();
        return NO;
    }
    ok = [self pcUnlockedAdoptRetainedHistoryForWorkspaceRoot:workspaceRoot historyIdentifier:historyIdentifier sourceLock:&selectedFD receipt:receipt error:error];
    PCWorkspaceIdentityReleaseHistoryLock(selectedFD); PCWorkspaceIdentityReleaseHistoryLock(currentFD);
    return ok;
}

+ (BOOL)startFreshHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                                    error:(NSError **)error
{
    int currentFD = -1;
    BOOL ok;
    NSString *currentRoot = ([workspaceRoot length] > 0U ? [self currentIncarnationRootWithoutCreating:workspaceRoot error:NULL] : nil);
    if ([currentRoot length] > 0U && !PCWorkspaceIdentityLockUnoccupiedHistory(currentRoot, &currentFD)) {
        if (error != NULL) *error = PCWorkspaceIdentityHistoryBusyError();
        return NO;
    }
    ok = [self pcUnlockedStartFreshHistoryForWorkspaceRoot:workspaceRoot error:error];
    PCWorkspaceIdentityReleaseHistoryLock(currentFD);
    return ok;
}

+ (BOOL)resolveHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                   usePreviousHistory:(BOOL)usePreviousHistory
                              receipt:(NSDictionary **)receipt
                                error:(NSError **)error
{
    int previousFD = -1;
    BOOL ok;
    NSString *previousRoot = ((usePreviousHistory && [workspaceRoot length] > 0U)
        ? [self mostRecentPreviousIncarnationRootForWorkspaceRoot:workspaceRoot] : nil);
    if (receipt!=NULL) *receipt=nil;
    if ([previousRoot length] > 0U && !PCWorkspaceIdentityLockUnoccupiedHistory(previousRoot, &previousFD)) {
        if (error != NULL) *error = PCWorkspaceIdentityHistoryBusyError();
        return NO;
    }
    ok = [self pcUnlockedResolveHistoryForWorkspaceRoot:workspaceRoot usePreviousHistory:usePreviousHistory sourceLock:&previousFD receipt:receipt error:error];
    PCWorkspaceIdentityReleaseHistoryLock(previousFD);
    return ok;
}

@end
