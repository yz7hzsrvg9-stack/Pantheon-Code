#import "PCCrashEvidenceStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "PCRuntimeHistoryStore.h"
#import "PCRuntimeManager.h"
#import "../Debugger/PCDebuggerManager.h"
#import <CoreFoundation/CoreFoundation.h>

@interface PCRuntimeManager (PCCrashCurrentOwner)
- (NSDictionary *)resolvedRuntimeRecordForCurrentOwner:(NSDictionary *)record;
@end
@interface PCDebuggerManager (PCCrashCurrentOwner)
- (BOOL)recordHasCurrentHistoryOwner:(NSDictionary *)record;
@end
#import "../Debugger/PCDebuggerHistoryStore.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#include "../Epistemic/PCEvidenceIntegrityCore.h"   /* Rev6 V2: PCEHostArchitectureName */

static id PCCrashEvidenceReadBoundPropertyList(NSString *path)
{
    struct stat before, opened, after, named;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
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
        opened.st_size != after.st_size || totalRead != targetBytes ||
        lstat([path fileSystemRepresentation], &named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino || opened.st_size!=named.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSPropertyListSerialization propertyListFromData:[NSData dataWithData:data]
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
}

static NSString *PCCrashEvidenceErrorDomain = @"PantheonCode.CrashEvidence";

/* G5C9 DH-15: crash evidence is an input to Binary Lab failure classification (scientific input), so it is not merely
 * presentation state.  Each record is stored as its exact property-list bytes plus their SHA-256; a record whose bytes no
 * longer match (media damage, a partial rewrite, a hand edit) or that carries no digest (pre-G5C9) is refused, never read
 * with fields silently missing. */
static NSString *PCCrashEvidenceSHA256Hex(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    unsigned int i;
    if (![data isKindOfClass:[NSData class]]) return nil;
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

static NSDictionary *PCCrashEvidenceReadVerified(NSString *path, NSString **payloadDigest)
{
    if (payloadDigest!=NULL) *payloadDigest=nil;
    id envelope = PCCrashEvidenceReadBoundPropertyList(path);
    NSData *payload;
    NSString *digest;
    id record;
    if (![envelope isKindOfClass:[NSDictionary class]] ||
        ![[envelope objectForKey:@"schema_id"] isEqual:@"pantheon.crash-evidence.v2"]) return nil;
    payload = [envelope objectForKey:@"payload"];
    digest = [envelope objectForKey:@"payload_sha256"];
    if (![payload isKindOfClass:[NSData class]] || ![digest isKindOfClass:[NSString class]] ||
        ![digest isEqualToString:PCCrashEvidenceSHA256Hex(payload)]) return nil;
    record = [NSPropertyListSerialization propertyListFromData:payload mutabilityOption:NSPropertyListImmutable
                                                        format:NULL errorDescription:NULL];
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    if (payloadDigest!=NULL) *payloadDigest=digest;
    return record;
}


static BOOL PCCrashEvidenceSafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *identifier=(NSString *)value;
    if ([identifier hasPrefix:@"."] || ![[identifier lastPathComponent] isEqualToString:identifier]) return NO;
    return YES;
}

/* Stop generations are authority, not a coercible display number. */
static BOOL PCCrashEvidencePositiveGeneration(id value, unsigned long long *generation)
{
    const char *type;
    unsigned long long number;
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    type=[value objCType];
    if (type==NULL || type[0]=='\0' || type[1]!='\0') return NO;
    if (strchr("csilq",type[0])!=NULL) {
        if ([value longLongValue]<=0LL) return NO;
        number=(unsigned long long)[value longLongValue];
    } else if (strchr("CSILQ",type[0])!=NULL) {
        number=[value unsignedLongLongValue];
        if (number==0ULL) return NO;
    } else return NO;
    if (generation!=NULL) *generation=number;
    return YES;
}

static BOOL PCCrashEvidenceDigestIsValid(id value)
{
    NSUInteger index;
    if (![value isKindOfClass:[NSString class]] || [value length]!=64U) return NO;
    for (index=0U;index<64U;index++) {
        unichar c=[value characterAtIndex:index];
        if (!((c>='0' && c<='9') || (c>='a' && c<='f'))) return NO;
    }
    return YES;
}

/* -1 is a damaged/conflicting association set; 0 is no association; 1 is an
 * exact retained association. A malformed set must not use the legacy fallback. */
static int PCCrashEvidenceRetainedAssociation(id associations, NSDictionary *crash, NSString *payloadDigest)
{
    NSMutableSet *identifiers;
    BOOL matched=NO;
    if (associations==nil) return 0;
    if (![associations isKindOfClass:[NSArray class]]) return -1;
    identifiers=[NSMutableSet set];
    for (id entry in associations) {
        unsigned long long generation=0ULL, selectedGeneration=0ULL;
        if (![entry isKindOfClass:[NSDictionary class]]) return -1;
        id identifier=[entry objectForKey:@"crash_evidence_identifier"];
        if (!PCCrashEvidenceSafeIdentifier(identifier) || [identifiers containsObject:identifier] ||
            ![[entry objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] ||
            !PCCrashEvidencePositiveGeneration([entry objectForKey:@"stop_generation"],&generation) ||
            !PCCrashEvidenceDigestIsValid([entry objectForKey:@"payload_sha256"])) return -1;
        [identifiers addObject:identifier];
        if ([identifier isEqual:[crash objectForKey:@"crash_evidence_identifier"]]) {
            if (![[crash objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] ||
                !PCCrashEvidencePositiveGeneration([crash objectForKey:@"stop_generation"],&selectedGeneration) ||
                generation!=selectedGeneration || !PCCrashEvidenceDigestIsValid(payloadDigest) ||
                ![[entry objectForKey:@"payload_sha256"] isEqual:payloadDigest]) return -1;
            matched=YES;
        }
    }
    return (matched ? 1 : 0);
}

static NSString *PCCrashEvidenceCanonicalWorkspace(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return nil;
    return [[[(NSString *)value stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
}

static NSString *PCCrashEvidenceOwnedDirectory(NSString *parent, NSString *name, BOOL createIfMissing)
{
    return PCWorkspaceIdentityResolvedDirectory(parent,name,createIfMissing);
}

static NSString *PCCrashEvidenceOwnedRegularChild(NSString *root, NSString *name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static NSInteger PCCrashEvidenceCompareRecords(id left, id right, void *context)
{
    NSDate *leftDate = [left objectForKey:@"created_at"];
    NSDate *rightDate = [right objectForKey:@"created_at"];
    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedDescending;
    if (rightDate == nil) return NSOrderedAscending;
    return [rightDate compare:leftDate];
}

@interface PCCrashEvidenceStore (Private)
+ (NSArray *)rawCrashEvidenceForWorkspaceRoot:(NSString *)workspaceRoot payloadDigests:(NSMutableDictionary *)payloadDigests failure:(NSString **)failure;
@end

@implementation PCCrashEvidenceStore

+ (NSString *)crashEvidenceRoot
{
    NSArray *paths = NSSearchPathForDirectoriesInDomains(
        NSApplicationSupportDirectory, NSUserDomainMask, YES);
    if ([paths count] == 0U) return nil;
    NSString *supportRoot=PCCrashEvidenceOwnedDirectory(
        [paths objectAtIndex:0], @"Pantheon Code", YES);
    if ([supportRoot length] == 0U) return nil;
    return PCCrashEvidenceOwnedDirectory(supportRoot,@"CrashEvidence",YES);
}

+ (BOOL)persistCrashEvidence:(NSDictionary *)evidence error:(NSError **)error
{
    return [self persistCrashEvidence:evidence publicationReceipt:NULL error:error];
}

+ (BOOL)persistCrashEvidence:(NSDictionary *)evidence publicationReceipt:(NSDictionary **)receipt error:(NSError **)error
{
    if (receipt!=NULL) *receipt=nil;
    @synchronized([PCCrashEvidenceStore class]) {
    if (![evidence isKindOfClass:[NSDictionary class]]) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:PCCrashEvidenceErrorDomain
                                         code:1
                                     userInfo:[NSDictionary dictionaryWithObject:
                                         @"No crash evidence record was supplied."
                                         forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }
    id identifierObject = [evidence objectForKey:@"crash_evidence_identifier"];
    NSString *identifier = (PCCrashEvidenceSafeIdentifier(identifierObject) ? (NSString *)identifierObject : nil);
    NSString *canonicalWorkspace=PCCrashEvidenceCanonicalWorkspace([evidence objectForKey:@"workspace_root"]);
    if (identifier == nil || canonicalWorkspace == nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:PCCrashEvidenceErrorDomain
                                         code:2
                                     userInfo:[NSDictionary dictionaryWithObject:
                                         @"The crash evidence record has no safe identifier or canonical workspace binding."
                                         forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }
    if ([[evidence objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] &&
        receipt!=NULL && !PCCrashEvidencePositiveGeneration([evidence objectForKey:@"stop_generation"],NULL)) {
        if (error!=NULL) *error=[NSError errorWithDomain:PCCrashEvidenceErrorDomain code:4
            userInfo:[NSDictionary dictionaryWithObject:@"The live crash receipt has no valid stop generation." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    NSString *root = [self crashEvidenceRoot];
    if ([root length] == 0) return NO;
    NSString *recordName=[identifier stringByAppendingPathExtension:@"plist"];
    NSString *path=PCCrashEvidenceOwnedRegularChild(root,recordName,YES);
    if ([path length] == 0U) return NO;
    NSMutableDictionary *normalised=[NSMutableDictionary dictionaryWithDictionary:evidence];
    [normalised setObject:canonicalWorkspace forKey:@"workspace_root"];
    {   /* Rev5 W3G5-12: an envelope of a run or a debugger stop that Pantheon itself launched on this machine records WHERE it was
         * observed (the Pantheon host, its product version and architecture).  A core dump of unknown origin records nothing. */
        id kind = [normalised objectForKey:@"source_kind"];
        if (([kind isEqual:@"RUNTIME_TERMINATION"] || [kind isEqual:@"LIVE_GDB_STOP"]) && [normalised objectForKey:@"observation_environment_class"] == nil) {
            NSDictionary *version = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
            id product = [version objectForKey:@"ProductVersion"];
            NSString *architecture = [NSString stringWithUTF8String:PCEHostArchitectureName()];   /* Rev6 V2: "i386-rosetta" under Rosetta */
            [normalised setObject:@"PANTHEON_HOST" forKey:@"observation_environment_class"];
            [normalised setObject:([product isKindOfClass:[NSString class]] ? product : @"unknown") forKey:@"observation_host_product_version"];
            [normalised setObject:architecture forKey:@"observation_host_architecture"];
        }
    }
    NSData *payload = [NSPropertyListSerialization dataFromPropertyList:normalised format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    NSString *payloadDigest=PCCrashEvidenceSHA256Hex(payload);
    BOOL wrote = (payload != nil && PCDurableWriteRecordObject([NSDictionary dictionaryWithObjectsAndKeys:   /* G5C9 DH-15 */
        @"pantheon.crash-evidence.v2", @"schema_id", payload, @"payload", payloadDigest, @"payload_sha256", nil], path));
    if (!wrote || PCCrashEvidenceOwnedRegularChild(root,recordName,NO) == nil)
        return NO;
    id expected=[NSPropertyListSerialization propertyListFromData:payload mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    NSString *retainedDigest=nil;
    NSDictionary *retained=PCCrashEvidenceReadVerified(path,&retainedDigest);
    if (expected==nil || ![expected isEqual:retained] || ![payloadDigest isEqual:retainedDigest] ||
        (receipt!=NULL && [[retained objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"] &&
         !PCCrashEvidencePositiveGeneration([retained objectForKey:@"stop_generation"],NULL))) {
        if (error!=NULL) *error=[NSError errorWithDomain:PCCrashEvidenceErrorDomain code:3 userInfo:[NSDictionary dictionaryWithObject:@"The retained record could not be confirmed after retention." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    if (receipt!=NULL && [[retained objectForKey:@"source_kind"] isEqual:@"LIVE_GDB_STOP"])
        *receipt=[NSDictionary dictionaryWithObjectsAndKeys:
            [retained objectForKey:@"crash_evidence_identifier"],@"crash_evidence_identifier",
            [retained objectForKey:@"source_kind"],@"source_kind",
            [retained objectForKey:@"stop_generation"],@"stop_generation",retainedDigest,@"payload_sha256",nil];
    return YES;
    }
    return NO;
}



+ (NSArray *)rawCrashEvidenceForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    return [self rawCrashEvidenceForWorkspaceRoot:workspaceRoot payloadDigests:nil failure:failure];
}

+ (NSArray *)rawCrashEvidenceForWorkspaceRoot:(NSString *)workspaceRoot payloadDigests:(NSMutableDictionary *)payloadDigests failure:(NSString **)failure
{
    if (failure!=NULL) *failure=nil;
    NSString *canonicalRoot = PCCrashEvidenceCanonicalWorkspace(workspaceRoot);
    if ([canonicalRoot length] == 0) { if (failure!=NULL) *failure=@"workspace identity unavailable"; return nil; }
    NSArray *previousRoots=nil;   /* Rev5 closure S5 (B7-005) */
    NSString *root = [self crashEvidenceRoot];
    NSError *listError=nil;
    NSArray *names=([root length]>0 ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError] : nil);
    if (names==nil) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"crash history listing unavailable at %@ (%@)",root,(listError ?: @"unknown")]; return nil; }
    NSMutableArray *records = [NSMutableArray array];
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil) {
        if (![[name pathExtension] isEqualToString:@"plist"] || [name hasPrefix:@"."]) continue;
        NSString *recordPath=PCCrashEvidenceOwnedRegularChild(root,name,NO);
        if ([recordPath length] == 0U) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"crash record path unavailable: %@",name]; return nil; }
        NSString *payloadDigest=nil;
        NSDictionary *record = PCCrashEvidenceReadVerified(recordPath,&payloadDigest);   /* G5C9 DH-15 */
        if (![record isKindOfClass:[NSDictionary class]]) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"crash record unreadable: %@",recordPath]; return nil; }
        NSString *recordIdentifier=[record objectForKey:@"crash_evidence_identifier"];
        id rawRecordRoot=[record objectForKey:@"workspace_root"];
        NSString *recordRoot = PCCrashEvidenceCanonicalWorkspace(rawRecordRoot);
        if (!PCCrashEvidenceSafeIdentifier(recordIdentifier) || ![[(NSString *)recordIdentifier stringByAppendingPathExtension:@"plist"] isEqualToString:name] ||
            ![rawRecordRoot isKindOfClass:[NSString class]] || ![rawRecordRoot isAbsolutePath] || ![recordRoot isAbsolutePath] || ![[record objectForKey:@"created_at"] isKindOfClass:[NSDate class]]) {
            if (failure!=NULL) *failure=[NSString stringWithFormat:@"crash record identity unavailable: %@",recordPath]; return nil;
        }
        if (![recordRoot isEqual:canonicalRoot] && previousRoots==nil) {
            previousRoots=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspaceRoot failure:failure];
            if (previousRoots==nil) return nil;
        }
        if (PCWorkspaceIdentityRecordRootMatches(canonicalRoot, previousRoots, recordRoot,
                [record objectForKey:@"created_at"])) {   /* Rev5 closure S5 (B7-005) */
            [records addObject:record];
            if (payloadDigests!=nil) [payloadDigests setObject:payloadDigest forKey:recordIdentifier];
        }
    }
    [records sortUsingFunction:PCCrashEvidenceCompareRecords context:NULL];
    return records;
}

/* The exact parent and its existing owner proof are shared by the disposable
 * list and the scoped exact scientific receiver. */
static BOOL PCCrashEvidenceHasCurrentOwner(NSDictionary *crash, NSString *payloadDigest, NSString *workspaceRoot, NSArray *debugRows)
{
    NSString *kind=[crash objectForKey:@"source_kind"];
    BOOL runtime=[kind isEqual:@"RUNTIME_TERMINATION"];
    BOOL debugger=([kind isEqual:@"LIVE_GDB_STOP"] || [kind isEqual:@"CORE_DUMP_POSTMORTEM"]);
    id parentID=[crash objectForKey:(runtime ? @"runtime_identifier" : @"debugger_identifier")];
    NSDictionary *parent=nil;
    if (runtime && [parentID isKindOfClass:[NSString class]] && [parentID length]>0U)
        parent=[PCRuntimeHistoryStore runtimeRecordWithIdentifier:parentID];
    else if (debugger && [parentID isKindOfClass:[NSString class]] && [parentID length]>0U) {
        NSUInteger matches=0U;
        for (NSDictionary *candidate in debugRows) if ([[candidate objectForKey:@"debugger_identifier"] isEqual:parentID]) { parent=candidate; matches++; }
        if (matches!=1U) parent=nil;
    }
    if (parent!=nil && [[parent objectForKey:@"workspace_root"] isEqual:[crash objectForKey:@"workspace_root"]]) {
        id persisted=[parent objectForKey:@"crash_evidence_persisted"];
        id history=[parent objectForKey:(runtime ? @"runtime_history_persisted" : @"debugger_history_persisted")];
        BOOL current=([[parent objectForKey:@"crash_evidence_identifier"] isEqual:[crash objectForKey:@"crash_evidence_identifier"]] &&
            [persisted isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID() && [persisted boolValue]);
        if (runtime) return (current && [[PCRuntimeManager sharedManagerForWorkspaceRoot:workspaceRoot] resolvedRuntimeRecordForCurrentOwner:parent]!=nil);
        if (![history isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)history)!=CFBooleanGetTypeID() || ![history boolValue]) return NO;
        /* A selected envelope cannot escape an existing LIVE receipt by
         * changing its source kind and falling back to the current pointer.
         * An actual legacy core parent has no retained association. */
        int association=PCCrashEvidenceRetainedAssociation([parent objectForKey:@"retained_crash_evidence"],crash,payloadDigest);
        if (association<0) return NO;
        if (association==1) {
            NSDictionary *selected=nil;
            for (NSDictionary *entry in [parent objectForKey:@"retained_crash_evidence"])
                if ([[entry objectForKey:@"crash_evidence_identifier"] isEqual:[crash objectForKey:@"crash_evidence_identifier"]]) selected=entry;
            if (selected==nil || ![PCDebuggerHistoryStore confirmedCrashAssociation:selected parent:parent]) return NO;
        }
        if (debugger && (association==1 || (current && [parent objectForKey:@"retained_crash_evidence"]==nil)))
            return [[PCDebuggerManager sharedManagerForWorkspaceRoot:workspaceRoot] recordHasCurrentHistoryOwner:parent];
    }
    return NO;
}

+ (NSDictionary *)crashEvidenceWithIdentifier:(NSString *)identifier workspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    NSString *root, *path, *canonical, *recordRoot, *kind, *payloadDigest=nil;
    NSDictionary *record;
    NSArray *previous=nil, *debugRows=nil;
    struct stat st, rootBefore, rootAfter;
    if (failure!=NULL) *failure=nil;
    if (!PCCrashEvidenceSafeIdentifier(identifier)) return nil;
    canonical=PCCrashEvidenceCanonicalWorkspace(workspaceRoot);
    root=[self crashEvidenceRoot];
    if (canonical==nil || ![canonical isAbsolutePath] || [root length]==0U ||
        lstat([root fileSystemRepresentation],&rootBefore)!=0 || !S_ISDIR(rootBefore.st_mode)) {
        if(failure)*failure=@"Crash evidence workspace or store unavailable."; return nil;
    }
    path=[root stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    if (lstat([path fileSystemRepresentation],&st)!=0) {
        int savedError=errno;
        if ((savedError!=ENOENT || lstat([root fileSystemRepresentation],&rootAfter)!=0 ||
             !S_ISDIR(rootAfter.st_mode) || rootBefore.st_dev!=rootAfter.st_dev || rootBefore.st_ino!=rootAfter.st_ino) && failure!=NULL)
            *failure=@"Crash evidence record unavailable.";
        return nil;
    }
    if (!S_ISREG(st.st_mode) || PCCrashEvidenceOwnedRegularChild(root,[path lastPathComponent],NO)==nil ||
        (record=PCCrashEvidenceReadVerified(path,&payloadDigest))==nil || ![[record objectForKey:@"crash_evidence_identifier"] isEqual:identifier] ||
        ![[record objectForKey:@"created_at"] isKindOfClass:[NSDate class]] ||
        ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"workspace_root"] isAbsolutePath] ||
        (recordRoot=PCCrashEvidenceCanonicalWorkspace([record objectForKey:@"workspace_root"]))==nil || ![recordRoot isAbsolutePath]) {
        if(failure)*failure=@"Crash evidence record is unreadable or invalid."; return nil;
    }
    if (![recordRoot isEqual:canonical]) {
        previous=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspaceRoot failure:failure];
        if (previous==nil || (failure!=NULL && *failure!=nil)) return nil;
    }
    if (!PCWorkspaceIdentityRecordRootMatches(canonical,previous,recordRoot,[record objectForKey:@"created_at"])) return nil;
    kind=[record objectForKey:@"source_kind"];
    if ([kind isEqual:@"LIVE_GDB_STOP"] || [kind isEqual:@"CORE_DUMP_POSTMORTEM"])
        debugRows=[PCDebuggerHistoryStore debuggerHistoryForWorkspaceRoot:workspaceRoot];
    if (!PCCrashEvidenceHasCurrentOwner(record,payloadDigest,workspaceRoot,debugRows)) {
        if(failure)*failure=@"The crash evidence parent or its current workspace authority is unavailable.";
        return nil;
    }
    return record;
}

/* Currentness is a view only: neither the global crash record nor the
 * retention census is rewritten or qualified by a pathname alone. */
+ (NSArray *)crashEvidenceForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    NSMutableDictionary *payloadDigests=[NSMutableDictionary dictionary];
    NSArray *raw=[self rawCrashEvidenceForWorkspaceRoot:workspaceRoot payloadDigests:payloadDigests failure:failure];
    NSMutableArray *view;
    NSArray *debugRows=nil;
    BOOL debugRead=NO;
    if (raw==nil) return nil;
    view=[NSMutableArray arrayWithCapacity:[raw count]];
    for (NSDictionary *crash in raw) {
        NSString *kind=[crash objectForKey:@"source_kind"];
        BOOL debugger=([kind isEqual:@"LIVE_GDB_STOP"] || [kind isEqual:@"CORE_DUMP_POSTMORTEM"]);
        BOOL current;
        if (debugger && !debugRead) { debugRows=[PCDebuggerHistoryStore debuggerHistoryForWorkspaceRoot:workspaceRoot]; debugRead=YES; }
        current=PCCrashEvidenceHasCurrentOwner(crash,[payloadDigests objectForKey:[crash objectForKey:@"crash_evidence_identifier"]],workspaceRoot,debugRows);
        NSMutableDictionary *row=[NSMutableDictionary dictionaryWithDictionary:crash];
        [row setObject:(current ? @"CURRENT" : @"UNAVAILABLE") forKey:@"current_workspace_authority"];
        [view addObject:row];
    }
    return view;
}

@end
