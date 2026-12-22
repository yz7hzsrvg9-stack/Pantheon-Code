#import "PCEpistemicLedger.h"
#import "../BinaryLab/PCBoundedFileRead.h" /* R3: typed source-read facts, without changing legacy integrity callers */
#import "../Stage16/PCIdentityBridge.h"
#import "PCEvidenceIntegrityCore.h"   /* proof reuse, recency, dependency staleness: moved from the retired PCEpistemicConsequenceCore */
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <string.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#include "../Stage16/PCMutationJournal.h"   /* G5C16 A1 (SP3): host-cache section around the two projection rewrites of the authority rebuild */
static NSString * const PCEIncompleteAuthorityPrefix=@"INCOMPLETE_SCIENTIFIC_MUTATION|";

#import "PCRefusalDeclaration.h"      /* G5C16 R3/RD-6: the one constructor of a declared refusal */

/* PLIST_READER_FAMILY.
 * (1) The reader returns its single read buffer instead of an additional
 *     autoreleased [NSData dataWithData:] copy; so only ONE copy of every file stays alive until the caller's (usually per-turn) pool drains.
 * (2) Authority property lists are bounded.  A retained ledger/state plist larger
 *     than this ceiling is not parsed on the 32-bit host: it fails closed exactly
 *     like an unreadable record (never as current authority).  Evidence OBJECT
 *     bytes are not property lists and are not subject to this ceiling. */
static const unsigned long long PCEMaximumAuthorityPlistBytes = 32ULL * 1024ULL * 1024ULL;

static NSData *PCEReadBoundRegularFileWithLimit(NSString *path, unsigned long long limit)
{
    struct stat before, opened, after;
    int descriptor;
    NSMutableData *data;
    unsigned long long targetBytes, totalRead = 0ULL;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        return nil;
    }
    targetBytes = (unsigned long long)opened.st_size;
    if (limit != 0ULL && targetBytes > limit) {
        (void)close(descriptor);
        return nil;
    }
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
        opened.st_size != after.st_size || totalRead != targetBytes) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return data;
}

static NSData *PCEReadBoundRegularFile(NSString *path)
{
    return PCEReadBoundRegularFileWithLimit(path, 0ULL);
}

/* Hash a bound regular file without materialising its contents in an NSData.
 * This preserves the same lstat/open/fstat before/after identity binding used
 * by PCEReadBoundRegularFile while keeping memory bounded to the fixed buffer. */
static BOOL PCEBoundHashFailure(pc_bfr_failure *failure,pc_bfr_failure value)
{
    if (failure!=NULL) *failure=value;
    return NO;
}

static BOOL PCEBoundRegularFileSHA256AndSizeWithFailure(NSString *path,
                                             NSString **hashOut,
                                             unsigned long long *sizeOut,
                                             pc_bfr_failure *failure,
                                             const struct stat *beforeOpen,
                                             struct stat *openedIdentity)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    unsigned char buffer[64U * 1024U];
    CC_SHA256_CTX context;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;

    if (hashOut != NULL) *hashOut = nil;
    if (sizeOut != NULL) *sizeOut = 0ULL;
    if (failure != NULL) *failure=PC_BFR_OK;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return PCEBoundHashFailure(failure,PC_BFR_NOT_REGULAR);
    if (lstat([path fileSystemRepresentation], &before) != 0) return PCEBoundHashFailure(failure,pc_bfr_failure_for_lstat_errno(errno));
    if (!S_ISREG(before.st_mode)) return PCEBoundHashFailure(failure,PC_BFR_NOT_REGULAR);
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return PCEBoundHashFailure(failure,pc_bfr_failure_for_open_errno(errno));
    if (fstat(descriptor, &opened) != 0) {
        pc_bfr_failure failed=pc_bfr_failure_for_lstat_errno(errno);
        (void)close(descriptor); return PCEBoundHashFailure(failure,failed);
    }
    if (!S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        opened.st_size < 0 ||
        (beforeOpen!=NULL && (beforeOpen->st_dev!=opened.st_dev || beforeOpen->st_ino!=opened.st_ino ||
            beforeOpen->st_mode!=opened.st_mode || beforeOpen->st_size!=opened.st_size ||
            beforeOpen->st_mtime!=opened.st_mtime || beforeOpen->st_nlink!=opened.st_nlink))) {
        (void)close(descriptor);
        return PCEBoundHashFailure(failure,PC_BFR_UNSTABLE);
    }
    if ((unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor); return PCEBoundHashFailure(failure,PC_BFR_HOST_SIZE_LIMIT);
    }
    targetBytes = (unsigned long long)opened.st_size;
    if (CC_SHA256_Init(&context) != 1) {
        (void)close(descriptor);
        return PCEBoundHashFailure(failure,PC_BFR_HOST_RESOURCE);
    }
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            if (CC_SHA256_Update(&context, buffer, (CC_LONG)count) != 1) {
                (void)close(descriptor);
                return PCEBoundHashFailure(failure,PC_BFR_HOST_RESOURCE);
            }
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        pc_bfr_failure failed=pc_bfr_failure_for_open_errno(errno);
        (void)close(descriptor);
        return PCEBoundHashFailure(failure,failed);
    }
    if (fstat(descriptor, &after) != 0) {
        pc_bfr_failure failed=pc_bfr_failure_for_lstat_errno(errno);
        (void)close(descriptor); return PCEBoundHashFailure(failure,failed);
    }
    if (!S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != targetBytes ||
        (beforeOpen!=NULL && (opened.st_mode!=after.st_mode || opened.st_mtime!=after.st_mtime ||
            opened.st_ctime!=after.st_ctime || opened.st_nlink!=after.st_nlink))) {
        (void)close(descriptor);
        return PCEBoundHashFailure(failure,PC_BFR_UNSTABLE);
    }
    if (close(descriptor)!=0 && (failure!=NULL || beforeOpen!=NULL)) return PCEBoundHashFailure(failure,PC_BFR_IO);
    if (CC_SHA256_Final(digest, &context) != 1) return PCEBoundHashFailure(failure,PC_BFR_HOST_RESOURCE);
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    NSString *hash = [NSString stringWithUTF8String:hex];
    if (hash == nil) return PCEBoundHashFailure(failure,PC_BFR_HOST_RESOURCE);
    if (hashOut != NULL) *hashOut = hash;
    if (sizeOut != NULL) *sizeOut = totalRead;
    if (openedIdentity != NULL) *openedIdentity=opened;
    return YES;
}

static BOOL PCEBoundRegularFileSHA256AndSize(NSString *path,NSString **hashOut,unsigned long long *sizeOut)
{
    return PCEBoundRegularFileSHA256AndSizeWithFailure(path,hashOut,sizeOut,NULL,NULL,NULL);
}

/* The one bounded authority-plist reader.  RC579.10 efficiency diagnostics: the optional outputs split read time from parse time
 * and report the bytes read (used by the evidence-record funnel for its own slots and by the scope memo's byte budget).  The
 * reading, the size limit, the immutability of the result and the RC579.4 slot are unchanged. */
static NSDictionary *PCEReadBoundDictionaryPropertyListTimed(NSString *path, double *readSeconds, double *parseSeconds,
                                                             unsigned long long *bytesRead)
{
    NSTimeInterval hpStarted = [NSDate timeIntervalSinceReferenceDate];   /* RC579.4 diagnostics */
    NSData *data = PCEReadBoundRegularFileWithLimit(path, PCEMaximumAuthorityPlistBytes);
    NSTimeInterval hpRead = [NSDate timeIntervalSinceReferenceDate];
    id propertyList;
    if (readSeconds != NULL) *readSeconds = hpRead - hpStarted;
    if (parseSeconds != NULL) *parseSeconds = 0.0;
    if (bytesRead != NULL) *bytesRead = 0ULL;
    if (data == nil) return nil;
    propertyList = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (parseSeconds != NULL) *parseSeconds = [NSDate timeIntervalSinceReferenceDate] - hpRead;
    if (bytesRead != NULL) *bytesRead = (unsigned long long)[data length];
    PCHostPerfAdd(PC_HP_EPI_FILE_READ, [NSDate timeIntervalSinceReferenceDate] - hpStarted, (unsigned long long)[data length]);
    return ([propertyList isKindOfClass:[NSDictionary class]] ? propertyList : nil);
}

static NSDictionary *PCEReadBoundDictionaryPropertyList(NSString *path)
{
    return PCEReadBoundDictionaryPropertyListTimed(path, NULL, NULL, NULL);
}

static NSMutableDictionary *PCEReadBoundMutableDictionaryPropertyList(NSString *path)
{
    NSDictionary *propertyList = PCEReadBoundDictionaryPropertyList(path);
    if (propertyList == nil) return nil;
    return [NSMutableDictionary dictionaryWithDictionary:propertyList];
}

/* G5C12 N-1: the identity of one immutable evidence file, observed without following a link.  NO when the path cannot
 * be observed (absent, unreadable directory) or is not a regular file; the caller then requires the full proof. */
static BOOL PCEImmutableFileIdentityAtPath(NSString *path, pcei_file_identity *identity)
{
    struct stat st;
    if (identity == NULL) return NO;
    memset(identity, 0, sizeof(*identity));
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return NO;
    if (lstat([path fileSystemRepresentation], &st) != 0 || !S_ISREG(st.st_mode)) return NO;
    identity->device = (unsigned long long)st.st_dev;
    identity->inode = (unsigned long long)st.st_ino;
    identity->size = (unsigned long long)st.st_size;
    identity->mode = (unsigned long)st.st_mode;
    identity->mtime_sec = (long long)st.st_mtimespec.tv_sec;
    identity->mtime_nsec = (long long)st.st_mtimespec.tv_nsec;
    identity->ctime_sec = (long long)st.st_ctimespec.tv_sec;
    identity->ctime_nsec = (long long)st.st_ctimespec.tv_nsec;
    return YES;
}


/* IR1 D-04: list a retained record directory.  Absent (ENOENT) is valid empty history and returns an empty array; a path
 * that exists but is not a directory, or a directory that cannot be listed, returns nil (present but unreadable). */
static NSArray *PCERecordDirectoryListing(NSString *root)
{
    struct stat st;
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U) return nil;
    if (lstat([root fileSystemRepresentation], &st) != 0) return (errno == ENOENT ? [NSArray array] : nil);
    if (!S_ISDIR(st.st_mode)) return nil;
    return [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL];
}

/* IR1 D-04: a directory entry that is an authority record: a visible "<name>.plist".  Hidden entries (atomic-write
 * temporaries) and other names are not records and are never read as authority. */
static BOOL PCEIsAuthorityRecordName(NSString *file)
{
    return [file isKindOfClass:[NSString class]] && ![file hasPrefix:@"."] && [[file pathExtension] isEqualToString:@"plist"];
}

static NSString *PCEStatusVerified = @"VERIFIED";
static NSString *PCEStatusSupported = @"SUPPORTED";
static NSString *PCEStatusHypothesis = @"HYPOTHESIS";
static NSString *PCEStatusUnknown = @"UNKNOWN";
static NSString *PCEStatusDisproved = @"DISPROVED";
static NSString *PCEStatusSuperseded = @"SUPERSEDED";
static NSString *PCEStatusReopened = @"REOPENED";

static NSString *PCEWarningStaleDependency = @"STALE_DEPENDENCY";
static NSString *PCEWarningContaminatedEvidence = @"CONTAMINATED_EVIDENCE";
static NSString *PCEWarningContaminatedDependency = @"CONTAMINATED_DEPENDENCY";

/* Return 1 only after the exact equal projection and its directory entry are
 * durably confirmed, 0 when it needs rebuilding, and -1 on a raced or failed
 * confirmation.  An equal decoded object alone is not a publication proof. */
static int PCEConfirmEqualProjection(NSString *path, NSDictionary *expected, pcei_file_identity *confirmedIdentity)
{
    pcei_file_identity before, afterRead, afterSync;
    if (!PCEImmutableFileIdentityAtPath(path,&before)) {
        struct stat observed;
        return (lstat([path fileSystemRepresentation],&observed)!=0 && errno==ENOENT) ? 0 : -1;
    }
    NSData *bytes=PCEReadBoundRegularFileWithLimit(path,PCEMaximumAuthorityPlistBytes);
    if (bytes==nil) return -1;
    id decoded=[NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (![decoded isKindOfClass:[NSDictionary class]] || ![decoded isEqual:expected]) return 0;
    if (!PCEImmutableFileIdentityAtPath(path,&afterRead) || !PCEIFileIdentityEqual(&before,&afterRead) ||
        pc_df_sync_file([path fileSystemRepresentation])!=0 || pc_df_confirm_parent_directory([path fileSystemRepresentation])!=0) return -1;
    NSData *confirmed=PCEReadBoundRegularFileWithLimit(path,PCEMaximumAuthorityPlistBytes);
    if (confirmed==nil || ![bytes isEqualToData:confirmed] || !PCEImmutableFileIdentityAtPath(path,&afterSync) ||
        !PCEIFileIdentityEqual(&before,&afterSync)) return -1;
    if (confirmedIdentity!=NULL) *confirmedIdentity=afterSync;
    return 1;
}

static void PCEReplayWarningDescendants(NSString *root, NSString *warning, NSDictionary *dependents,
                                         NSMutableDictionary *warnings, NSMutableSet *visited)
{
    if ([visited containsObject:root]) return;
    [visited addObject:root];
    for (NSString *child in [dependents objectForKey:root]) {
        NSMutableSet *set=[warnings objectForKey:child];
        if (set!=nil) [set addObject:warning];
        PCEReplayWarningDescendants(child,warning,dependents,warnings,visited);
    }
}

static BOOL PCEValidPriorWarnings(id values)
{
    if (![values isKindOfClass:[NSArray class]]) return NO;
    NSSet *known=[NSSet setWithObjects:PCEWarningStaleDependency,PCEWarningContaminatedEvidence,PCEWarningContaminatedDependency,nil];
    NSMutableSet *seen=[NSMutableSet set];
    for (id value in values) {
        if (![value isKindOfClass:[NSString class]] || ![known containsObject:value] || [seen containsObject:value]) return NO;
        [seen addObject:value];
    }
    return YES;
}
static NSString *PCEEvidenceInvalidated = @"INVALIDATED";
static NSString *PCETransitionValidationAuthority = @"Pantheon Code";

/* G5C12-G5R1: declaration must precede its first use in -initWithStorageRoot:... for GCC 4.0. */
static NSString *PCEAuthorityMarkSchema = @"pantheon.epistemic.authority-hwm.v1";

static NSString *PCEErrorSupersededRequiresSuccessor = @"SUPERSEDED_REQUIRES_SUCCESSOR";
static NSString *PCEErrorReopenRequiresPriorRejection = @"REOPEN_REQUIRES_PRIOR_REJECTION";
static NSString *PCEErrorEvidenceIntegrityFailed = @"EVIDENCE_INTEGRITY_FAILED";
static NSString *PCEErrorSubjectHashMismatch = @"SUBJECT_HASH_MISMATCH";
static NSString *PCEErrorEvidenceReferenceNotFound = @"EVIDENCE_REFERENCE_NOT_FOUND";
static NSString *PCEErrorEvidenceInvalidationRequiresEvidence = @"EVIDENCE_INVALIDATION_REQUIRES_EVIDENCE";

static NSDictionary *PCEOKResult(NSString *action, NSDictionary *payload)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        (action != nil ? action : @"epistemic_ledger"), @"action",
        (payload != nil ? payload : [NSDictionary dictionary]), @"result",
        nil];
}

static BOOL PCESafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *identifier=(NSString *)value;
    if ([identifier length]==0U || [identifier hasPrefix:@"."]) return NO;
    if (![[identifier lastPathComponent] isEqualToString:identifier]) return NO;
    /* same allow-list ([A-Za-z0-9_-.:]) checked without constructing
       and inverting a fresh NSCharacterSet on every call.  This predicate runs
       for every node of every derived-authority traversal and every record
       validation; the per-call character-set pair was autoreleased into the
       caller's (turn) pool each time. */
    NSUInteger index, length=[identifier length];
    for (index=0U; index<length; index++) {
        unichar c=[identifier characterAtIndex:index];
        if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') ||
              c=='_' || c=='-' || c=='.' || c==':')) return NO;
    }
    return YES;
}

static BOOL PCEPathIsContainedByRoot(NSString *path, NSString *root)
{
    if (![path isKindOfClass:[NSString class]] || [path length]==0U ||
        ![root isKindOfClass:[NSString class]] || [root length]==0U) return NO;
    NSString *canonicalPath=[[[path stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *canonicalRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonicalPath isEqualToString:canonicalRoot]) return YES;
    return [canonicalPath hasPrefix:[canonicalRoot stringByAppendingString:@"/"]];
}

/* G5C16 R3 / RD-6 (provenance A.2 as amended by amend-provenance §3.2): the Epistemic Ledger's refusal family.  Thin
 * wrappers over PCRefusalDeclaration.h that supply the emitter (guards.tsv authority vocabulary EPISTEMIC_LEDGER).
 * Provenance and disposition are enum literals at every call site (G1); there is no other way to build a ledger refusal.
 * Every MODEL_* refusal a ledger method returns passes the authority-read rule L1 (-authorityReadRule:) first. */
static NSString *const PCELedgerEmitter = @"EPISTEMIC_LEDGER";

static NSDictionary *PCEModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(PCELedgerEmitter, code, provenance, disposition,
        (message != nil ? message : @"Epistemic ledger error."));
}

static NSDictionary *PCEEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(PCELedgerEmitter, code, disposition, (message != nil ? message : @"Epistemic ledger error."), facts);
}

static NSDictionary *PCEHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(PCELedgerEmitter, code, invariant, facts, (message != nil ? message : @"Epistemic ledger host fault."));
}

/* A host fault after this call wrote durable ledger state (provenance A.3): DECLARED with the record ids, ROLLED_BACK only
 * with a re-read proof in host_facts.rollback_proof, otherwise UNKNOWN. */
static NSDictionary *PCEHostFaultWithMutation(NSString *code, NSString *invariant, NSDictionary *facts, int mutation,
                                              NSArray *records, NSString *message)
{
    return PCRefusalHostWithMutation(PCELedgerEmitter, code, invariant, facts, mutation, records,
        (message != nil ? message : @"Epistemic ledger host fault."));
}

/* A later failed write may have landed; retain the proven records separately
 * while leaving mutation UNKNOWN for the unconfirmed effect. */
static NSDictionary *PCEAuthorityCommittedFailure(NSString *code, NSString *stage, NSArray *records, NSDictionary *facts,
                                                  NSString *message)
{
    NSDictionary *fault=PCEHostFaultWithMutation(code,stage,facts,PC_MUT_UNKNOWN,nil,
        (message != nil ? message : @"Epistemic ledger authority committed before a later persistence failure."));
    return PCRefusalWithExtras(PCRefusalAddingKnownEffects(fault,records,YES), [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        [NSNumber numberWithBool:YES], @"cache_refresh_required", nil]);
}

/* G5C16 S5/S6 (owner decision 9 Oct, Ledger): a mutator's refusal after -ensureAuthorityReady made owner recovery writes.  The
 * outer mutator method passes the refusal its body returned together with what the authority step committed (`recovery`: exact
 * identifiers) and whether any of its writes is unproven (`uncertain`).  Nothing recovered and nothing uncertain: the refusal is
 * returned unchanged (its own declaration stands).  Uncertain: UNKNOWN (PCRefusalHostWithMutation / PCRefusalRolledBack without
 * proof).  Otherwise DECLARED with the refusal's own records first and the recovery identifiers added once each, through the
 * canonical PCRefusalDeclared / PCRefusalHostWithMutation; provenance, disposition, invariant, facts and every extra key of the
 * original refusal are preserved.  A ROLLED_BACK original is declared DECLARED (its rollback proof covered only the body's own writes). */
static NSDictionary *PCELedgerResultWithMutationAfterRecovery(NSDictionary *result, NSArray *recovery, BOOL uncertain)
{
    NSString *code=[result objectForKey:@"code"], *error=[result objectForKey:@"error"], *message=error;
    int provenance=0, disposition=0, mutation=0;
    NSMutableArray *records=nil;
    NSMutableDictionary *extras=nil, *hostFacts=nil;
    if (![[result objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || [[result objectForKey:@"ok"] boolValue] ||
        ![code isKindOfClass:[NSString class]]) return result;
    if (!uncertain && [recovery count]==0U) return result;
    mutation=PCRefusalMutationOf(result);
    if (mutation==PC_MUT_UNKNOWN) return result;
    provenance=PCRefusalProvenanceOf(result);
    disposition=PCRefusalDispositionOf(result);
    if ([error isKindOfClass:[NSString class]] && [error hasPrefix:[code stringByAppendingString:@": "]])
        message=[error substringFromIndex:[code length]+2U];
    extras=[NSMutableDictionary dictionaryWithDictionary:result];
    [extras removeObjectForKey:@"rollback_proof"];
    if ([[result objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]]) {   /* a rollback proof covered only the body's own writes */
        hostFacts=[NSMutableDictionary dictionaryWithDictionary:[result objectForKey:@"host_facts"]];
        [hostFacts removeObjectForKey:@"rollback_proof"];
    }
    if (uncertain) {
        if (provenance==PC_PROV_HOST)
            return PCRefusalWithExtras(PCRefusalHostWithMutation(PCELedgerEmitter, code, [result objectForKey:@"invariant"], hostFacts,
                PC_MUT_UNKNOWN, nil, message), extras);
        return PCRefusalWithExtras(PCRefusalRolledBack(PCELedgerEmitter, code, provenance, disposition, nil, nil, nil, nil, message), extras);
    }
    records=[NSMutableArray array];
    if (mutation==PC_MUT_DECLARED && [[result objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]])
        [records addObjectsFromArray:[result objectForKey:@"mutation_records"]];
    {   NSEnumerator *re=[recovery objectEnumerator]; id rid=nil;
        while ((rid=[re nextObject])!=nil) if (![records containsObject:rid]) [records addObject:rid];
    }
    if (provenance==PC_PROV_HOST)
        return PCRefusalWithExtras(PCRefusalHostWithMutation(PCELedgerEmitter, code, [result objectForKey:@"invariant"], hostFacts,
            PC_MUT_DECLARED, records, message), extras);
    return PCRefusalWithExtras(PCRefusalDeclared(PCELedgerEmitter, code, provenance, disposition, records, message), extras);
}

/* host_facts for a ledger site: a stage name plus the identifiers/paths it names (never model prose). */
static NSDictionary *PCEFacts(NSString *stage, NSString *key, id value)
{
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
    if ([key isKindOfClass:[NSString class]] && value != nil) [facts setObject:value forKey:key];
    return facts;
}

/* ROLLED_BACK proof (provenance A.3): the removed path re-reads as absent. */
static BOOL PCERemoveWithProof(NSString *path, NSString **proof)
{
    struct stat st;
    const char *leaf;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) return NO;
    leaf = [path fileSystemRepresentation];
    if (leaf == NULL || (unlink(leaf) != 0 && errno != ENOENT)) return NO;
    if (pc_df_sync_parent_directory(leaf) != 0) return NO;
    if (lstat(leaf, &st) == 0 || errno != ENOENT) return NO;
    if (proof != NULL) *proof=[NSString stringWithFormat:@"parent synced and lstat(%@)=ENOENT after removal", path];
    return YES;
}

static NSString *PCESHA256ForData(NSData *data)
{
    if (data == nil) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static NSString *PCESHA256ForFile(NSString *path)
{
    NSString *hash = nil;
    if (!PCEBoundRegularFileSHA256AndSize(path, &hash, NULL)) return nil;
    return hash;
}


static NSString * const PCEVerificationPolicyAlways = @"ALWAYS";
static NSString * const PCEVerificationPolicyNever = @"NEVER";
static NSString * const PCEVerificationPolicyPriorEvidence = @"PRIOR_EVIDENCE";
static NSString * const PCEVerificationPolicyConcreteEvidence = @"CONCRETE_EVIDENCE";
static NSString * const PCEVerificationPolicyQualificationEvidence = @"QUALIFICATION_EVIDENCE";

/* evidence-kind authority policy is defined once here so
 * adding a new evidence kind cannot silently inherit a subject-binding or
 * verification policy merely because one scattered string allow-list was
 * forgotten.  Unknown kinds fail closed (no subject binding, never generic
 * verification eligible) until deliberately registered. */
static NSDictionary *PCEEvidenceKindPolicy(NSString *kind)
{
    static NSDictionary *policies = nil;
    if (policies == nil) {
        policies = [[NSDictionary alloc] initWithObjectsAndKeys:
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyAlways,@"verificationPolicy",@"Direct tool observation; downstream claim strength remains claim-specific.",@"reason",nil], @"TOOL_RESULT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyAlways,@"verificationPolicy",@"G5C7 (D7): host observation that a bounded-negative corpus frontier no longer matches its qualification.",@"reason",nil], @"CORPUS_FRONTIER_OBSERVATION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyAlways,@"verificationPolicy",@"Explicit human observation retained as evidence.",@"reason",nil], @"HUMAN_CONFIRMATION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"REGULAR_FILE_SHA256_V1",@"subjectIdentity",PCEVerificationPolicyAlways,@"verificationPolicy",@"Imported regular-file bytes are independently rebound by the ledger.",@"reason",nil], @"ARTIFACT_IMPORT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"REGULAR_FILE_SHA256_V1",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"A candidate is a copy of a workspace file bound by identity (independently rebound by the ledger); like repair and reconstruction candidates it is a construction artifact, not an observation of the target, so it never grants verification authority (Rev5, Haiku F4-002; A6). It remains citable evidence.",@"reason",nil], @"CANDIDATE_ARTIFACT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"TREE_MANIFEST_V1",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Offline repair candidates are identity-bound construction artifacts, not positive verification authority merely because they exist.",@"reason",nil], @"REPAIR_CANDIDATE_ARTIFACT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"TREE_MANIFEST_V1",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Evidence-Bound Reconstruction source candidates are offline construction artifacts; existence/compilation never grants behavioural verification.",@"reason",nil], @"RECONSTRUCTION_CANDIDATE_ARTIFACT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyPriorEvidence,@"verificationPolicy",@"Experiment authority is inherited only from current verification-eligible prior evidence.",@"reason",nil], @"EXPERIMENT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyConcreteEvidence,@"verificationPolicy",@"Verification Basis authority is derived only from its current concrete evidence set.",@"reason",nil], @"VERIFICATION_BASIS",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyQualificationEvidence,@"verificationPolicy",@"Experimental tool output is eligible only through its qualification evidence.",@"reason",nil], @"EXPERIMENTAL_TOOL_OUTPUT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Finite-corpus search coverage is typed bounded-negative authority, never generic positive verification.",@"reason",nil], @"SEARCH_COVERAGE",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Negative claim qualification is typed bounded-negative authority, never generic positive verification.",@"reason",nil], @"NEGATIVE_CLAIM_QUALIFICATION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Engineering exhaustion is a typed closure object rather than generic positive evidence.",@"reason",nil], @"ENGINEERING_FRONTIER_EXHAUSTION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Capability request records a product boundary rather than scientific verification.",@"reason",nil], @"CAPABILITY_REQUEST",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Capability-request commit is control-plane authority, not scientific verification.",@"reason",nil], @"CAPABILITY_REQUEST_COMMIT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Acquisition route exhaustion is typed acquisition authority.",@"reason",nil], @"ACQUISITION_ROUTE_EXHAUSTION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Acquisition capability exhaustion is typed acquisition authority.",@"reason",nil], @"ACQUISITION_CAPABILITY_EXHAUSTION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Hypothesis relation records graph structure rather than verification.",@"reason",nil], @"HYPOTHESIS_RELATION",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"Tool evidence reconciliation commit is control-plane authority.",@"reason",nil], @"TOOL_EVIDENCE_RECONCILIATION_COMMIT",
            [NSDictionary dictionaryWithObjectsAndKeys:@"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",@"User-test records remain typed runtime/test evidence and are not generic positive verification by kind alone.",@"reason",nil], @"USER_TEST",
            [NSDictionary dictionaryWithObjectsAndKeys:@"REGULAR_FILE_SHA256_V1",@"subjectIdentity",PCEVerificationPolicyAlways,@"verificationPolicy",@"Rev6.5 R65-06: a packet-bound target-side path observation (the retained probe record, rebound by SHA-256: integrity and self-consistency with the packet's own digests, not protection against a compromised or untruthful target). It supports only the bounded statement it records: this exact path was shown absent by lstat, without following links, in this acquisition packet. It is not a general absence claim, says nothing about other paths or times, and never decides a conclusion; downstream claim strength remains the model's.",@"reason",nil], @"TARGET_PATH_OBSERVATION",
            nil];
    }
    NSDictionary *policy=[policies objectForKey:kind];
    if (policy != nil) return policy;
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"NONE",@"subjectIdentity",PCEVerificationPolicyNever,@"verificationPolicy",
        @"Unregistered evidence kind fails closed until its authority policy is explicitly declared.",@"reason",nil];
}

/* DERIVED_AUTHORITY_PREMISE_REGISTRY.
 * The premises from which an evidence kind derives its authority, declared
 * once beside PCEEvidenceKindPolicy.  PRIOR/CONCRETE/QUALIFICATION verification
 * policies above compute verificationEligible from exactly these references at
 * creation time; this registry lets consumers re-derive currentness from the
 * same premises instead of trusting that creation-time snapshot.  Negative
 * claim qualification is registered with its complete finite-corpus
 * dependency set.  Returns nil when a declared premise field is malformed
 * (fail closed); an empty array when the kind has no derived premises. */
static void PCEAppendPremiseReferences(NSMutableArray *out, id value, BOOL *malformed)
{
    if (value == nil) return;
    if (![value isKindOfClass:[NSArray class]]) { *malformed = YES; return; }
    NSEnumerator *e = [(NSArray *)value objectEnumerator]; id ref = nil;
    while ((ref = [e nextObject]) != nil) {
        if (![ref isKindOfClass:[NSString class]] || [(NSString *)ref length] == 0U) { *malformed = YES; return; }
        if (![out containsObject:ref]) [out addObject:ref];
    }
}

static NSArray *PCEDerivedAuthorityPremiseReferences(NSDictionary *record)
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSString *kind = ([[record objectForKey:@"kind"] isKindOfClass:[NSString class]] ? [[record objectForKey:@"kind"] uppercaseString] : @"");
    NSDictionary *details = ([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"details"] : [NSDictionary dictionary]);
    NSMutableArray *premises = [NSMutableArray array];
    BOOL malformed = NO;
    if ([kind isEqualToString:@"VERIFICATION_BASIS"]) {
        PCEAppendPremiseReferences(premises, [details objectForKey:@"concrete_evidence_refs"], &malformed);
    } else if ([kind isEqualToString:@"EXPERIMENT"]) {
        PCEAppendPremiseReferences(premises, [details objectForKey:@"priorEvidenceReferences"], &malformed);
    } else if ([kind isEqualToString:@"EXPERIMENTAL_TOOL_OUTPUT"]) {
        if ([[details objectForKey:@"toolName"] isEqual:@"binary_lab_request_kext_decompilation"] &&
            [[details objectForKey:@"pharosSchemaVersion"] isEqual:[NSNumber numberWithInt:1]]) {
            id source=[details objectForKey:@"sourceEvidenceReferences"];
            if (![source isKindOfClass:[NSArray class]] || [source count]!=1U) malformed=YES;
            else PCEAppendPremiseReferences(premises,source,&malformed);
        } else PCEAppendPremiseReferences(premises, [details objectForKey:@"qualificationEvidenceReferences"], &malformed);
    } else if ([kind isEqualToString:@"NEGATIVE_CLAIM_QUALIFICATION"]) {
        PCEAppendPremiseReferences(premises, [details objectForKey:@"search_coverage_evidence_refs"], &malformed);
        PCEAppendPremiseReferences(premises, [details objectForKey:@"concrete_evidence_refs"], &malformed);
        id rows = [details objectForKey:@"candidate_dispositions"];
        if (rows != nil && ![rows isKindOfClass:[NSArray class]]) malformed = YES;
        NSEnumerator *re = ([rows isKindOfClass:[NSArray class]] ? [(NSArray *)rows objectEnumerator] : nil); id row = nil;
        while (!malformed && (row = [re nextObject]) != nil) {
            if (![row isKindOfClass:[NSDictionary class]]) { malformed = YES; break; }
            PCEAppendPremiseReferences(premises, [(NSDictionary *)row objectForKey:@"evidence_refs"], &malformed);
        }
    }
    return (malformed ? nil : premises);
}

/* G5C12 N-2: recency keys from derived projection entries (CurrentState / CurrentEvidenceState).  The ordinal is the
 * durable authority-store ordinal; the date is the entry's durable record date (`dateKey`). */
static pcei_recency_key PCERecencyKeyForEntry(NSString *identifier, NSDictionary *entry, int tier, NSString *dateKey)
{
    pcei_recency_key key;
    id ordinal = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"authorityStoreOrdinal"] : nil);
    id date = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:dateKey] : nil);
    key.tier = tier;
    key.ordinal = ([ordinal isKindOfClass:[NSNumber class]] ? [(NSNumber *)ordinal unsignedLongLongValue] : 0ULL);
    key.recorded_at = ([date isKindOfClass:[NSDate class]] ? [(NSDate *)date timeIntervalSinceReferenceDate] : 0.0);
    key.identifier = ([identifier isKindOfClass:[NSString class]] ? [identifier UTF8String] : "");
    return key;
}

static NSInteger PCEOrderingFromCore(int order)
{
    return (order < 0) ? NSOrderedAscending : (order > 0 ? NSOrderedDescending : NSOrderedSame);
}

/* Working State: tier 0 = dependency-relevant (context "tier0" set), tier 1 = every other state item. */
static NSInteger PCEWorkingStateRecencyCompare(id left, id right, void *context)
{
    NSDictionary *entries = [(NSDictionary *)context objectForKey:@"entries"];
    NSSet *tier0 = [(NSDictionary *)context objectForKey:@"tier0"];
    pcei_recency_key a = PCERecencyKeyForEntry(left, [entries objectForKey:left], [tier0 containsObject:left] ? 0 : 1, @"updatedAt");
    pcei_recency_key b = PCERecencyKeyForEntry(right, [entries objectForKey:right], [tier0 containsObject:right] ? 0 : 1, @"updatedAt");
    return PCEOrderingFromCore(PCEIRecencyOrder(&a, &b));
}

/* latestEvidence: creation recency (an invalidation does not make old evidence "latest"). */
static NSInteger PCEEvidenceRecencyCompare(id left, id right, void *context)
{
    NSDictionary *entries = [(NSDictionary *)context objectForKey:@"entries"];
    pcei_recency_key a = PCERecencyKeyForEntry(left, [entries objectForKey:left], 0, @"createdAt");
    pcei_recency_key b = PCERecencyKeyForEntry(right, [entries objectForKey:right], 0, @"createdAt");
    return PCEOrderingFromCore(PCEIRecencyOrder(&a, &b));
}

/* Oldest-first enumerations consume the same durable recency authority as
 * working-state projection. In particular, reverseObjectEnumerator must visit
 * the most recently committed evidence first, not the largest UUID filename. */
static NSInteger PCEEvidenceChronologicalCompare(id left, id right, void *context)
{
    return -PCEEvidenceRecencyCompare(left, right, context);
}

/* AUTHORITY_RECORD_SUMMARY.
 * Derived-authority traversal, kind scans and history replay need only the
 * immutable, already-validated facts below - never the (arbitrarily large,
 * deeply nested) tool-result `details` graph.  A summary is produced ONLY from a
 * record that passed validatedEvidenceRecordForIdentifier: (identity, schema,
 * investigation binding, evidence-object SHA-256 and size), so it carries exactly
 * the same authority as the record it was cut from.  Malformed premises are
 * preserved as NSNull so traversal still fails closed with MALFORMED_PREMISES. */
static NSString * const PCEAuthoritySummaryPremisesKey = @"__pceDerivedAuthorityPremiseReferences";

static NSDictionary *PCEAuthorityRecordSummary(NSDictionary *record)
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSArray *premises = PCEDerivedAuthorityPremiseReferences(record);
    id kind = [record objectForKey:@"kind"];
    id eligible = [record objectForKey:@"verificationEligible"];
    id created = [record objectForKey:@"createdAt"];
    NSMutableDictionary *summary = [NSMutableDictionary dictionaryWithCapacity:6U];
    if (kind != nil) [summary setObject:kind forKey:@"kind"];
    if (eligible != nil) [summary setObject:eligible forKey:@"verificationEligible"];
    if (created != nil) [summary setObject:created forKey:@"createdAt"];
    if ([[record objectForKey:@"authorityStoreOrdinal"] isKindOfClass:[NSNumber class]])   /* G5C12 N-2 */
        [summary setObject:[record objectForKey:@"authorityStoreOrdinal"] forKey:@"authorityStoreOrdinal"];
    [summary setObject:(premises != nil ? (id)[NSArray arrayWithArray:premises] : (id)[NSNull null])
                forKey:PCEAuthoritySummaryPremisesKey];
    return summary;
}

/* Scope this producer's public-web qualification without rewriting its record. */
static BOOL PCEIsPublicWebToolResult(NSString *kind, NSDictionary *details)
{
    return [kind isEqual:@"TOOL_RESULT"] && [details isKindOfClass:[NSDictionary class]] &&
        [[details objectForKey:@"toolName"] isEqual:@"binary_lab_capture_web_evidence"];
}

/* Incomplete operations (20 Dec 2026): a command that did not finish in a confirmed state, with an unknown outcome, stays
 * a readable, citable record of what happened but is never admitted to verification (same exclusion as public-web results,
 * applied at creation and on read, so it also covers records created before this rule).  A command that ran to a known
 * outcome, including a failing test, is unaffected. */
static BOOL PCEIsIncompleteCommandToolResult(NSString *kind, NSDictionary *details)
{
    id envelope=([details isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"result"] : nil);
    id code=([envelope isKindOfClass:[NSDictionary class]] ? [envelope objectForKey:@"code"] : nil), run=nil;
    BOOL incomplete;
    if (![kind isEqual:@"TOOL_RESULT"] || ![[details objectForKey:@"toolName"] isEqual:@"run_command"] || ![envelope isKindOfClass:[NSDictionary class]] ||
        ![[envelope objectForKey:@"ok"] isEqual:[NSNumber numberWithBool:NO]] || PCRefusalMutationOf(envelope)!=PC_MUT_UNKNOWN) return NO;
    incomplete=[[NSArray arrayWithObjects:@"COMMAND_PROCESS_SETTLEMENT_UNCONFIRMED",@"COMMAND_OUTPUT_CAPTURE_INCOMPLETE",@"COMMAND_IDENTITY_RESERVATION_FAILED",nil] containsObject:code];
    if (!incomplete && [code isEqual:@"COMMAND_HOST_OPERATION_FAILED"]) {
        /* Only its final audit failed: eligible only when the runner's own status says the run completed with a known
         * outcome and whole capture (COMPLETED_CLEAN or COMPLETED_NONZERO, so a failing test keeps its eligibility). */
        run=[envelope objectForKey:@"execution_effective_status"];
        incomplete=!([run isEqual:@"COMPLETED_CLEAN"] || [run isEqual:@"COMPLETED_NONZERO"]);
    }
    return incomplete;
}

/* This is a disposable read summary, not the on-disk W04 authority summary. */
static NSDictionary *PCEAuthorityReadSummary(NSDictionary *record)
{
    NSDictionary *base=PCEAuthorityRecordSummary(record), *details=[record objectForKey:@"details"];
    NSDictionary *envelope, *payload;
    NSMutableDictionary *bounded, *result, *observation, *summary;
    id ok;
    if (base==nil || !PCEIsPublicWebToolResult([record objectForKey:@"kind"],details)) return base;
    envelope=[details objectForKey:@"result"];
    payload=([envelope isKindOfClass:[NSDictionary class]] ? [envelope objectForKey:@"result"] : nil);
    bounded=[NSMutableDictionary dictionaryWithObject:@"binary_lab_capture_web_evidence" forKey:@"toolName"];
    result=[NSMutableDictionary dictionary]; observation=[NSMutableDictionary dictionary];
    ok=([envelope isKindOfClass:[NSDictionary class]] ? [envelope objectForKey:@"ok"] : nil);
    if ([ok isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)ok)==CFBooleanGetTypeID()) [result setObject:ok forKey:@"ok"];
    if ([payload isKindOfClass:[NSDictionary class]]) {
        id fetch=[payload objectForKey:@"capturedFetch"];
        id truncated=([fetch isKindOfClass:[NSDictionary class]] ? [fetch objectForKey:@"truncated"] : nil);
        for (NSString *key in [NSArray arrayWithObjects:@"evidenceClass",@"sourceAuthority",nil]) {
            id value=[payload objectForKey:key];
            if (([value isKindOfClass:[NSString class]] && [value length]<=128U) ||
                ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID())) [observation setObject:value forKey:key];
        }
        if ([truncated isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)truncated)==CFBooleanGetTypeID()) {
            [observation setObject:[NSDictionary dictionaryWithObject:truncated forKey:@"truncated"] forKey:@"capturedFetch"];
            [observation setObject:[NSNumber numberWithBool:![truncated boolValue]] forKey:@"complete"];
        }
        [result setObject:observation forKey:@"result"];
    }
    [bounded setObject:result forKey:@"result"];
    summary=[NSMutableDictionary dictionaryWithDictionary:base];
    [summary setObject:bounded forKey:@"details"];
    return summary;
}

static NSArray *PCEPremisesForAuthorityRecord(NSDictionary *record)
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    id summarized = [record objectForKey:PCEAuthoritySummaryPremisesKey];
    if (summarized != nil) return ([summarized isKindOfClass:[NSArray class]] ? (NSArray *)summarized : nil);
    return PCEDerivedAuthorityPremiseReferences(record);
}


/* DERIVED_AUTHORITY_TRAVERSAL_POLICY (replaces the undocumented
 * recursion-depth cut-off of 16).
 *   - No depth limit: the premise graph is walked iteratively with an
 *     explicit stack, so a legitimately long derivation chain is evaluated
 *     exactly and cannot overflow a (small) thread stack on the target.
 *   - Budget: at most PCEDerivedAuthorityDefaultPremiseBudget DISTINCT evidence
 *     objects (the evaluated object included) are examined per evaluation.
 *     Exceeding it FAILS CLOSED with status PREMISE_BUDGET_EXCEEDED - the
 *     object is treated as not current, never as current.  The status is
 *     diagnosable through derivedAuthorityAssessmentForEvidenceIdentifier:.
 *   - Recovery from a budget failure is ordinary requalification: mint a new
 *     Verification Basis / experiment whose premises are direct observations,
 *     which re-roots the derivation.  Nothing is deleted or rewritten.
 *   - A premise cycle cannot be created live (every premise must already exist
 *     when its dependant is recorded); if one is found it fails closed
 *     (PREMISE_CYCLE).
 * The same policy governs the premise-closure enumeration used for
 * contamination roots and the live-corpus fence. */
static NSString * const PCEDerivedAuthorityTraversalPolicy = @"DERIVED_AUTHORITY_TRAVERSAL_POLICY_V1";
static const unsigned int PCEDerivedAuthorityDefaultPremiseBudget = 65536U;

/* instrument calibration registry.  This is intentionally machine-owned
 * and separate from model prose.  Status semantics are deliberately strict:
 * CALIBRATED/PARTIALLY_CALIBRATED require independent known-ground-truth controls;
 * CONFORMANCE_TESTED means implementation/epistemic-ceiling behaviour has been
 * exercised but measurement accuracy has not been independently calibrated; and
 * UNCALIBRATED means the result must not become new generic verification basis.
 * source review alone never upgrades an instrument to PARTIALLY_CALIBRATED. */
/* BINARY_LAB_INSTRUMENT_REPAIR_REBIND.
 * The 2026-09-23 Binary Lab instrument repair changes measurement semantics
 * across multiple scientific instruments.
 * Existing evidence remains retained/provenanced; calibration-gated authority
 * requires re-measurement/requalification under this generation. */
static NSString * const PCEInstrumentCalibrationGeneration = @"INSTRUMENT_CALIBRATION_V2_BINARY_LAB_REPAIR_2026_09_23";
static NSString * const PCEInstrumentCalibrationImplementationFingerprint = @"3c6d649e70fb1fa60aab712496ba357a2e5237175442bed1b1950f21f63cd0c1";

static NSDictionary *PCEInstrumentCalibrationPolicy(NSString *toolName)
{
    static NSDictionary *policies=nil;
    if (policies==nil) {
#define PCE_CAL_POLICY(status,profile,ceiling) [NSDictionary dictionaryWithObjectsAndKeys:\
            [NSNumber numberWithBool:YES],@"scientificInstrument",status,@"calibrationStatus",\
            profile,@"calibrationProfileIdentifier",ceiling,@"authorityCeiling",\
            PCEInstrumentCalibrationImplementationFingerprint,@"implementationFingerprint",\
            @"GATE_A_2026_09_21_PLUS_BINARY_LAB_INSTRUMENT_AUDIT_2026_09_23",@"auditBasis",nil]
        policies=[[NSDictionary alloc] initWithObjectsAndKeys:
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_kext_link_closure",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"IMPLEMENTATION_CONFORMANCE_ONLY"),@"binary_lab_analyze_kext_loader_decision",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_kext_symbol_usage",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_classify_kext_unsatisfied_symbols",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_compare_symbol_sets",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"IMPLEMENTATION_CONFORMANCE_ONLY"),@"binary_lab_compare_kexts",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"binary_lab_inventory_macho_tree",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_macho_linkedit",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_macho_symbols",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_objc_uniquing",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_macho_fixups",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_ppc_metadata_correspondence",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_ppc_standalone_correspondence",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"binary_lab_large_memory_compare",
            PCE_CAL_POLICY(@"PARTIALLY_CALIBRATED",@"PPC_SEMANTIC_CALIBRATION_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_compare_ppc_code_semantics",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"binary_lab_reconstruct_ppc_call_graph",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"IMPLEMENTATION_CONFORMANCE_ONLY"),@"binary_lab_inspect_debug_material",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_inspect_archive_package",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_dyld_load_topology",
            PCE_CAL_POLICY(@"PARTIALLY_CALIBRATED",@"RUNTIME_TRACE_ALIGNMENT_CALIBRATION_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_execution_scope",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"binary_lab_inspect_core_dump",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"binary_lab_classify_ppc_failure_observation",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"IMPLEMENTATION_CONFORMANCE_ONLY"),@"binary_lab_compare_environment_state",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"CORROBORATING_ONLY_NOT_IMPLEMENTATION_IDENTITY"),@"binary_lab_compare_cross_architecture_role",
            PCE_CAL_POLICY(@"UNCALIBRATED",@"NONE",@"DISCOVERY_ONLY_UNTIL_ATTRIBUTED"),@"binary_lab_analyze_concurrency_topology",
            PCE_CAL_POLICY(@"PARTIALLY_CALIBRATED",@"LOCK_ORDER_CALIBRATION_V1",@"BOUNDED_DECLARED_CLAIMS_ONLY"),@"binary_lab_analyze_lock_order",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"COMPARATIVE_ONLY_NO_UNIVERSAL_SEQUENCE"),@"binary_lab_analyze_mmio_dma_ordering",
            PCE_CAL_POLICY(@"CONFORMANCE_TESTED",@"GATE_A_CONFORMANCE_V1",@"ABSTRACT_MODEL_ONLY_NOT_REAL_DRIVER_PROOF"),@"binary_lab_model_check_interleavings",
            nil];
#undef PCE_CAL_POLICY
    }
    NSDictionary *base=([toolName isKindOfClass:[NSString class]] ? [policies objectForKey:toolName] : nil);
    if (base==nil) return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO],@"scientificInstrument",@"NOT_APPLICABLE",@"calibrationStatus",
        @"NONE",@"calibrationProfileIdentifier",@"NON_SCIENTIFIC_TOOL_RESULT",@"authorityCeiling",
        PCEInstrumentCalibrationGeneration,@"registryGeneration",@"",@"implementationFingerprint",@"",@"policyFingerprint",nil];
    NSString *status=[base objectForKey:@"calibrationStatus"];
    NSString *profile=[base objectForKey:@"calibrationProfileIdentifier"];
    NSString *ceiling=[base objectForKey:@"authorityCeiling"];
    NSString *implementationFingerprint=[base objectForKey:@"implementationFingerprint"];
    NSString *canonical=[NSString stringWithFormat:@"%@|%@|%@|%@|%@|%@",PCEInstrumentCalibrationGeneration,
        toolName,(status!=nil?status:@""),(profile!=nil?profile:@""),(ceiling!=nil?ceiling:@""),
        (implementationFingerprint!=nil?implementationFingerprint:@"")];
    NSString *fingerprint=PCESHA256ForData([canonical dataUsingEncoding:NSUTF8StringEncoding]);
    NSMutableDictionary *resolved=[NSMutableDictionary dictionaryWithDictionary:base];
    [resolved setObject:PCEInstrumentCalibrationGeneration forKey:@"registryGeneration"];
    [resolved setObject:(fingerprint!=nil?fingerprint:@"") forKey:@"policyFingerprint"];
    [resolved setObject:toolName forKey:@"toolName"];
    return resolved;
}

static BOOL PCEInstrumentCalibrationBindingMatchesCurrentPolicy(NSDictionary *record)
{
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"kind"] isEqualToString:@"TOOL_RESULT"]) return YES;
    NSDictionary *details=([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"details"] : nil);
    NSString *toolName=[details objectForKey:@"toolName"];
    NSDictionary *policy=PCEInstrumentCalibrationPolicy(toolName);
    if (![[policy objectForKey:@"scientificInstrument"] boolValue]) return YES;
    NSDictionary *binding=([[record objectForKey:@"instrumentCalibrationBinding"] isKindOfClass:[NSDictionary class]] ?
        [record objectForKey:@"instrumentCalibrationBinding"] :
        ([[details objectForKey:@"instrumentCalibrationBinding"] isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"instrumentCalibrationBinding"] : nil));
    /* Evidence with no calibration binding remains provenance-current, but is explicitly
     * unbound for any authority path that requires calibrated instrumentation.
     * New bound evidence must track the current registry fingerprint exactly. */
    if (binding==nil) return YES;
    NSString *boundFingerprint=[binding objectForKey:@"policyFingerprint"];
    NSString *currentFingerprint=[policy objectForKey:@"policyFingerprint"];
    return ([boundFingerprint isKindOfClass:[NSString class]] && [boundFingerprint length]>0U &&
        [currentFingerprint isKindOfClass:[NSString class]] &&
        [boundFingerprint caseInsensitiveCompare:currentFingerprint]==NSOrderedSame);
}

static BOOL PCEHistoricalCalibrationBindingConsistent(NSDictionary *record)
{
    NSDictionary *details=([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"details"] : nil);
    id top=[record objectForKey:@"instrumentCalibrationBinding"], nested=[details objectForKey:@"instrumentCalibrationBinding"];
    NSDictionary *binding=([top isKindOfClass:[NSDictionary class]] ? top : ([nested isKindOfClass:[NSDictionary class]] ? nested : nil));
    if (binding==nil || (top!=nil && nested!=nil && ![top isEqual:nested])) return NO;
    NSString *tool=[details objectForKey:@"toolName"], *boundTool=[binding objectForKey:@"toolName"];
    NSArray *keys=[NSArray arrayWithObjects:@"registryGeneration",@"calibrationStatus",@"calibrationProfileIdentifier",@"authorityCeiling",@"implementationFingerprint",@"policyFingerprint",nil];
    for (NSString *key in keys) { id value=[binding objectForKey:key]; if (![value isKindOfClass:[NSString class]] || [value length]==0U) return NO; }
    id scientific=[binding objectForKey:@"scientificInstrument"];
    if (![tool isKindOfClass:[NSString class]] || ![tool isEqual:boundTool] || ![scientific isKindOfClass:[NSNumber class]] || ![scientific boolValue]) return NO;
    NSString *canonical=[NSString stringWithFormat:@"%@|%@|%@|%@|%@|%@",[binding objectForKey:@"registryGeneration"],tool,
        [binding objectForKey:@"calibrationStatus"],[binding objectForKey:@"calibrationProfileIdentifier"],
        [binding objectForKey:@"authorityCeiling"],[binding objectForKey:@"implementationFingerprint"]];
    NSString *fingerprint=PCESHA256ForData([canonical dataUsingEncoding:NSUTF8StringEncoding]);
    return (fingerprint!=nil && [fingerprint caseInsensitiveCompare:[binding objectForKey:@"policyFingerprint"]]==NSOrderedSame);
}

static void PCETreeHashUpdateU64(CC_SHA256_CTX *context, unsigned long long value)
{
    unsigned char bytes[8]; unsigned int i;
    for (i=0U;i<8U;i++) bytes[7U-i]=(unsigned char)((value>>(i*8U))&0xffU);
    (void)CC_SHA256_Update(context,bytes,8U);
}

static void PCETreeHashUpdateU32(CC_SHA256_CTX *context, unsigned int value)
{
    unsigned char bytes[4];
    bytes[0]=(unsigned char)((value>>24)&0xffU); bytes[1]=(unsigned char)((value>>16)&0xffU);
    bytes[2]=(unsigned char)((value>>8)&0xffU); bytes[3]=(unsigned char)(value&0xffU);
    (void)CC_SHA256_Update(context,bytes,4U);
}

static BOOL PCETreeHashUpdateBytes(CC_SHA256_CTX *context, const void *bytes, unsigned long long length)
{
    const unsigned char *cursor=(const unsigned char *)bytes;
    unsigned long long remaining=length;
    while (remaining>0ULL) {
        CC_LONG chunk=(remaining>(unsigned long long)(1024U*1024U) ? (CC_LONG)(1024U*1024U) : (CC_LONG)remaining);
        if (CC_SHA256_Update(context,cursor,chunk)!=1) return NO;
        cursor += chunk; remaining -= (unsigned long long)chunk;
    }
    return YES;
}

static BOOL PCETreeHashUpdatePath(CC_SHA256_CTX *context, NSString *relativePath)
{
    NSData *utf8=[relativePath dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if (utf8==nil) return NO;
    PCETreeHashUpdateU64(context,(unsigned long long)[utf8 length]);
    return PCETreeHashUpdateBytes(context,[utf8 bytes],(unsigned long long)[utf8 length]);
}

static BOOL PCETreeStatStable(const struct stat *before, const struct stat *after)
{
    return (before->st_dev==after->st_dev && before->st_ino==after->st_ino &&
            before->st_mode==after->st_mode && before->st_size==after->st_size &&
            before->st_mtime==after->st_mtime && before->st_ctime==after->st_ctime &&
            before->st_nlink==after->st_nlink);
}

static BOOL PCEUpdateTreeManifestAtPath(NSString *absolutePath,
                                        NSString *relativePath,
                                        CC_SHA256_CTX *context,
                                        unsigned long long *entryCount,
                                        unsigned long long *regularBytes,
                                        NSString **failure,
                                        pc_bfr_failure *readFailure)
{
    struct stat before, after;
    if (lstat([absolutePath fileSystemRepresentation],&before)!=0) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_LSTAT_FAILED"; return PCEBoundHashFailure(readFailure,pc_bfr_failure_for_lstat_errno(errno));
    }
    if (*entryCount>=100000ULL) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_ENTRY_LIMIT_EXCEEDED"; return PCEBoundHashFailure(readFailure,PC_BFR_OVER_LIMIT);
    }
    (*entryCount)++;

    unsigned char typeByte=0U;
    if (S_ISDIR(before.st_mode)) typeByte='D';
    else if (S_ISREG(before.st_mode)) typeByte='F';
    else if (S_ISLNK(before.st_mode)) typeByte='L';
    else { if (failure!=NULL) *failure=@"TREE_MANIFEST_UNSUPPORTED_NODE_TYPE"; return PCEBoundHashFailure(readFailure,PC_BFR_NOT_REGULAR); }
    if (CC_SHA256_Update(context,&typeByte,1U)!=1 || !PCETreeHashUpdatePath(context,relativePath)) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_HASH_UPDATE_FAILED"; return PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE);
    }
    PCETreeHashUpdateU32(context,(unsigned int)(before.st_mode & 07777U));

    if (S_ISREG(before.st_mode)) {
        NSString *fileHash=nil; unsigned long long fileSize=0ULL; struct stat opened;
        /* Bind the existing metadata to the opened file, then retain that
         * snapshot across hashing and the final path check. Opening alone may
         * advance ctime; an actual change during the read is still rejected. */
        if (!PCEBoundRegularFileSHA256AndSizeWithFailure(absolutePath,&fileHash,&fileSize,readFailure,&before,&opened) || fileHash==nil) {
            if (failure!=NULL) *failure=@"TREE_MANIFEST_FILE_HASH_FAILED"; return NO;
        }
        int statResult=lstat([absolutePath fileSystemRepresentation],&after);
        if (statResult!=0 || !PCETreeStatStable(&opened,&after)) {
            if (failure!=NULL) *failure=@"TREE_MANIFEST_FILE_CHANGED";
            return PCEBoundHashFailure(readFailure,statResult!=0 ? pc_bfr_failure_for_lstat_errno(errno) : PC_BFR_UNSTABLE);
        }
        NSData *hashBytes=[fileHash dataUsingEncoding:NSASCIIStringEncoding];
        PCETreeHashUpdateU64(context,fileSize);
        if (hashBytes==nil || !PCETreeHashUpdateBytes(context,[hashBytes bytes],(unsigned long long)[hashBytes length])) {
            if (failure!=NULL) *failure=@"TREE_MANIFEST_HASH_UPDATE_FAILED"; return PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE);
        }
        *regularBytes += fileSize;
        return YES;
    }

    if (S_ISLNK(before.st_mode)) {
        char target[PATH_MAX+1]; ssize_t count=readlink([absolutePath fileSystemRepresentation],target,PATH_MAX);
        if (count<0 || count>PATH_MAX) { if (failure!=NULL) *failure=@"TREE_MANIFEST_READLINK_FAILED"; return PCEBoundHashFailure(readFailure,count<0 ? pc_bfr_failure_for_lstat_errno(errno) : PC_BFR_RANGE); }
        int statResult=lstat([absolutePath fileSystemRepresentation],&after);
        if (statResult!=0 || !PCETreeStatStable(&before,&after)) {
            if (failure!=NULL) *failure=@"TREE_MANIFEST_SYMLINK_CHANGED";
            return PCEBoundHashFailure(readFailure,statResult!=0 ? pc_bfr_failure_for_lstat_errno(errno) : PC_BFR_UNSTABLE);
        }
        PCETreeHashUpdateU64(context,(unsigned long long)count);
        if (!PCETreeHashUpdateBytes(context,target,(unsigned long long)count)) {
            if (failure!=NULL) *failure=@"TREE_MANIFEST_HASH_UPDATE_FAILED"; return PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE);
        }
        return YES;
    }

    NSError *readError=nil;
    NSArray *children=(readFailure!=NULL ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:absolutePath error:&readError] :
        [[NSFileManager defaultManager] directoryContentsAtPath:absolutePath]);
    if (children==nil) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_DIRECTORY_LIST_FAILED";
        /* The typed companion consumes the filesystem error itself; old
         * callers keep the original tree API and Boolean semantics. */
        NSError *cause=readError;
        for (unsigned depth=0U;depth<4U && cause!=nil && ![[cause domain] isEqual:NSPOSIXErrorDomain];depth++) {
            id underlying=[[cause userInfo] objectForKey:NSUnderlyingErrorKey];
            cause=([underlying isKindOfClass:[NSError class]] ? underlying : nil);
        }
        return PCEBoundHashFailure(readFailure,cause!=nil && [[cause domain] isEqual:NSPOSIXErrorDomain] ?
            pc_bfr_failure_for_open_errno((int)[cause code]) : PC_BFR_IO);
    }
    children=[children sortedArrayUsingSelector:@selector(compare:)];
    if (children==nil && readFailure!=NULL) return PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE);
    NSEnumerator *enumerator=[children objectEnumerator]; NSString *child=nil;
    while ((child=[enumerator nextObject])!=nil) {
        NSString *childAbs=[absolutePath stringByAppendingPathComponent:child];
        NSString *childRel=([relativePath isEqualToString:@"."] ? child : [relativePath stringByAppendingPathComponent:child]);
        if (!PCEUpdateTreeManifestAtPath(childAbs,childRel,context,entryCount,regularBytes,failure,readFailure)) return NO;
    }
    int statResult=lstat([absolutePath fileSystemRepresentation],&after);
    if (statResult!=0 || !PCETreeStatStable(&before,&after)) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_DIRECTORY_CHANGED";
        return PCEBoundHashFailure(readFailure,statResult!=0 ? pc_bfr_failure_for_lstat_errno(errno) : PC_BFR_UNSTABLE);
    }
    return YES;
}

static NSDictionary *PCETreeManifestIdentityWithReadFailure(NSString *directoryPath, NSString **failure,pc_bfr_failure *readFailure)
{
    struct stat rootStat;
    if (failure!=NULL) *failure=nil;
    if (readFailure!=NULL) *readFailure=PC_BFR_OK;
    if (![directoryPath isKindOfClass:[NSString class]] || [directoryPath length]==0U) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_ROOT_NOT_DIRECTORY"; (void)PCEBoundHashFailure(readFailure,PC_BFR_NOT_REGULAR); return nil;
    }
    int statResult=lstat([directoryPath fileSystemRepresentation],&rootStat);
    if (statResult!=0 || !S_ISDIR(rootStat.st_mode) || S_ISLNK(rootStat.st_mode)) {
        if (failure!=NULL) *failure=@"TREE_MANIFEST_ROOT_NOT_DIRECTORY";
        (void)PCEBoundHashFailure(readFailure,statResult!=0 ? pc_bfr_failure_for_lstat_errno(errno) : PC_BFR_NOT_REGULAR); return nil;
    }
    CC_SHA256_CTX context; unsigned char digest[CC_SHA256_DIGEST_LENGTH]; char hex[65]; unsigned int i;
    unsigned long long entryCount=0ULL,regularBytes=0ULL;
    if (CC_SHA256_Init(&context)!=1) { if (failure!=NULL) *failure=@"TREE_MANIFEST_HASH_INIT_FAILED"; (void)PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE); return nil; }
    const char version[]="TREE_MANIFEST_V1";
    if (CC_SHA256_Update(&context,version,(CC_LONG)(sizeof(version)-1U))!=1) { (void)PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE); return nil; }
    if (!PCEUpdateTreeManifestAtPath([directoryPath stringByStandardizingPath],@".",&context,&entryCount,&regularBytes,failure,readFailure)) return nil;
    if (CC_SHA256_Final(digest,&context)!=1) { (void)PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE); return nil; }
    for(i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) sprintf(hex+(i*2U),"%02x",digest[i]); hex[64]='\0';
    NSString *hash=[NSString stringWithUTF8String:hex];
    if (hash==nil && readFailure!=NULL) { (void)PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE); return nil; }
    NSDictionary *identity=[NSDictionary dictionaryWithObjectsAndKeys:
        @"TREE_MANIFEST_V1",@"manifestVersion",
        hash,@"sha256",
        [NSNumber numberWithUnsignedLongLong:entryCount],@"entryCount",
        [NSNumber numberWithUnsignedLongLong:regularBytes],@"regularFileBytes",nil];
    if (identity==nil) (void)PCEBoundHashFailure(readFailure,PC_BFR_HOST_RESOURCE);
    return identity;
}

static NSDictionary *PCETreeManifestIdentity(NSString *directoryPath,NSString **failure)
{
    return PCETreeManifestIdentityWithReadFailure(directoryPath,failure,NULL);
}

/* Keep the reported serialized length self-consistent with the payload that
   contains it.  Accounting metadata is part of the bounded model context, so
   the budget check must measure the final object rather than the pre-accounting
   object. */
static unsigned int PCEStabiliseSerializedLength(NSMutableDictionary *payload, NSString *key)
{
    if (payload == nil || [key length] == 0) return 0U;
    unsigned int measured = (unsigned int)[[payload description] length];
    unsigned int i = 0U;
    for (i = 0U; i < 8U; i++) {
        [payload setObject:[NSNumber numberWithUnsignedInt:measured] forKey:key];
        unsigned int next = (unsigned int)[[payload description] length];
        if (next == measured) return next;
        measured = next;
    }
    [payload setObject:[NSNumber numberWithUnsignedInt:measured] forKey:key];
    return (unsigned int)[[payload description] length];
}

@interface PCEpistemicLedger (Private)
- (void)declareScientificCommit:(NSString *)recordIdentifier;
- (BOOL)hasIncompleteScientificMutation;
- (void)declareDerivedPath:(NSString *)path;
- (NSDictionary *)result:(NSDictionary *)result addingCallEffectsSinceRecords:(NSUInteger)records paths:(NSUInteger)paths;
- (BOOL)ensureDirectory:(NSString *)path;
- (NSString *)evidenceRoot;
- (NSString *)evidenceObjectsRoot;
- (NSString *)evidenceTransitionsRoot;
- (NSString *)stateItemsRoot;
- (NSString *)transitionsRoot;
- (NSString *)currentStatePath;
- (NSString *)currentEvidenceStatePath;
- (void)completeCurrentEvidenceStatePublicationWithIdentity:(NSDictionary *)identity;
- (NSString *)newIdentifierWithPrefix:(NSString *)prefix;
- (BOOL)isValidStatus:(NSString *)status;
- (NSArray *)normalisedStringIdentifiers:(NSArray *)values;
- (NSArray *)normalisedEvidenceReferences:(NSArray *)evidenceReferences;
- (BOOL)evidenceReferencesExist:(NSArray *)evidenceReferences;
- (BOOL)evidenceReferencesSupportVerification:(NSArray *)evidenceReferences;
- (NSDictionary *)authorityReadFaultWithRecords:(NSArray *)records;
- (NSDictionary *)authorityReadFaultAfterCommittedRecords:(NSArray *)records;
- (NSDictionary *)authorityReadRule:(NSDictionary *)refusal;
- (NSString *)firstUnresolvedEvidenceReference:(NSArray *)evidenceReferences;
- (NSDictionary *)evidenceIntegrityFaultForUnresolvedIdentifier:(NSString *)identifier;
- (NSDictionary *)stateItemIntegrityFaultForIdentifier:(NSString *)identifier invariant:(NSString *)invariant;
- (NSDictionary *)unresolvedEvidenceRefusal:(NSString *)unresolvedIdentifier modelRefusal:(NSDictionary *)modelRefusal;
- (NSDictionary *)verificationIntegrityFaultForReferences:(NSArray *)refs failureCode:(NSString *)code failingIdentifier:(NSString *)failing;
- (int)evidenceValidityForIdentifier:(NSString *)evidenceIdentifier;
- (BOOL)evidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode;
- (BOOL)evidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode sourceReadFailure:(pc_bfr_failure *)sourceReadFailure;
- (BOOL)hpUntimedEvidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode sourceReadFailure:(pc_bfr_failure *)sourceReadFailure;
- (BOOL)isEvidenceIdentifierCurrentlyValid:(NSString *)evidenceIdentifier;
- (NSMutableDictionary *)loadCurrentState;
- (BOOL)writeCurrentState:(NSDictionary *)currentState;
- (NSMutableDictionary *)loadCurrentEvidenceState;
- (NSDictionary *)currentEvidenceStateFileIdentity;
- (NSDictionary *)copyCurrentEvidenceStateSnapshotForRead;
- (void)invalidateCurrentEvidenceStateReadCache;
- (BOOL)writeCurrentEvidenceState:(NSDictionary *)state;
- (NSDictionary *)currentEntryForStateItemIdentifier:(NSString *)stateItemIdentifier;
- (NSDictionary *)writeTransitionForStateItem:(NSString *)stateItemIdentifier
                                    fromStatus:(NSString *)fromStatus
                                      toStatus:(NSString *)toStatus
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                           successorIdentifier:(NSString *)successorIdentifier
                              deferProjection:(BOOL)deferProjection
                                         error:(NSString **)errorMessage;
- (NSArray *)stateItemFiles;
- (NSArray *)evidenceFiles;
- (NSArray *)transitionFiles;
- (NSArray *)evidenceTransitionFiles;
- (NSString *)authorityMarkPath;
- (NSDictionary *)authorityMarks;
- (BOOL)advanceAuthorityMarkForStore:(NSString *)store;
- (unsigned long long)nextAuthorityStoreOrdinal:(NSString *)store;   /* G5C12 N-2 */
- (void)checkAuthorityStore:(NSString *)store files:(NSArray *)files marks:(NSDictionary *)marks rollForward:(NSMutableDictionary *)rolled;
- (unsigned int)nextStateTransitionOrdinalForIdentifier:(NSString *)stateItemIdentifier;
- (NSDictionary *)authorityRecordNamed:(NSString *)file inRoot:(NSString *)root;
- (void)noteAuthorityReadFailureAtPath:(NSString *)path what:(NSString *)what;
- (void)noteIncompleteAuthorityAtPath:(NSString *)path what:(NSString *)what;
- (unsigned int)nextEvidenceTransitionOrdinalForIdentifier:(NSString *)evidenceIdentifier;
- (void)addDerivedWarning:(NSString *)warning toStateItem:(NSString *)stateItemIdentifier;
- (void)removeDerivedWarning:(NSString *)warning fromStateItem:(NSString *)stateItemIdentifier;
- (NSArray *)dependentStateItemIdentifiersFor:(NSString *)stateItemIdentifier;
- (void)propagateDependencyWarning:(NSString *)warning
                    fromStateItem:(NSString *)stateItemIdentifier
                          visited:(NSMutableSet *)visited
                          creator:(NSString *)creator;
- (void)recomputeWarningsForStateItem:(NSString *)stateItemIdentifier;
- (void)refreshDependentWarningsFromStateItem:(NSString *)stateItemIdentifier
                                     visited:(NSMutableSet *)visited;
- (NSArray *)relevantStateIdentifiersFromSeeds:(NSArray *)seeds;
- (NSDictionary *)compactViewForStateItem:(NSString *)identifier current:(NSDictionary *)current;
- (NSDictionary *)fullViewForStateItem:(NSString *)identifier current:(NSDictionary *)current;
- (NSString *)evidenceObjectPathForIdentifier:(NSString *)identifier sourcePath:(NSString *)sourcePath;
- (BOOL)rebuildDerivedCachesFromHistory;
- (BOOL)ensureAuthorityReady;
/* G5C16 S5/S6: bodies of the four authority-bearing mutators (run after -ensureAuthorityReady). */
- (NSDictionary *)recordEvidenceAfterAuthorityWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                             retainedPath:(NSString *)retainedPath
                              subjectPath:(NSString *)subjectPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage;
- (NSDictionary *)recoverCompletedTransitionAfterCacheFailure:(NSDictionary *)failure state:(NSString *)stateID
    from:(NSString *)fromStatus to:(NSString *)toStatus reason:(NSString *)reason references:(NSArray *)references
    creator:(NSString *)creator successor:(NSString *)successor prior:(NSString *)prior expectedItem:(NSDictionary *)expectedItem;
- (NSDictionary *)createStateItemAfterAuthorityWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage;
- (NSDictionary *)transitionStateItemAfterAuthority:(NSString *)stateItemIdentifier
                             toStatus:(NSString *)status
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences
                              creator:(NSString *)creator
                  successorIdentifier:(NSString *)successorIdentifier
                                error:(NSString **)errorMessage;
- (NSDictionary *)invalidateEvidenceAfterAuthorityIdentifier:(NSString *)evidenceIdentifier
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                                         error:(NSString **)errorMessage;
- (NSDictionary *)validatedEvidenceRecordForIdentifier:(NSString *)identifier;
- (NSDictionary *)validatedStateItemRecordForIdentifier:(NSString *)identifier;
- (BOOL)replayEvidenceReferencesAreStructurallyValid:(NSArray *)references
                                verificationRequired:(BOOL)verificationRequired
                            validatedEvidenceRecords:(NSDictionary *)validatedEvidenceRecords;
/* Derived-authority currentness and current history replay. */
- (NSDictionary *)derivedAuthorityAssessmentForEvidenceIdentifier:(NSString *)identifier
                                                         snapshot:(NSDictionary *)snapshot
                                                          records:(NSDictionary *)records
                                                    premiseBudget:(unsigned int)budget;
- (BOOL)rebuildDerivedCachesFromHistoryReadOnly:(BOOL)readOnly current:(NSDictionary **)currentOut;
- (BOOL)rebuildDerivedCachesFromHistoryReadOnly:(BOOL)readOnly current:(NSDictionary **)currentOut evidence:(NSDictionary **)evidenceOut;
/* family repair. */
- (NSMutableDictionary *)replayCurrentEvidenceStateFromHistoryWithRecords:(NSMutableDictionary *)evidenceRecords files:(NSArray *)files transitions:(NSArray *)transitions correctionCue:(NSDictionary **)cueOut;
- (NSDictionary *)replayEvidenceSummaryForRecordFilename:(NSString *)filename;   /* G5C12 N-1 */
- (NSDictionary *)reusableImmutableProofSummaryForIdentifier:(NSString *)identifier recordPath:(NSString *)recordPath;   /* RC579.4 */
- (void)retainImmutableProofForIdentifier:(NSString *)identifier recordPath:(NSString *)recordPath record:(NSDictionary *)record summary:(NSDictionary *)summary proofStarted:(long long)proofStarted;   /* RC579.4 */
- (BOOL)currentEvidenceStateProjection:(NSDictionary *)projection matchesHistoryReplay:(NSDictionary *)replayed;
- (void)noteAuthorityMutation;
- (BOOL)authorityReadScopeMemoUsable;
- (NSDictionary *)validatedAuthoritySummaryForIdentifier:(NSString *)identifier;
- (NSDictionary *)hpUntimedValidatedEvidenceRecordForIdentifier:(NSString *)identifier recordBytes:(unsigned long long *)recordBytes;   /* RC579.10: the single funnel */
- (void)admitValidatedEvidenceRecord:(NSDictionary *)record identifier:(NSString *)identifier
                         recordBytes:(unsigned long long)recordBytes generation:(unsigned long)generationBefore;   /* RC579.10 Phase B */
- (NSDictionary *)createUnpublishedStateItemAfterAuthorityWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage;
@end

/* E-01/E-02 (one rule for the live admission and the replay).  A REOPENED step is admissible only from a DISPROVED or SUPERSEDED
 * state, and when that state retained evidence the step cites some of it (the host carries those references itself, A3 R3, so this
 * checks the host's own bookkeeping, never the model).  V3: a rejection that retained no evidence is reopened with nothing carried;
 * whether to reconsider it is the model's scientific decision (Charter A2/A6: nothing cited, nothing to validate; the retired
 * prior-evidence ritual is not reintroduced as a replay rule).  rebuildDerivedCachesFromHistory applies this predicate to every
 * retained REOPENED step and transitionStateItem applies it before it writes one, so a durable write the replay would refuse (and so
 * lock the ledger, A4) cannot be produced. */
static BOOL PCEReopenedStepAdmissible(NSString *currentStatus, NSArray *currentRefs, NSArray *stepRefs)
{
    BOOL priorRejected=([currentStatus isEqualToString:PCEStatusDisproved] ||
        [currentStatus isEqualToString:PCEStatusSuperseded]);
    BOOL referencesPriorEvidence=NO;
    NSEnumerator *priorEnumerator=[currentRefs objectEnumerator];
    NSString *priorIdentifier=nil;
    while ((priorIdentifier=[priorEnumerator nextObject])!=nil) {
        if ([stepRefs containsObject:priorIdentifier]) {
            referencesPriorEvidence=YES;
            break;
        }
    }
    return (priorRejected && ([currentRefs count]==0U || referencesPriorEvidence));
}

/* The references the live path writes for a transition out of DISPROVED/SUPERSEDED.  The REOPENED step cites the caller's references
 * plus the rejection's own (A3 R3 carry); a VERIFIED target cites only the caller's references, which are the ones its eligibility
 * check covered (replay requires every VERIFIED reference to be eligible, and a rejection's references need not be).  Returns NO,
 * and writes nothing, when the REOPENED step would not replay. */
static BOOL PCEPlanReopenReferences(NSString *fromStatus, NSArray *priorRefs, NSArray *requestedRefs, NSString *toStatus,
                                    NSArray **reopenRefs, NSArray **targetRefs)
{
    NSMutableArray *carried=[NSMutableArray arrayWithArray:requestedRefs];
    NSEnumerator *priorEnumerator=[priorRefs objectEnumerator];
    NSString *priorIdentifier=nil;
    while ((priorIdentifier=[priorEnumerator nextObject])!=nil)
        if (![carried containsObject:priorIdentifier]) [carried addObject:priorIdentifier];
    if (!PCEReopenedStepAdmissible(fromStatus,priorRefs,carried)) return NO;
    if (reopenRefs!=NULL) *reopenRefs=carried;
    if (targetRefs!=NULL) *targetRefs=([toStatus isEqualToString:PCEStatusVerified] ? requestedRefs : carried);
    return YES;
}

/* ---- EVIDENCE-OWNER READ SERVICE: gap resolution authority currentness (declared in PCEpistemicLedger.h) -----------------------
 * Bodies moved verbatim from the former orchestrator (now PCEpistemicRecordStore.m) (PCEONormalisedStringArray -> PCEGapNormalisedStringArray, the same rule). */
static BOOL PCEGapNonEmptyString(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    return ([[value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] > 0U);
}

static NSArray *PCEGapNormalisedStringArray(id value)
{
    NSMutableArray *out;
    NSEnumerator *e;
    id item = nil;
    if (value == nil) return [NSArray array];
    if (![value isKindOfClass:[NSArray class]]) return nil;
    out = [NSMutableArray array];
    e = [value objectEnumerator];
    while ((item = [e nextObject]) != nil) {
        if (!PCEGapNonEmptyString(item)) return nil;
        if (![out containsObject:item]) [out addObject:item];
    }
    return out;
}

BOOL PCEpistemicGapHasResolutionRecord(NSDictionary *gap)
{
    NSString *status;
    if (![gap isKindOfClass:[NSDictionary class]]) return NO;
    status = ([[gap objectForKey:@"status"] isKindOfClass:[NSString class]] ? [[gap objectForKey:@"status"] uppercaseString] : @"");
    return ([status isEqualToString:@"RESOLVED"] && [[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]]);
}

/* A3 R3 (G2): ABANDONED is a writable notebook status (the model's), so it is canonical; RESOLVED still carries its typed record (the
 * host records one when the model gives no basis). */
BOOL PCEpistemicGapHasNoncanonicalTerminalRecord(NSDictionary *gap)
{
    NSString *status;
    if (![gap isKindOfClass:[NSDictionary class]]) return NO;
    status = ([[gap objectForKey:@"status"] isKindOfClass:[NSString class]] ? [[gap objectForKey:@"status"] uppercaseString] : @"");
    return ([status isEqualToString:@"RESOLVED"] && !PCEpistemicGapHasResolutionRecord(gap));
}

BOOL PCEpistemicGapResolutionUncited(NSDictionary *gap)
{
    NSArray *refs;
    if (!PCEpistemicGapHasResolutionRecord(gap)) return NO;
    refs = PCEGapNormalisedStringArray([[gap objectForKey:@"resolution_basis"] objectForKey:@"evidence_refs"]);
    return (refs == nil || [refs count] == 0U);
}

BOOL PCEpistemicGapResolutionAuthorityCurrent(NSDictionary *gap, PCEpistemicLedger *ledger)
{
    NSDictionary *basis;
    NSArray *refs;
    NSEnumerator *e;
    NSString *ref = nil;
    if (ledger == nil || !PCEpistemicGapHasResolutionRecord(gap)) return NO;
    basis = ([[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
    refs = PCEGapNormalisedStringArray([basis objectForKey:@"evidence_refs"]);
    if (refs == nil || [refs count] == 0U) return NO;
    e = [refs objectEnumerator];
    while ((ref = [e nextObject]) != nil) {
        NSDictionary *evidence, *details;
        NSString *kind, *origin, *gapID, *authorityClass, *gapClass;
        NSArray *boundGaps;
        if (![ledger evidenceIdentifierHasCurrentDerivedAuthority:ref]) return NO;
        evidence=[ledger evidenceForIdentifier:ref];
        kind=([[evidence objectForKey:@"kind"] isKindOfClass:[NSString class]] ? [[evidence objectForKey:@"kind"] uppercaseString] : @"");
        details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [evidence objectForKey:@"details"] : [NSDictionary dictionary]);
        if (![kind isEqualToString:@"VERIFICATION_BASIS"] || ![[details objectForKey:@"authority_qualification_mode"] isEqualToString:@"STANDALONE_TYPED_AUTHORITY_V1"]) continue;
        gapID=([[gap objectForKey:@"id"] isKindOfClass:[NSString class]] ? [gap objectForKey:@"id"] : @"");
        origin=([[details objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]] ? [details objectForKey:@"origin_gap_id"] : @"");
        boundGaps=PCEGapNormalisedStringArray([details objectForKey:@"evidence_gap_ids"]);
        if (([origin length]>0U && [origin isEqualToString:gapID]) || (boundGaps!=nil && [boundGaps containsObject:gapID])) {
            authorityClass=([[details objectForKey:@"gap_claim_class"] isKindOfClass:[NSString class]] ? [[details objectForKey:@"gap_claim_class"] uppercaseString] : @"");
            gapClass=([[gap objectForKey:@"claim_class"] isKindOfClass:[NSString class]] ? [[gap objectForKey:@"claim_class"] uppercaseString] : @"");
            if (![authorityClass isEqualToString:gapClass]) return NO;
        }
    }
    return YES;
}

@implementation PCEpistemicLedger

/* Private pre-bind verifier. It neither creates directories nor reads or
 * publishes a projection; strict replay below remains read-only. */
- (id)initForPrebindVerificationAtRoot:(NSString *)storageRoot investigation:(NSString *)investigation task:(NSString *)task
{
    self=[super init];
    if (self!=nil) {
        struct stat st;
        if (![storageRoot isKindOfClass:[NSString class]] || lstat([storageRoot fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) { [self release]; return nil; }
        _storageRoot=[[storageRoot stringByStandardizingPath] copy];
        _investigationIdentifier=[investigation copy]; _taskIdentifier=[task copy];
    }
    return self;
}

- (id)initWithStorageRoot:(NSString *)storageRoot
  investigationIdentifier:(NSString *)investigationIdentifier
            taskIdentifier:(NSString *)taskIdentifier
{
    self = [super init];
    if (self) {
        _storageRoot = [[storageRoot stringByStandardizingPath] copy];
        _investigationIdentifier = [investigationIdentifier copy];
        _taskIdentifier = [taskIdentifier copy];
        _authorityHealthy = NO;
        if (![self ensureDirectory:_storageRoot] ||
            ![self ensureDirectory:[self evidenceRoot]] ||
            ![self ensureDirectory:[self evidenceObjectsRoot]] ||
            ![self ensureDirectory:[self evidenceTransitionsRoot]] ||
            ![self ensureDirectory:[self stateItemsRoot]] ||
            ![self ensureDirectory:[self transitionsRoot]]) {
            [self release];
            return nil;
        }
        /* G5C9 CD-16: the authority high-water mark is born with an empty ledger.  A ledger holding authority records
           without a mark is not created by this build (pre-G5C9) or lost its mark: refused, never re-based. */
        if ([self authorityMarks] == nil) {
            struct stat markStat;
            NSArray *stores = [NSArray arrayWithObjects:[self evidenceRoot], [self stateItemsRoot], [self transitionsRoot], [self evidenceTransitionsRoot], nil];
            NSEnumerator *se = [stores objectEnumerator];
            NSString *root = nil;
            BOOL empty = (lstat([[self authorityMarkPath] fileSystemRepresentation], &markStat) != 0 && errno == ENOENT);
            while (empty && (root = [se nextObject]) != nil) {
                NSArray *files = PCERecordDirectoryListing(root);
                NSEnumerator *fe = [files objectEnumerator];
                NSString *f = nil;
                if (files == nil) empty = NO;
                while (empty && (f = [fe nextObject]) != nil) if (PCEIsAuthorityRecordName(f)) empty = NO;
            }
            if (!empty || !PCDurableWriteObject([NSDictionary dictionaryWithObjectsAndKeys:
                    PCEAuthorityMarkSchema, @"schema_id",
                    [NSNumber numberWithUnsignedInt:0U], @"Evidence", [NSNumber numberWithUnsignedInt:0U], @"StateItems",
                    [NSNumber numberWithUnsignedInt:0U], @"Transitions", [NSNumber numberWithUnsignedInt:0U], @"EvidenceTransitions", nil],
                    [self authorityMarkPath])) {
                [self noteAuthorityReadFailureAtPath:[self authorityMarkPath]
                                                what:@"authority records exist without their high-water mark (pre-G5C9 or lost); not re-based"];
            }
        }
        /* CurrentState.plist and CurrentEvidenceState.plist are disposable
           derived caches. Rebuild them from append-only records on every ledger
           open so a missing/stale cache can never become the authority. */
        if (![self rebuildDerivedCachesFromHistory]) {
            [self release];
            return nil;
        }
        _authorityHealthy = YES;
    }
    return self;
}

- (BOOL)ensureDirectory:(NSString *)path
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0) return NO;
    return [[NSFileManager defaultManager] createDirectoryAtPath:path
        withIntermediateDirectories:YES attributes:nil error:NULL];
}

- (NSString *)evidenceRoot { return [_storageRoot stringByAppendingPathComponent:@"Evidence"]; }
- (NSString *)evidenceObjectsRoot { return [_storageRoot stringByAppendingPathComponent:@"EvidenceObjects"]; }
- (NSString *)evidenceTransitionsRoot { return [_storageRoot stringByAppendingPathComponent:@"EvidenceTransitions"]; }
- (NSString *)stateItemsRoot { return [_storageRoot stringByAppendingPathComponent:@"StateItems"]; }

/* G5C9 CD-16: the four append-only authority stores (evidence, state items, state transitions, evidence transitions) are
 * guarded by one durable high-water mark: the number of records each store has ever committed.  Records are immutable
 * and never removed, so a store holding FEWER records than its mark lost one (typically the newest transition, which
 * replay would otherwise read as "never happened": invalidated evidence back to VALID, a refuted item back to an earlier
 * status, and its ordinal re-minted).  One record above the mark is a write whose mark advance was interrupted and is
 * rolled forward by the next rebuild.  A ledger with records but no mark (pre-G5C9) is refused: no migration. */

- (NSString *)authorityMarkPath { return [_storageRoot stringByAppendingPathComponent:@"AuthorityHWM.plist"]; }

- (NSDictionary *)authorityMarks
{
    NSDictionary *marks = PCEReadBoundDictionaryPropertyList([self authorityMarkPath]);
    if (![marks isKindOfClass:[NSDictionary class]] || ![[marks objectForKey:@"schema_id"] isEqual:PCEAuthorityMarkSchema]) return nil;
    return marks;
}

/* G5C12 N-2: the durable recency ordinal of the record about to be written into `store`: its committed high-water mark + 1.
 * The single writer holds the lineage lease, and CD-16 (record, then mark; roll-forward of exactly one unmarked record;
 * refuse further minting after a failed advance) makes the ordinal unique and gap-free per store.  0 = marks unreadable;
 * the write that follows is then refused by advanceAuthorityMarkForStore: itself. */
- (unsigned long long)nextAuthorityStoreOrdinal:(NSString *)store
{
    NSDictionary *marks = [self authorityMarks];
    NSNumber *current = [marks objectForKey:store];
    if (![current isKindOfClass:[NSNumber class]]) return 0ULL;
    return (unsigned long long)[current unsignedIntValue] + 1ULL;
}

- (BOOL)advanceAuthorityMarkForStore:(NSString *)store
{
    NSDictionary *existing = [self authorityMarks];
    NSMutableDictionary *marks = [NSMutableDictionary dictionaryWithDictionary:(existing != nil ? existing : [NSDictionary dictionary])];
    NSNumber *current = [marks objectForKey:store];
    if (existing == nil || ![current isKindOfClass:[NSNumber class]]) {
        [self noteAuthorityReadFailureAtPath:[self authorityMarkPath] what:@"authority high-water mark is missing or malformed"];
        return NO;
    }
    [marks setObject:[NSNumber numberWithUnsignedInt:[current unsignedIntValue] + 1U] forKey:store];
    if (!PCDurableWriteObject(marks, [self authorityMarkPath])) {
        /* the record is durable; a second unmarked record would be indistinguishable from loss, so nothing more is minted */
        [self noteAuthorityReadFailureAtPath:[self authorityMarkPath] what:@"authority high-water mark could not be advanced"];
        return NO;
    }
    [self declareDerivedPath:[self authorityMarkPath]];
    return YES;
}

- (void)checkAuthorityStore:(NSString *)store files:(NSArray *)files marks:(NSDictionary *)marks rollForward:(NSMutableDictionary *)rolled
{
    unsigned int present = 0U, mark;
    NSEnumerator *e = [files objectEnumerator];
    NSString *file = nil;
    NSNumber *value = [marks objectForKey:store];
    while ((file = [e nextObject]) != nil) if (PCEIsAuthorityRecordName(file)) present++;
    if (![value isKindOfClass:[NSNumber class]]) {
        [self noteAuthorityReadFailureAtPath:[self authorityMarkPath] what:[NSString stringWithFormat:@"authority high-water mark has no %@ entry", store]];
        return;
    }
    mark = [value unsignedIntValue];
    if (present == mark) return;
    if (present == mark + 1U) { [rolled setObject:[NSNumber numberWithUnsignedInt:present] forKey:store]; return; }
    [self noteAuthorityReadFailureAtPath:[_storageRoot stringByAppendingPathComponent:store]
                                    what:[NSString stringWithFormat:@"authority store holds %u record(s) but %u were committed (a record was lost or added outside the ledger)", present, mark]];
}
- (NSString *)transitionsRoot { return [_storageRoot stringByAppendingPathComponent:@"Transitions"]; }
- (NSString *)currentStatePath { return [_storageRoot stringByAppendingPathComponent:@"CurrentState.plist"]; }
- (NSString *)currentEvidenceStatePath { return [_storageRoot stringByAppendingPathComponent:@"CurrentEvidenceState.plist"]; }

- (NSString *)newIdentifierWithPrefix:(NSString *)prefix
{
    return PCIdentityMintAtRoot(prefix, _storageRoot);
}

- (BOOL)isValidStatus:(NSString *)status
{
    if (![status isKindOfClass:[NSString class]]) return NO;
    return ([status isEqualToString:PCEStatusVerified] ||
            [status isEqualToString:PCEStatusSupported] ||
            [status isEqualToString:PCEStatusHypothesis] ||
            [status isEqualToString:PCEStatusUnknown] ||
            [status isEqualToString:PCEStatusDisproved] ||
            [status isEqualToString:PCEStatusSuperseded] ||
            [status isEqualToString:PCEStatusReopened]);
}

- (NSArray *)normalisedStringIdentifiers:(NSArray *)values
{
    if (![values isKindOfClass:[NSArray class]]) return [NSArray array];
    NSMutableArray *normalised = [NSMutableArray array];
    NSEnumerator *enumerator = [values objectEnumerator];
    id value = nil;
    while ((value = [enumerator nextObject]) != nil) {
        if ([value isKindOfClass:[NSString class]] && [(NSString *)value length] > 0 &&
            ![normalised containsObject:value])
            [normalised addObject:value];
    }
    return normalised;
}

- (NSArray *)normalisedEvidenceReferences:(NSArray *)evidenceReferences
{
    return [self normalisedStringIdentifiers:evidenceReferences];
}

/* ---------------------------------------------------------------------------
 * AUTHORITY_READ_SCOPE
 *
  Within an explicit
 * scope the ledger reuses (a) validated record SUMMARIES and (b) default-budget
 * derived-authority assessments.  The invalidation boundary is mechanical:
 *   - _authorityMutationGeneration advances on every ledger write attempt;
 *   - the CurrentEvidenceState.plist file identity is re-read on every lookup;
 *   - a mismatch in either discards the whole memo before it is consulted;
 *   - only the owning thread may consult it;
 *   - the outermost endAuthorityReadScope releases it.
 * Without an open scope every call is exactly as fresh as before.
 * ------------------------------------------------------------------------- */
- (NSString *)authorityForeignScopeDepthKey
{
    return [NSString stringWithFormat:@"PCEpistemicLedgerForeignReadScopeDepth-%p", (void *)self];
}

- (void)clearAuthorityReadScopeMemo
{
    [_authorityReadScopeRecordSummaries release];
    _authorityReadScopeRecordSummaries=nil;
    [_authorityReadScopeAssessments release];
    _authorityReadScopeAssessments=nil;
    [_authorityReadScopeValidatedRecords release];   /* RC579.10 Phase B: released with the summaries, in exactly the same places */
    _authorityReadScopeValidatedRecords=nil;
    _authorityReadScopeValidatedBytes=0ULL;
    [_authorityReadScopeProjectionIdentity release];
    _authorityReadScopeProjectionIdentity=nil;
}

- (void)beginAuthorityReadScope
{
    NSThread *thread=[NSThread currentThread];
    NSMutableDictionary *foreignState=[thread threadDictionary];
    NSString *foreignKey=[self authorityForeignScopeDepthKey];
    unsigned int foreignDepth=[[foreignState objectForKey:foreignKey] unsignedIntValue];
    if (foreignDepth>0U) {
        /* This thread is already nested inside a non-owning sequence; it stays
           non-owning until that sequence fully unwinds, so its ends can never
           be mis-attributed to (and leak) an owning scope. */
        [foreignState setObject:[NSNumber numberWithUnsignedInt:foreignDepth+1U] forKey:foreignKey];
        return;
    }
    @synchronized(self) {
        if (_authorityReadScopeDepth==0U) {
            _authorityReadScopeThread=[thread retain];
            _authorityReadScopeDepth=1U;
            [self clearAuthorityReadScopeMemo];
            return;
        }
        if (_authorityReadScopeThread==thread) {
            _authorityReadScopeDepth++;
            return;
        }
    }
    /* Another thread owns the scope: this thread neither joins nor observes it.
       Track its own nesting so its matching end is ignored symmetrically. */
    NSMutableDictionary *threadState=[thread threadDictionary];
    NSString *key=[self authorityForeignScopeDepthKey];
    unsigned int depth=[[threadState objectForKey:key] unsignedIntValue];
    [threadState setObject:[NSNumber numberWithUnsignedInt:depth+1U] forKey:key];
}

- (void)endAuthorityReadScope
{
    NSThread *thread=[NSThread currentThread];
    NSMutableDictionary *threadState=[thread threadDictionary];
    NSString *key=[self authorityForeignScopeDepthKey];
    unsigned int foreignDepth=[[threadState objectForKey:key] unsignedIntValue];
    if (foreignDepth>0U) {
        if (foreignDepth==1U) [threadState removeObjectForKey:key];
        else [threadState setObject:[NSNumber numberWithUnsignedInt:foreignDepth-1U] forKey:key];
        return;
    }
    @synchronized(self) {
        if (_authorityReadScopeDepth==0U || _authorityReadScopeThread!=thread) return;
        _authorityReadScopeDepth--;
        if (_authorityReadScopeDepth==0U) {
            [self clearAuthorityReadScopeMemo];
            [_authorityReadScopeThread release];
            _authorityReadScopeThread=nil;
        }
    }
}

- (void)noteAuthorityMutation
{
    @synchronized(self) {
        _authorityMutationGeneration++;
        [self clearAuthorityReadScopeMemo];
    }
}

/* YES only on the owning thread of an open scope whose memo is keyed to the
 * CURRENT mutation generation and CURRENT projection file identity.  A stale key
 * clears and re-keys the memo (it never serves a stale entry). */
/* RC581 B: the two stored identities compared field by field by the existing C core (never as raw struct bytes: padding) */
static BOOL PCEScopeIdentityEqual(id stored, NSData *observed)
{
    pcei_file_identity a, b;
    if (![stored isKindOfClass:[NSData class]] || ![observed isKindOfClass:[NSData class]] ||
        [(NSData *)stored length] != sizeof(a) || [observed length] != sizeof(b)) return NO;
    memcpy(&a, [(NSData *)stored bytes], sizeof(a));
    memcpy(&b, [observed bytes], sizeof(b));
    return PCEIFileIdentityEqual(&a, &b) ? YES : NO;
}

- (BOOL)authorityReadScopeMemoUsable
{
    NSThread *thread=[NSThread currentThread];
    BOOL scopeOpen=NO;   /* IR1: GCC 4.0 hazard scan — no value return inside @synchronized (behaviour unchanged) */
    @synchronized(self) {
        scopeOpen=(_authorityReadFailure==nil && !(_authorityReadScopeDepth==0U || _authorityReadScopeThread!=thread));
    }
    if (!scopeOpen) return NO;
    /* RC581 B: the key is the lstat identity of the same file (device, inode, size, mode, mtime and ctime with nanoseconds):
     * strictly stronger than the NSFileManager attribute dictionary it replaces, and cheap enough for every memo lookup.  A file
     * that cannot be observed, or is not a regular file, leaves the memo unusable (as before). */
    pcei_file_identity observedIdentity;
    if (!PCEImmutableFileIdentityAtPath([self currentEvidenceStatePath],&observedIdentity)) return NO;
    NSData *identity=[NSData dataWithBytes:&observedIdentity length:sizeof(observedIdentity)];
    BOOL hpDiscardedLiveMemo=NO;   /* RC579.10 diagnostics: a populated memo discarded because its key went stale */
    @synchronized(self) {
        scopeOpen=(_authorityReadFailure==nil && !(_authorityReadScopeDepth==0U || _authorityReadScopeThread!=thread));
        if (scopeOpen && (_authorityReadScopeRecordSummaries==nil || _authorityReadScopeAssessments==nil ||
            _authorityReadScopeValidatedRecords==nil || _authorityReadScopeProjectionIdentity==nil ||
            _authorityReadScopeGeneration!=_authorityMutationGeneration ||
            !PCEScopeIdentityEqual(_authorityReadScopeProjectionIdentity,identity))) {
            hpDiscardedLiveMemo=(_authorityReadScopeProjectionIdentity!=nil &&
                ([_authorityReadScopeRecordSummaries count]>0U || [_authorityReadScopeValidatedRecords count]>0U));
            [self clearAuthorityReadScopeMemo];
            _authorityReadScopeRecordSummaries=[[NSMutableDictionary alloc] init];
            _authorityReadScopeAssessments=[[NSMutableDictionary alloc] init];
            _authorityReadScopeValidatedRecords=[[NSMutableDictionary alloc] init];   /* RC579.10 Phase B */
            _authorityReadScopeValidatedBytes=0ULL;
            _authorityReadScopeProjectionIdentity=[identity copy];
            _authorityReadScopeGeneration=_authorityMutationGeneration;
        }
    }
    if (hpDiscardedLiveMemo) PCHostPerfAdd(PC_HP_E_MEMO_INVALIDATE, 0.0, 0ULL);
    return scopeOpen;
}

/* Validated, bounded summary of one immutable evidence record.  The full record
 * is parsed and cryptographically validated inside a private pool; only the
 * summary escapes.  nil means "not a valid record" (fail closed). */
- (NSDictionary *)validatedAuthoritySummaryForIdentifier:(NSString *)identifier
{
    if (!PCESafeIdentifier(identifier)) return nil;
    BOOL memo=[self authorityReadScopeMemoUsable];
    if (memo) {
        id cached=nil;
        @synchronized(self) { cached=[[_authorityReadScopeRecordSummaries objectForKey:identifier] retain]; }
        if (cached!=nil) {
            [cached autorelease];
            return ([cached isKindOfClass:[NSDictionary class]] ? cached : nil);
        }
    }
    unsigned long generationBefore;
    @synchronized(self) { generationBefore=_authorityMutationGeneration; }
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    /* RC579.4: outside an open read scope every call used to re-read and re-hash every evidence record it was asked about
     * (Task 18: 3,000-5,600 plist reads and 130-340 MB per turn).  The immutable-proof cache the replay already uses answers
     * it while both files keep exactly the identity that was proved; any change, or any latched read failure, proves again. */
    NSString *hpRecordPath=[[self evidenceRoot] stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",identifier]];
    NSDictionary *hpReused=[[self reusableImmutableProofSummaryForIdentifier:identifier recordPath:hpRecordPath] retain];
    long long hpProofStarted=(long long)time(NULL);
    NSDictionary *record=(hpReused==nil ? [self validatedEvidenceRecordForIdentifier:identifier] : nil);
    NSDictionary *summary=(hpReused!=nil ? hpReused : [PCEAuthorityReadSummary(record) retain]);
    if (hpReused==nil)
        [self retainImmutableProofForIdentifier:identifier recordPath:hpRecordPath record:record summary:summary proofStarted:hpProofStarted];
    [pool drain];
    if (memo) {
        @synchronized(self) {
            if (_authorityReadScopeRecordSummaries!=nil && _authorityMutationGeneration==generationBefore &&
                _authorityReadScopeGeneration==generationBefore)
                [_authorityReadScopeRecordSummaries setObject:(summary!=nil ? (id)summary : (id)[NSNull null]) forKey:identifier];
        }
    }
    return [summary autorelease];
}

/* EVIDENCE_RECORD_VALIDATION_FUNNEL (RC579.10 Phase A: the ONE function that reads an evidence record and hashes its evidence
 * object; QUALIFICATION/static/rc57910_eff_single_validation_funnel.sh fails if a second one appears).  `recordBytes` receives the
 * record-file bytes read (0 when nothing was read); the checks themselves are exactly the RC579.9 ones. */
- (NSDictionary *)hpUntimedValidatedEvidenceRecordForIdentifier:(NSString *)identifier recordBytes:(unsigned long long *)recordBytes
{
    if (recordBytes != NULL) *recordBytes=0ULL;
    if (!PCESafeIdentifier(identifier)) return nil;
    NSString *path=[[self evidenceRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist",identifier]];
    double hpReadSeconds=0.0, hpParseSeconds=0.0;
    unsigned long long hpRecordBytes=0ULL;
    NSDictionary *record=PCEReadBoundDictionaryPropertyListTimed(path,&hpReadSeconds,&hpParseSeconds,&hpRecordBytes);
    PCHostPerfAdd(PC_HP_E_RECORD_READ, hpReadSeconds, hpRecordBytes);   /* RC579.10 diagnostics */
    PCHostPerfAdd(PC_HP_E_RECORD_PARSE, hpParseSeconds, 0ULL);
    if (recordBytes != NULL) *recordBytes=hpRecordBytes;
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    if (![[record objectForKey:@"evidenceIdentifier"] isEqualToString:identifier]) return nil;
    if (![[record objectForKey:@"kind"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ||
        ![[record objectForKey:@"creator"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] ||
        ![[record objectForKey:@"verificationEligible"] isKindOfClass:[NSNumber class]]) return nil;
    if (![[record objectForKey:@"investigationIdentifier"] isEqualToString:_investigationIdentifier]) return nil;
    if (!PCESafeIdentifier([record objectForKey:@"taskIdentifier"])) return nil;

    NSString *objectPath=[record objectForKey:@"evidenceObjectPath"];
    NSString *expectedHash=[record objectForKey:@"evidenceObjectSHA256"];
    NSNumber *expectedSize=[record objectForKey:@"evidenceObjectSize"];
    if (![objectPath isKindOfClass:[NSString class]] ||
        !PCEPathIsContainedByRoot(objectPath,[self evidenceObjectsRoot]) ||
        ![expectedHash isKindOfClass:[NSString class]] || [expectedHash length]==0U ||
        ![expectedSize isKindOfClass:[NSNumber class]]) return nil;
    NSString *actualHash=nil;
    unsigned long long actualSize=0ULL;
    NSTimeInterval hpHashStarted=[NSDate timeIntervalSinceReferenceDate];
    BOOL hpHashed=PCEBoundRegularFileSHA256AndSize(objectPath,&actualHash,&actualSize);
    PCHostPerfAdd(PC_HP_E_OBJECT_HASH, [NSDate timeIntervalSinceReferenceDate]-hpHashStarted, (hpHashed ? actualSize : 0ULL));   /* RC579.10 */
    if (!hpHashed) return nil;
    if (![actualHash isKindOfClass:[NSString class]] ||
        [actualHash caseInsensitiveCompare:expectedHash]!=NSOrderedSame ||
        actualSize != [expectedSize unsignedLongLongValue]) return nil;
    id representation=[record objectForKey:@"detailsRepresentation"];
    if (representation!=nil) {
        if (![representation isEqual:@"EVIDENCE_OBJECT_PAYLOAD_V1"]) return nil;
        NSData *bytes=PCEReadBoundRegularFileWithLimit(objectPath,actualSize);
        NSString *payloadHash=(bytes!=nil ? PCESHA256ForData(bytes) : nil);
        if (bytes==nil || payloadHash==nil || (unsigned long long)[bytes length]!=actualSize ||
            [payloadHash caseInsensitiveCompare:expectedHash]!=NSOrderedSame) return nil;
        id payload=[NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
        if (![payload isKindOfClass:[NSDictionary class]] || ![[payload objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ||
            ![[payload objectForKey:@"kind"] isEqual:[record objectForKey:@"kind"]] || ![[payload objectForKey:@"creator"] isEqual:[record objectForKey:@"creator"]] ||
            ![[payload objectForKey:@"taskIdentifier"] isEqual:[record objectForKey:@"taskIdentifier"]] || ![[payload objectForKey:@"capturedAt"] isEqual:[record objectForKey:@"createdAt"]]) return nil;
        NSMutableDictionary *full=[NSMutableDictionary dictionaryWithDictionary:record];
        [full setObject:[payload objectForKey:@"details"] forKey:@"details"];
        NSMutableDictionary *expected=[NSMutableDictionary dictionaryWithDictionary:PCEAuthorityRecordSummary(full)];
        if ([expected objectForKey:PCEAuthoritySummaryPremisesKey]==[NSNull null]) [expected removeObjectForKey:PCEAuthoritySummaryPremisesKey];
        if (![expected isEqual:[record objectForKey:@"details"]]) return nil;
        record=[NSDictionary dictionaryWithDictionary:full];
    }
    return record;
}

/* RC579.5 diagnostics: time and count this ledger operation.
 * RC579.10 efficiency Phase B (EVIDENCE_RECORD_SCOPE_MEMO): inside an open authority read scope, on its owning thread, a record that
 * already passed the funnel in this same scope - same _authorityMutationGeneration, same CurrentEvidenceState.plist identity (the
 * key authorityReadScopeMemoUsable maintains for the summary memo), no latched authority-read failure - is returned from the
 * scope memo instead of being re-read and re-hashed.  Only POSITIVE results are stored, and only if the generation did not move
 * during the validation.  A miss, a closed scope, another thread or a latched failure runs the funnel exactly as before.  The
 * memo never validates anything itself: the funnel above is the only definition of a valid record.  PC_HP_L_VALIDATE counts
 * cold (funnel) validations; memo hits are counted separately (PC_HP_E_MEMO_HIT). */
- (NSDictionary *)validatedEvidenceRecordForIdentifier:(NSString *)identifier
{
    BOOL memo=NO, latched=NO;
    if (PCESafeIdentifier(identifier)) memo=[self authorityReadScopeMemoUsable];
    @synchronized(self) { latched=(_authorityReadFailure!=nil); }
    if (latched) memo=NO;
    PCHostPerfAdd((memo ? PC_HP_E_SCOPED_CALL : PC_HP_E_UNSCOPED_CALL), 0.0, 0ULL);
    if (memo) {
        NSDictionary *cached=nil;
        @synchronized(self) { cached=[[_authorityReadScopeValidatedRecords objectForKey:identifier] retain]; }
        if (cached!=nil) {
            PCHostPerfAdd(PC_HP_E_MEMO_HIT, 0.0, 0ULL);
            return [cached autorelease];
        }
    }
    unsigned long generationBefore=0UL;
    @synchronized(self) { generationBefore=_authorityMutationGeneration; }
    unsigned long long recordBytes=0ULL;
    NSTimeInterval hpStarted=[NSDate timeIntervalSinceReferenceDate];
    NSDictionary *hpResult=[self hpUntimedValidatedEvidenceRecordForIdentifier:identifier recordBytes:&recordBytes];
    NSTimeInterval hpElapsed=[NSDate timeIntervalSinceReferenceDate]-hpStarted;
    PCHostPerfAdd(PC_HP_L_VALIDATE, hpElapsed, 0ULL);
    if (memo && hpResult!=nil && [hpResult objectForKey:@"detailsRepresentation"]==nil)
        [self admitValidatedEvidenceRecord:hpResult identifier:identifier recordBytes:recordBytes generation:generationBefore];
    return hpResult;
}

/* RC579.10 Phase B memory bound (ChatGPT precondition 2): a NON-EVICTING budget counted in record-file bytes.  The memo fills until
 * the budget is reached; later records are validated and not stored (LRU would evict each entry just before reuse in a sweep larger
 * than the budget).  An entry larger than a quarter of the budget is never admitted.  The memo dies at the outermost scope end, so
 * peak memory is bounded by one read scope.  This is an internal memory limit, not an investigative or resource budget. */
#ifndef PCE_VALIDATED_RECORD_MEMO_BUDGET_BYTES   /* a compile-time constant; only the qualification harness defines a smaller one */
#define PCE_VALIDATED_RECORD_MEMO_BUDGET_BYTES (48ULL * 1024ULL * 1024ULL)
#endif
- (void)admitValidatedEvidenceRecord:(NSDictionary *)record identifier:(NSString *)identifier
                         recordBytes:(unsigned long long)recordBytes generation:(unsigned long)generationBefore
{
    BOOL stored=NO, declined=NO;
    unsigned long long peak=0ULL;
    if (record==nil || identifier==nil) return;
    @synchronized(self) {
        if (_authorityReadScopeValidatedRecords!=nil && _authorityReadFailure==nil &&
            _authorityMutationGeneration==generationBefore && _authorityReadScopeGeneration==generationBefore) {
            if (recordBytes==0ULL || recordBytes>PCE_VALIDATED_RECORD_MEMO_BUDGET_BYTES/4ULL ||
                _authorityReadScopeValidatedBytes+recordBytes>PCE_VALIDATED_RECORD_MEMO_BUDGET_BYTES) {
                declined=YES;
            } else {
                [_authorityReadScopeValidatedRecords setObject:record forKey:identifier];
                _authorityReadScopeValidatedBytes+=recordBytes;
                peak=_authorityReadScopeValidatedBytes;
                stored=YES;
            }
        }
    }
    if (declined) PCHostPerfAdd(PC_HP_E_MEMO_DECLINED, 0.0, recordBytes);
    if (stored) PCHostPerfMax(PC_HP_E_MEMO_PEAK, peak);
}

- (NSDictionary *)validatedStateItemRecordForIdentifier:(NSString *)identifier
{
    if (!PCESafeIdentifier(identifier)) return nil;
    NSString *path=[[self stateItemsRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist",identifier]];
    NSDictionary *item=PCEReadBoundDictionaryPropertyList(path);
    if (![item isKindOfClass:[NSDictionary class]]) return nil;
    if (![[item objectForKey:@"stateItemIdentifier"] isEqualToString:identifier]) return nil;
    if (![[item objectForKey:@"claim"] isKindOfClass:[NSString class]] ||
        [[item objectForKey:@"claim"] length]==0U ||
        ![[item objectForKey:@"category"] isKindOfClass:[NSString class]] ||
        ![[item objectForKey:@"confidence"] isKindOfClass:[NSString class]] ||
        ![[item objectForKey:@"creator"] isKindOfClass:[NSString class]] ||
        ![[item objectForKey:@"dependencyStateItemIdentifiers"] isKindOfClass:[NSArray class]] ||
        ![[item objectForKey:@"claimMetadata"] isKindOfClass:[NSDictionary class]] ||
        ![[item objectForKey:@"createdAt"] isKindOfClass:[NSDate class]]) return nil;
    if (![[item objectForKey:@"investigationIdentifier"] isEqualToString:_investigationIdentifier]) return nil;
    if (!PCESafeIdentifier([item objectForKey:@"taskIdentifier"])) return nil;
    NSEnumerator *dependencyEnumerator=[[item objectForKey:@"dependencyStateItemIdentifiers"] objectEnumerator];
    id dependency=nil;
    while ((dependency=[dependencyEnumerator nextObject])!=nil)
        if (!PCESafeIdentifier(dependency) || [dependency isEqualToString:identifier]) return nil;
    return item;
}

- (BOOL)replayEvidenceReferencesAreStructurallyValid:(NSArray *)references
                                verificationRequired:(BOOL)verificationRequired
                            validatedEvidenceRecords:(NSDictionary *)validatedEvidenceRecords
{
    /* EVIDENCE_REPLAY_VALIDATED_RECORD_SNAPSHOT. rebuildDerivedCachesFromHistory
     * has already validated and SHA-256 checked every immutable evidence record
     * into evidenceRecords during this exact replay. Reuse that operation-scoped
     * authoritative snapshot for transition-reference validation rather than
     * reopening and rehashing the same evidence object once per reference. The
     * full replay boundary and all fail-closed validation remain unchanged. */
    if (![references isKindOfClass:[NSArray class]] || ![validatedEvidenceRecords isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *refs=[self normalisedEvidenceReferences:references];
    if (verificationRequired && [refs count]==0U) return NO;
    NSEnumerator *enumerator=[refs objectEnumerator];
    NSString *identifier=nil;
    while ((identifier=[enumerator nextObject])!=nil) {
        NSDictionary *record=[validatedEvidenceRecords objectForKey:identifier];
        if (![record isKindOfClass:[NSDictionary class]]) return NO;
        if (verificationRequired && ![[record objectForKey:@"verificationEligible"] boolValue]) return NO;
    }
    return YES;
}

/* RC579.4 diagnostics only: process-wide totals of the authority rebuilds since the last take, read by the Session's per-turn
 * performance line.  Nothing reads them for authority. */
static unsigned long gPCHPCount[PC_HP_SLOT_COUNT]; static double gPCHPSeconds[PC_HP_SLOT_COUNT]; static unsigned long long gPCHPBytes[PC_HP_SLOT_COUNT];
void PCHostPerfAdd(int slot, double seconds, unsigned long long bytes)
{
    if (slot < 0 || slot >= PC_HP_SLOT_COUNT) return;
    @synchronized([PCEpistemicLedger class]) { gPCHPCount[slot]++; gPCHPSeconds[slot]+=seconds; gPCHPBytes[slot]+=bytes; }
}
/* RC579.10 diagnostics: a gauge slot; count is the number of samples and bytes the largest sample since the last take. */
void PCHostPerfMax(int slot, unsigned long long bytes)
{
    if (slot < 0 || slot >= PC_HP_SLOT_COUNT) return;
    @synchronized([PCEpistemicLedger class]) { gPCHPCount[slot]++; if (bytes > gPCHPBytes[slot]) gPCHPBytes[slot]=bytes; }
}

static unsigned long gPCELRebuilds=0UL, gPCELProved=0UL, gPCELReused=0UL;
static double gPCELRebuildSeconds=0.0;

- (BOOL)rebuildDerivedCachesFromHistory
{
    unsigned long provedBefore, reusedBefore, provedAfter, reusedAfter;
    NSTimeInterval rebuildStarted=[NSDate timeIntervalSinceReferenceDate];
    @synchronized(self) { provedBefore=_immutableEvidenceProofsCompleted; reusedBefore=_immutableEvidenceProofsReused; }
    BOOL rebuilt=[self rebuildDerivedCachesFromHistoryReadOnly:NO current:NULL];
    @synchronized(self) { provedAfter=_immutableEvidenceProofsCompleted; reusedAfter=_immutableEvidenceProofsReused; }
    /* G5C12 N-1 timing card: one line per authority rebuild */
    NSLog(@"PANTHEON_PERF LEDGER_AUTHORITY_REBUILD evidence_proved=%lu evidence_reused=%lu ok=%d seconds=%.3f",
          provedAfter-provedBefore, reusedAfter-reusedBefore, rebuilt?1:0,
          [NSDate timeIntervalSinceReferenceDate]-rebuildStarted);
    @synchronized([PCEpistemicLedger class]) {
        gPCELRebuilds++; gPCELProved+=provedAfter-provedBefore; gPCELReused+=reusedAfter-reusedBefore;
        gPCELRebuildSeconds+=[NSDate timeIntervalSinceReferenceDate]-rebuildStarted;
    }
    return rebuilt;
}

/* G5C12 N-1: IMMUTABLE_EVIDENCE_PROOF_REUSE.
 * One evidence record of a history replay.  The full proof is exactly the pre-G5C12 one: the IR1 D-04 unreadable check,
 * then validatedEvidenceRecordForIdentifier: (schema, investigation binding, evidence-object SHA-256 and size).  Its
 * summary is retained only when both immutable files were settled (last changed in an earlier second) before the proof
 * began, and is reused only while both files keep exactly that identity and no authority-read failure is latched.  The
 * retained summary is the same object the proof produced: the cache never derives, widens or repairs authority. */
- (NSDictionary *)reusableImmutableProofSummaryForIdentifier:(NSString *)identifier recordPath:(NSString *)recordPath
{
    pcei_file_identity currentRecord, currentObject;
    NSDictionary *retained=nil;
    BOOL latched=NO;

    @synchronized(self) {
        retained=[[_immutableEvidenceProofs objectForKey:identifier] retain];
        latched=(_authorityReadFailure!=nil);
    }
    [retained autorelease];
    if (retained!=nil) {
        NSData *retainedRecord=[retained objectForKey:@"recordIdentity"];
        NSData *retainedObject=[retained objectForKey:@"objectIdentity"];
        BOOL recordObserved=PCEImmutableFileIdentityAtPath(recordPath,&currentRecord);
        BOOL objectObserved=PCEImmutableFileIdentityAtPath([retained objectForKey:@"objectPath"],&currentObject);
        if ([retainedRecord length]==sizeof(pcei_file_identity) && [retainedObject length]==sizeof(pcei_file_identity) &&
            PCEIImmutableProofReusable(latched?1:0,
                (const pcei_file_identity *)[retainedRecord bytes], (const pcei_file_identity *)[retainedObject bytes],
                recordObserved?1:0, &currentRecord, objectObserved?1:0, &currentObject)) {
            @synchronized(self) { _immutableEvidenceProofsReused++; }
            PCHostPerfAdd(PC_HP_E_PROOF_HIT, 0.0, 0ULL);   /* RC579.10 diagnostics */
            return [retained objectForKey:@"summary"];
        }
        @synchronized(self) { [_immutableEvidenceProofs removeObjectForKey:identifier]; }
    }
    PCHostPerfAdd(PC_HP_E_PROOF_MISS, 0.0, 0ULL);   /* RC579.10 diagnostics */
    return nil;
}

/* RC579.4: the retention half of the proof cache, shared by the replay and by the per-call summary lookup.  `record` is the
 * record that just passed validatedEvidenceRecordForIdentifier:, `summary` its authority summary. */
- (void)retainImmutableProofForIdentifier:(NSString *)identifier recordPath:(NSString *)recordPath
                                    record:(NSDictionary *)record summary:(NSDictionary *)summary proofStarted:(long long)proofStarted
{
    pcei_file_identity currentRecord, currentObject;
    BOOL latched=NO;
    @synchronized(self) { latched=(_authorityReadFailure!=nil); }
    if (summary!=nil && !latched && PCEIsAuthorityRecordName([recordPath lastPathComponent])) {
        NSString *objectPath=[record objectForKey:@"evidenceObjectPath"];
        if (PCEImmutableFileIdentityAtPath(recordPath,&currentRecord) &&
            PCEImmutableFileIdentityAtPath(objectPath,&currentObject) &&
            PCEIImmutableProofCacheable(&currentRecord,&currentObject,proofStarted)) {
            NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:
                [NSData dataWithBytes:&currentRecord length:sizeof(currentRecord)],@"recordIdentity",
                [[objectPath copy] autorelease],@"objectPath",
                [NSData dataWithBytes:&currentObject length:sizeof(currentObject)],@"objectIdentity",
                [NSDictionary dictionaryWithDictionary:summary],@"summary",nil];   /* immutable copy: no consumer can alter a retained proof */
            @synchronized(self) {
                if (_authorityReadFailure==nil) {
                    if (_immutableEvidenceProofs==nil) _immutableEvidenceProofs=[[NSMutableDictionary alloc] init];
                    [_immutableEvidenceProofs setObject:entry forKey:identifier];
                }
            }
        }
    }
}

- (NSDictionary *)replayEvidenceSummaryForRecordFilename:(NSString *)filename
{
    NSString *identifier=[filename stringByDeletingPathExtension];
    NSString *recordPath=[[self evidenceRoot] stringByAppendingPathComponent:filename];
    long long proofStarted;
    NSDictionary *reused=[self reusableImmutableProofSummaryForIdentifier:identifier recordPath:recordPath];
    if (reused!=nil) return reused;

    proofStarted=(long long)time(NULL);
    if (PCEIsAuthorityRecordName(filename) &&   /* IR1 D-04: unreadable, not merely invalid */
        PCEReadBoundDictionaryPropertyList(recordPath)==nil)
        [self noteAuthorityReadFailureAtPath:recordPath what:@"evidence record is present but unreadable or malformed"];
    NSDictionary *record=[self validatedEvidenceRecordForIdentifier:identifier];
    NSDictionary *summary=PCEAuthorityReadSummary(record);
    @synchronized(self) { _immutableEvidenceProofsCompleted++; }
    [self retainImmutableProofForIdentifier:identifier recordPath:recordPath record:record summary:summary proofStarted:proofStarted];
    return summary;
}

/* REPLAY_BOUNDED_RECORD_SNAPSHOT.
 * Pure replay of evidence validity from append-only history (no writes).  Every
 * immutable record is still fully parsed and SHA-256/size validated, but inside
 * its own autorelease pool, and only its validated authority SUMMARY (kind,
 * verificationEligible, createdAt, premise references) enters the operation-
 * scoped snapshot. */
/* Incrementally build a fixed-size owner presentation while the verified replay
 * already visits each evidence item. No second historical scan is performed. */
/* Both append-only transition families use this persisted representation.
 * NSNumber coercion must never turn a Boolean or fraction into an ordinal. */
static BOOL PCEValidTransitionOrdinal(id value)
{
    return [value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)!=CFBooleanGetTypeID() &&
        !CFNumberIsFloatType((CFNumberRef)value) && [value longLongValue]>0 &&
        [value unsignedLongLongValue]<=(unsigned long long)UINT_MAX;
}

static BOOL PCECorrectionCueInsert(NSMutableArray *rows, NSString *identifier, NSDictionary *entry)
{
    NSString *transition=[entry objectForKey:@"transitionIdentifier"], *reason=[entry objectForKey:@"reason"];
    NSDate *date=[entry objectForKey:@"updatedAt"];
    if (!PCESafeIdentifier(identifier) || !PCESafeIdentifier(transition) || ![reason isKindOfClass:[NSString class]] || ![date isKindOfClass:[NSDate class]]) return NO;
    /* Property-list dates persist at whole-second precision. Sort the warm cue
       on the same precision so a cold replay selects the same bounded rows. */
    date=[NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)(long long)[date timeIntervalSince1970]];
    NSUInteger n=MIN([reason length],256U);
    if (n>0U && n<[reason length]) { unichar ch=[reason characterAtIndex:n-1U]; if (ch>=0xD800U && ch<=0xDBFFU) n--; }
    NSDictionary *row=[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"evidenceIdentifier",transition,@"transitionIdentifier",@"INVALIDATED",@"status",[reason substringToIndex:n],@"reason",[NSNumber numberWithBool:(n<[reason length])],@"reasonTruncated",([entry objectForKey:@"evidenceTransitionOrdinal"] ?: [NSNumber numberWithInt:0]),@"evidenceTransitionOrdinal",date,@"updatedAt",nil];
    NSUInteger position=0U;
    while (position<[rows count]) {
        NSDictionary *existing=[rows objectAtIndex:position]; NSComparisonResult order=[date compare:[existing objectForKey:@"updatedAt"]];
        if (order==NSOrderedDescending || (order==NSOrderedSame && [identifier compare:[existing objectForKey:@"evidenceIdentifier"]]==NSOrderedAscending)) break;
        position++;
    }
    if (position<4U) { [rows insertObject:row atIndex:position]; if ([rows count]>4U) [rows removeLastObject]; }
    return YES;
}

- (NSMutableDictionary *)replayCurrentEvidenceStateFromHistoryWithRecords:(NSMutableDictionary *)evidenceRecords files:(NSArray *)files transitions:(NSArray *)transitionFiles correctionCue:(NSDictionary **)cueOut
{
    NSMutableArray *cueRows=[NSMutableArray array]; NSUInteger cueTotal=0U; BOOL cueValid=YES;
    NSMutableDictionary *transitionProofs=[NSMutableDictionary dictionary];
    NSMutableDictionary *transitionHashes=[NSMutableDictionary dictionary];
    if (evidenceRecords==nil || files==nil || transitionFiles==nil || _authorityReadFailure!=nil) return nil;
    NSEnumerator *ee=[files objectEnumerator];
    NSString *filename=nil;
    while ((filename=[ee nextObject])!=nil) {
        if (![[filename pathExtension] isEqualToString:@"plist"]) continue;
        NSAutoreleasePool *recordPool=[[NSAutoreleasePool alloc] init];
        NSString *identifier=[filename stringByDeletingPathExtension];
        /* G5C12 N-1: the full proof below, or its retained result while both immutable files are unchanged */
        NSDictionary *summary=[self replayEvidenceSummaryForRecordFilename:filename];
        if (summary!=nil) [evidenceRecords setObject:summary forKey:identifier];
        else if (PCEIsAuthorityRecordName(filename))   /* G5C9 CD-17: present but invalid is damage, never absence */
            [self noteAuthorityReadFailureAtPath:[[self evidenceRoot] stringByAppendingPathComponent:filename]
                                            what:@"evidence record is present but fails validation (object identity, fields or investigation)"];
        [recordPool drain];
    }

    NSMutableDictionary *evidenceTransitionsByIdentifier=[NSMutableDictionary dictionary];
    NSEnumerator *ete=[transitionFiles objectEnumerator];
    while ((filename=[ete nextObject])!=nil) {
        if (![[filename pathExtension] isEqualToString:@"plist"]) continue;
        NSAutoreleasePool *transitionPool=[[NSAutoreleasePool alloc] init];
        NSString *transitionPath=[[self evidenceTransitionsRoot] stringByAppendingPathComponent:filename];
        pcei_file_identity proofBefore,proofAfter;
        BOOL observed=PCEImmutableFileIdentityAtPath(transitionPath,&proofBefore);
        NSDictionary *transition=[self authorityRecordNamed:filename inRoot:[self evidenceTransitionsRoot]];
        if (transition!=nil && (!observed || !PCEImmutableFileIdentityAtPath(transitionPath,&proofAfter) || !PCEIFileIdentityEqual(&proofBefore,&proofAfter))) {
            [self noteAuthorityReadFailureAtPath:transitionPath what:@"evidence transition changed while authority was replayed"];
            [transitionPool drain]; return nil;
        }
        if (transition==nil && _authorityReadFailure!=nil) { [transitionPool drain]; return nil; }
        id identifier=[transition objectForKey:@"evidenceIdentifier"];
        if (transition!=nil && (!PCESafeIdentifier(identifier) || [evidenceRecords objectForKey:identifier]==nil)) {
            [self noteAuthorityReadFailureAtPath:[[self evidenceTransitionsRoot] stringByAppendingPathComponent:filename] what:@"evidence transition parent is invalid or unavailable"];
            [transitionPool drain]; return nil;
        }
        if (transition!=nil) {
            NSString *tid=[transition objectForKey:@"evidenceTransitionIdentifier"];
            if ([tid isKindOfClass:[NSString class]]) {
                [transitionProofs setObject:[NSData dataWithBytes:&proofAfter length:sizeof(proofAfter)] forKey:tid];
                if (!PCEIImmutableProofCacheable(&proofBefore,&proofAfter,(long long)time(NULL))) {
                    NSData *bytes=PCEReadBoundRegularFileWithLimit(transitionPath,PCEMaximumAuthorityPlistBytes);
                    id decoded=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
                    NSString *sha=(bytes!=nil ? PCESHA256ForData(bytes) : nil); pcei_file_identity hashAfter;
                    if (sha==nil || ![transition isEqualToDictionary:decoded] || !PCEImmutableFileIdentityAtPath(transitionPath,&hashAfter) ||
                        !PCEIFileIdentityEqual(&proofAfter,&hashAfter)) {
                        [self noteAuthorityReadFailureAtPath:transitionPath what:@"unsettled transition changed during replay proof"]; [transitionPool drain]; return nil;
                    }
                    [transitionHashes setObject:sha forKey:tid];
                }
            }
            /* The collection retains the decoded transition across the drain. */
            NSMutableArray *items=[evidenceTransitionsByIdentifier objectForKey:identifier];
            if (items==nil) {
                items=[[NSMutableArray alloc] init];
                [evidenceTransitionsByIdentifier setObject:items forKey:identifier];
                [items release];
            }
            [items addObject:transition];
        }
        [transitionPool drain];
    }

    NSMutableDictionary *evidenceState=[NSMutableDictionary dictionary];
    NSEnumerator *evidenceKeyEnumerator=[evidenceRecords keyEnumerator];
    NSString *evidenceIdentifier=nil;
    while ((evidenceIdentifier=[evidenceKeyEnumerator nextObject])!=nil) {
        NSDictionary *record=[evidenceRecords objectForKey:evidenceIdentifier];
        NSMutableArray *transitions=[evidenceTransitionsByIdentifier objectForKey:evidenceIdentifier];
        if (transitions==nil) transitions=[NSMutableArray array];
        [transitions sortUsingDescriptors:[NSArray arrayWithObject:
            [[[NSSortDescriptor alloc] initWithKey:@"evidenceTransitionOrdinal" ascending:YES] autorelease]]];
        NSString *currentStatus=@"VALID";
        NSString *lastTransition=@"";
        NSString *lastReason=@"";
        NSDate *updatedAt=[record objectForKey:@"createdAt"];
        unsigned int expectedOrdinal=1U;
        BOOL chainValid=YES;
        NSEnumerator *transitionEnumerator=[transitions objectEnumerator];
        NSDictionary *transition=nil;
        while ((transition=[transitionEnumerator nextObject])!=nil) {
            id transitionIdentifier=[transition objectForKey:@"evidenceTransitionIdentifier"];
            NSNumber *ordinal=[transition objectForKey:@"evidenceTransitionOrdinal"];
            NSString *fromStatus=[transition objectForKey:@"fromStatus"];
            NSString *toStatus=[transition objectForKey:@"toStatus"];
            NSString *reason=[transition objectForKey:@"reason"];
            NSArray *refs=[transition objectForKey:@"evidenceReferences"];
            if (!PCESafeIdentifier(transitionIdentifier) ||
                !PCEValidTransitionOrdinal(ordinal) || [ordinal unsignedIntValue]!=expectedOrdinal ||
                ![[transition objectForKey:@"evidenceIdentifier"] isEqualToString:evidenceIdentifier] ||
                ![fromStatus isEqualToString:currentStatus] || ![toStatus isEqualToString:PCEEvidenceInvalidated] ||
                ![reason isKindOfClass:[NSString class]] || [reason length]==0U ||
                ![[transition objectForKey:@"creator"] isKindOfClass:[NSString class]] ||
                ![[transition objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] ||
                ![[transition objectForKey:@"validationAuthority"] isEqualToString:PCETransitionValidationAuthority] ||
                ![[transition objectForKey:@"validationResult"] isEqualToString:@"ACCEPTED"] ||
                ![self replayEvidenceReferencesAreStructurallyValid:refs verificationRequired:YES validatedEvidenceRecords:evidenceRecords] ||
                [refs containsObject:evidenceIdentifier]) {
                chainValid=NO;
                break;
            }
            currentStatus=toStatus;
            lastTransition=transitionIdentifier;
            lastReason=reason;
            updatedAt=[transition objectForKey:@"createdAt"];
            expectedOrdinal++;
        }
        if (!chainValid) {   /* G5C9 CD-17: an evidence transition chain that does not replay is damage */
            [self noteAuthorityReadFailureAtPath:[self evidenceTransitionsRoot]
                                            what:[NSString stringWithFormat:@"evidence %@ has a transition chain that does not replay", evidenceIdentifier]];
            continue;
        }
        {
            NSMutableDictionary *replayedEntry=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                currentStatus,@"status",lastTransition,@"transitionIdentifier",
                [NSNumber numberWithUnsignedInt:(expectedOrdinal-1U)],@"evidenceTransitionOrdinal",
                lastReason,@"reason",(updatedAt!=nil?updatedAt:[NSDate date]),@"updatedAt",nil];
            /* G5C12 N-2: the record's durable creation recency */
            if ([[record objectForKey:@"createdAt"] isKindOfClass:[NSDate class]])
                [replayedEntry setObject:[record objectForKey:@"createdAt"] forKey:@"createdAt"];
            if ([[record objectForKey:@"authorityStoreOrdinal"] isKindOfClass:[NSNumber class]])
                [replayedEntry setObject:[record objectForKey:@"authorityStoreOrdinal"] forKey:@"authorityStoreOrdinal"];
            [evidenceState setObject:replayedEntry forKey:evidenceIdentifier];
            if ([currentStatus isEqualToString:@"INVALIDATED"]) { cueTotal++; if (!PCECorrectionCueInsert(cueRows,evidenceIdentifier,replayedEntry)) cueValid=NO; }
        }
    }
    if (cueOut!=NULL && cueValid) {
        NSMutableDictionary *selectedProofs=[NSMutableDictionary dictionary], *selectedHashes=[NSMutableDictionary dictionary];
        for (NSDictionary *row in cueRows) {
            NSString *tid=[row objectForKey:@"transitionIdentifier"]; NSData *proof=[transitionProofs objectForKey:tid];
            if (proof==nil) { cueValid=NO; break; } [selectedProofs setObject:proof forKey:tid];
            if ([transitionHashes objectForKey:tid]!=nil) [selectedHashes setObject:[transitionHashes objectForKey:tid] forKey:tid];
        }
        *cueOut=(cueValid ? [NSDictionary dictionaryWithObjectsAndKeys:cueRows,@"corrections",[NSNumber numberWithUnsignedInteger:cueTotal],@"total",selectedProofs,@"transitionProofs",selectedHashes,@"transitionHashes",nil] : nil);
    } else if (cueOut!=NULL) *cueOut=nil;
    return evidenceState;
}

/* Directory and at most four transition identities fence the disposable cue.
 * Any external change requires a new owner replay, never a guessed update. */
static NSData *PCECorrectionDirectoryIdentity(NSString *path)
{
    struct stat st; pcei_file_identity identity;
    if (lstat([path fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) return nil;
    memset(&identity,0,sizeof(identity)); identity.device=st.st_dev; identity.inode=st.st_ino;
    identity.size=st.st_size; identity.mode=st.st_mode;
    identity.mtime_sec=st.st_mtimespec.tv_sec; identity.mtime_nsec=st.st_mtimespec.tv_nsec;
    identity.ctime_sec=st.st_ctimespec.tv_sec; identity.ctime_nsec=st.st_ctimespec.tv_nsec;
    return [NSData dataWithBytes:&identity length:sizeof(identity)];
}

- (void)installScientificCorrectionCue:(NSDictionary *)cue
{
    NSMutableDictionary *witnesses=[NSMutableDictionary dictionary];
    NSData *directory=PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot]);
    NSNumber *mark=[[self authorityMarks] objectForKey:@"EvidenceTransitions"];
    BOOL valid=(cue!=nil && directory!=nil && [mark isKindOfClass:[NSNumber class]]);
    for (NSDictionary *row in [cue objectForKey:@"corrections"]) {
        NSString *eid=[row objectForKey:@"evidenceIdentifier"], *tid=[row objectForKey:@"transitionIdentifier"];
        NSString *path=[[self evidenceTransitionsRoot] stringByAppendingPathComponent:[tid stringByAppendingPathExtension:@"plist"]];
        pcei_file_identity before, after;
        if (!PCEImmutableFileIdentityAtPath(path,&before)) { valid=NO; break; }
        NSDictionary *record=PCEReadBoundDictionaryPropertyList(path);
        NSData *recordedProof=[[cue objectForKey:@"transitionProofs"] objectForKey:tid];
        if (!PCEImmutableFileIdentityAtPath(path,&after) || !PCEIFileIdentityEqual(&before,&after) ||
            !PCEIImmutableProofCacheable(&before,&after,(long long)time(NULL)) ||
            !PCEScopeIdentityEqual(recordedProof,[NSData dataWithBytes:&after length:sizeof(after)]) ||
            ![[record objectForKey:@"evidenceTransitionIdentifier"] isEqual:tid] ||
            ![[record objectForKey:@"evidenceIdentifier"] isEqual:eid] ||
            ![[record objectForKey:@"fromStatus"] isEqual:@"VALID"] || ![[record objectForKey:@"toStatus"] isEqual:@"INVALIDATED"] ||
            ![[record objectForKey:@"reason"] isKindOfClass:[NSString class]] ||
            ![[record objectForKey:@"reason"] hasPrefix:[row objectForKey:@"reason"]] ||
            (![[row objectForKey:@"reasonTruncated"] boolValue] && ![[record objectForKey:@"reason"] isEqual:[row objectForKey:@"reason"]]) ||
            !PCEValidTransitionOrdinal([record objectForKey:@"evidenceTransitionOrdinal"]) ||
            !PCEValidTransitionOrdinal([row objectForKey:@"evidenceTransitionOrdinal"]) ||
            ![[record objectForKey:@"evidenceTransitionOrdinal"] isEqual:[row objectForKey:@"evidenceTransitionOrdinal"]] ||
            ![[record objectForKey:@"validationAuthority"] isEqual:PCETransitionValidationAuthority] ||
            ![[record objectForKey:@"validationResult"] isEqual:@"ACCEPTED"]) { valid=NO; break; }
        [witnesses setObject:[NSData dataWithBytes:&after length:sizeof(after)] forKey:path];
        NSString *evidencePath=[[self evidenceRoot] stringByAppendingPathComponent:[eid stringByAppendingPathExtension:@"plist"]];
        pcei_file_identity evidenceBefore, evidenceAfter, objectBefore, objectAfter;
        long long proofStarted=(long long)time(NULL);
        if (!PCEImmutableFileIdentityAtPath(evidencePath,&evidenceBefore)) { valid=NO; break; }
        NSDictionary *evidence=PCEReadBoundDictionaryPropertyList(evidencePath); NSString *objectPath=[evidence objectForKey:@"evidenceObjectPath"];
        if (![[evidence objectForKey:@"evidenceIdentifier"] isEqual:eid] ||
            !PCEImmutableFileIdentityAtPath(objectPath,&objectBefore) || !PCEIImmutableProofCacheable(&evidenceBefore,&objectBefore,proofStarted) ||
            [self reusableImmutableProofSummaryForIdentifier:eid recordPath:evidencePath]==nil ||
            !PCEImmutableFileIdentityAtPath(evidencePath,&evidenceAfter) ||
            !PCEImmutableFileIdentityAtPath(objectPath,&objectAfter) || !PCEIFileIdentityEqual(&evidenceBefore,&evidenceAfter) ||
            !PCEIFileIdentityEqual(&objectBefore,&objectAfter)) { valid=NO; break; }
        [witnesses setObject:[NSData dataWithBytes:&evidenceAfter length:sizeof(evidenceAfter)] forKey:evidencePath];
        [witnesses setObject:[NSData dataWithBytes:&objectAfter length:sizeof(objectAfter)] forKey:objectPath];
    }
    if (!PCEScopeIdentityEqual(directory,PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot]))) valid=NO;
    if (![[[self authorityMarks] objectForKey:@"EvidenceTransitions"] isEqual:mark]) valid=NO;
    @synchronized(self) {
        [_scientificCorrectionCue release]; _scientificCorrectionCue=(valid ? [cue copy] : nil);
        [_scientificCorrectionWitnesses release]; _scientificCorrectionWitnesses=(valid ? [witnesses copy] : nil);
        [_scientificCorrectionDirectoryIdentity release]; _scientificCorrectionDirectoryIdentity=(valid ? [directory copy] : nil);
        [_scientificCorrectionTransitionMark release]; _scientificCorrectionTransitionMark=(valid ? [mark copy] : nil);
    }
}

/* Capture only the selected correction files at the already-validated owner
 * mutation boundary. The hashes are disposable proof for one deferred attempt,
 * not an authority or a new persistent record. */
- (NSDictionary *)correctionPendingFileChecksForCue:(NSDictionary *)cue
{
    NSMutableDictionary *checks=[NSMutableDictionary dictionary];
    for (NSDictionary *row in [cue objectForKey:@"corrections"]) {
        NSString *eid=[row objectForKey:@"evidenceIdentifier"], *tid=[row objectForKey:@"transitionIdentifier"];
        NSString *tp=[[self evidenceTransitionsRoot] stringByAppendingPathComponent:[tid stringByAppendingPathExtension:@"plist"]];
        NSString *ep=[[self evidenceRoot] stringByAppendingPathComponent:[eid stringByAppendingPathExtension:@"plist"]];
        NSDictionary *record=PCEReadBoundDictionaryPropertyList(ep);
        NSString *op=[record objectForKey:@"evidenceObjectPath"];
        pcei_file_identity evidenceBefore,evidenceAfter,objectBefore,objectAfter;
        if (!PCEImmutableFileIdentityAtPath(ep,&evidenceBefore) || !PCEImmutableFileIdentityAtPath(op,&objectBefore)) return nil;
        NSDictionary *summary=[self reusableImmutableProofSummaryForIdentifier:eid recordPath:ep];
        NSDictionary *validated=(summary==nil ? [self validatedEvidenceRecordForIdentifier:eid] : record);
        if (validated==nil || ![validated isEqualToDictionary:record] || !PCEImmutableFileIdentityAtPath(ep,&evidenceAfter) ||
            !PCEImmutableFileIdentityAtPath(op,&objectAfter) || !PCEIFileIdentityEqual(&evidenceBefore,&evidenceAfter) || !PCEIFileIdentityEqual(&objectBefore,&objectAfter)) return nil;
        for (NSString *path in [NSArray arrayWithObjects:tp,ep,(op ?: @""),nil]) {
            pcei_file_identity before,after; NSString *sha=nil; unsigned long long size=0ULL;
            if (!PCEImmutableFileIdentityAtPath(path,&before)) return nil;
            if ([path isEqual:op]) { sha=[record objectForKey:@"evidenceObjectSHA256"]; size=[[record objectForKey:@"evidenceObjectSize"] unsignedLongLongValue]; }
            else if (!PCEBoundRegularFileSHA256AndSize(path,&sha,&size)) return nil;
            if (![sha isKindOfClass:[NSString class]] ||
                !PCEImmutableFileIdentityAtPath(path,&after) || !PCEIFileIdentityEqual(&before,&after)) return nil;
            if ([path isEqual:tp] && !PCEScopeIdentityEqual([[cue objectForKey:@"transitionProofs"] objectForKey:tid],[NSData dataWithBytes:&after length:sizeof(after)])) return nil;
            if ([path isEqual:tp] && [[cue objectForKey:@"transitionHashes"] objectForKey:tid]!=nil && ![sha isEqual:[[cue objectForKey:@"transitionHashes"] objectForKey:tid]]) return nil;
            if ([path isEqual:op] && (!PCEIFileIdentityEqual(&objectAfter,&after) || size!=(unsigned long long)after.size)) return nil;
            [checks setObject:[NSDictionary dictionaryWithObjectsAndKeys:sha,@"sha",[NSNumber numberWithUnsignedLongLong:size],@"size",[NSData dataWithBytes:&after length:sizeof(after)],@"identity",[NSNumber numberWithBool:[path isEqual:op]],@"object",nil] forKey:path];
        }
        if (![validated isEqualToDictionary:PCEReadBoundDictionaryPropertyList(ep)]) return nil;
    }
    return checks;
}

- (void)stageScientificCorrectionCue:(NSDictionary *)cue
{
    NSDictionary *checks=[self correctionPendingFileChecksForCue:cue];
    NSDictionary *priorChecks=[_scientificCorrectionPending objectForKey:@"checks"];
    for (NSString *path in checks) {
        NSDictionary *previous=[priorChecks objectForKey:path], *current=[checks objectForKey:path];
        NSData *verified=[_scientificCorrectionWitnesses objectForKey:path];
        if ((previous!=nil && (![[previous objectForKey:@"sha"] isEqual:[current objectForKey:@"sha"]] || ![[previous objectForKey:@"size"] isEqual:[current objectForKey:@"size"]])) ||
            (previous==nil && verified!=nil && !PCEScopeIdentityEqual(verified,[current objectForKey:@"identity"]))) { checks=nil; break; }
    }
    NSData *directory=PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot]);
    NSNumber *mark=[[self authorityMarks] objectForKey:@"EvidenceTransitions"];
    NSDictionary *pending=(cue!=nil && checks!=nil && directory!=nil && [mark isKindOfClass:[NSNumber class]] ?
        [NSDictionary dictionaryWithObjectsAndKeys:cue,@"cue",checks,@"checks",directory,@"directory",mark,@"mark",[NSNumber numberWithLongLong:(long long)time(NULL)],@"stagedSecond",nil] : nil);
    @synchronized(self) { [_scientificCorrectionPending release]; _scientificCorrectionPending=[pending copy]; }
}

- (void)promoteScientificCorrectionCueIfSettled
{
    NSDictionary *pending=nil; long long now=(long long)time(NULL);
    @synchronized(self) { if (_scientificCorrectionCue==nil && _scientificCorrectionPending!=nil && now>[[_scientificCorrectionPending objectForKey:@"stagedSecond"] longLongValue]) pending=[_scientificCorrectionPending retain]; }
    if (pending==nil) return;
    BOOL valid=(_authorityHealthy && _authorityReadFailure==nil && !_authorityRecoveryUncertain &&
        [[pending objectForKey:@"mark"] isEqual:[[self authorityMarks] objectForKey:@"EvidenceTransitions"]] &&
        PCEScopeIdentityEqual([pending objectForKey:@"directory"],PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot])));
    NSDictionary *checks=[pending objectForKey:@"checks"], *cue=[pending objectForKey:@"cue"];
    for (NSString *path in checks) {
        pcei_file_identity before,after; NSString *sha=nil; unsigned long long size=0ULL; NSDictionary *expected=[checks objectForKey:path];
        BOOL object=[[expected objectForKey:@"object"] boolValue];
        if (!valid || !PCEImmutableFileIdentityAtPath(path,&before) ||
            !PCEIImmutableProofCacheable(&before,&before,now) || !PCEScopeIdentityEqual([expected objectForKey:@"identity"],[NSData dataWithBytes:&before length:sizeof(before)]) ||
            (!object && (!PCEBoundRegularFileSHA256AndSize(path,&sha,&size) || ![sha isEqual:[expected objectForKey:@"sha"]] || size!=[[expected objectForKey:@"size"] unsignedLongLongValue])) ||
            (object && (unsigned long long)before.size!=[[expected objectForKey:@"size"] unsignedLongLongValue]) ||
            !PCEImmutableFileIdentityAtPath(path,&after) || !PCEIFileIdentityEqual(&before,&after)) { valid=NO; break; }
    }
    if (valid) for (NSDictionary *row in [cue objectForKey:@"corrections"]) {
        NSString *eid=[row objectForKey:@"evidenceIdentifier"];
        if ([self replayEvidenceSummaryForRecordFilename:[eid stringByAppendingPathExtension:@"plist"]]==nil) { valid=NO; break; }
    }
    if (valid) for (NSString *path in checks) {
        pcei_file_identity after;
        if (!PCEImmutableFileIdentityAtPath(path,&after) || !PCEScopeIdentityEqual([[checks objectForKey:path] objectForKey:@"identity"],[NSData dataWithBytes:&after length:sizeof(after)])) { valid=NO; break; }
    }
    if (valid && [[pending objectForKey:@"mark"] isEqual:[[self authorityMarks] objectForKey:@"EvidenceTransitions"]] &&
        PCEScopeIdentityEqual([pending objectForKey:@"directory"],PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot])))
        [self installScientificCorrectionCue:cue];
    @synchronized(self) { if (_scientificCorrectionPending==pending) { [_scientificCorrectionPending release]; _scientificCorrectionPending=nil; } }
    [pending release];
}

- (NSDictionary *)scientificCorrectionContinuityCue
{
    [self promoteScientificCorrectionCueIfSettled];
    NSDictionary *identity=[self currentEvidenceStateFileIdentity]; NSNumber *mark=[[self authorityMarks] objectForKey:@"EvidenceTransitions"]; NSDictionary *answer=nil;
    @synchronized(self) {
        if (_authorityHealthy && _authorityReadFailure==nil && !_authorityRecoveryUncertain && identity!=nil &&
            [_currentEvidenceStateProvenIdentity isEqualToDictionary:identity] && _scientificCorrectionCue!=nil &&
            [_scientificCorrectionTransitionMark isEqual:mark] && PCEScopeIdentityEqual(_scientificCorrectionDirectoryIdentity,PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot]))) {
            BOOL valid=YES;
            for (NSString *path in _scientificCorrectionWitnesses) {
                pcei_file_identity observed;
                if (!PCEImmutableFileIdentityAtPath(path,&observed) ||
                    !PCEScopeIdentityEqual([_scientificCorrectionWitnesses objectForKey:path],[NSData dataWithBytes:&observed length:sizeof(observed)])) { valid=NO; break; }
            }
            if (valid && [_currentEvidenceStateProvenIdentity isEqualToDictionary:[self currentEvidenceStateFileIdentity]] &&
                [_scientificCorrectionTransitionMark isEqual:[[self authorityMarks] objectForKey:@"EvidenceTransitions"]] &&
                PCEScopeIdentityEqual(_scientificCorrectionDirectoryIdentity,PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot]))) answer=[_scientificCorrectionCue retain];
        }
    }
    return [answer autorelease];
}

/* PROJECTION_PROVENANCE: authority reads consult only `status`. */
- (BOOL)currentEvidenceStateProjection:(NSDictionary *)projection matchesHistoryReplay:(NSDictionary *)replayed
{
    if (![projection isKindOfClass:[NSDictionary class]] || ![replayed isKindOfClass:[NSDictionary class]]) return NO;
    NSMutableSet *keys=[NSMutableSet setWithArray:[projection allKeys]];
    [keys addObjectsFromArray:[replayed allKeys]];
    NSEnumerator *e=[keys objectEnumerator]; id key=nil;
    while ((key=[e nextObject])!=nil) {
        id left=[[projection objectForKey:key] isKindOfClass:[NSDictionary class]] ? [[projection objectForKey:key] objectForKey:@"status"] : nil;
        id right=[[replayed objectForKey:key] isKindOfClass:[NSDictionary class]] ? [[replayed objectForKey:key] objectForKey:@"status"] : nil;
        BOOL leftValid=([left isKindOfClass:[NSString class]] && [left isEqualToString:@"VALID"]);
        BOOL rightValid=([right isKindOfClass:[NSString class]] && [right isEqualToString:@"VALID"]);
        if (leftValid!=rightValid) return NO;
        if (!leftValid && !((left==nil && right==nil) || [left isEqual:right])) return NO;
    }
    return YES;
}

- (BOOL)rebuildDerivedCachesFromHistoryReadOnly:(BOOL)readOnly current:(NSDictionary **)currentOut
{
    return [self rebuildDerivedCachesFromHistoryReadOnly:readOnly current:currentOut evidence:NULL];
}

- (BOOL)rebuildDerivedCachesFromHistoryReadOnly:(BOOL)readOnly current:(NSDictionary **)currentOut evidence:(NSDictionary **)evidenceOut
{
    NSMutableDictionary *evidenceRecords=[NSMutableDictionary dictionary];
    NSDictionary *priorStateProjection=nil;
    NSData *priorProjectionBytes=nil; pcei_file_identity priorProjectionIdentity, observedProjectionIdentity;
    BOOL priorProjectionPresent=NO;
    NSString *priorProjectionPath=[self currentStatePath];
    if (!readOnly) {
        struct stat observed;
        if (lstat([priorProjectionPath fileSystemRepresentation],&observed)==0) {
            priorProjectionPresent=YES;
            if (!S_ISREG(observed.st_mode) || !PCEImmutableFileIdentityAtPath(priorProjectionPath,&priorProjectionIdentity) ||
                (priorProjectionBytes=PCEReadBoundRegularFileWithLimit(priorProjectionPath,PCEMaximumAuthorityPlistBytes))==nil ||
                !PCEImmutableFileIdentityAtPath(priorProjectionPath,&observedProjectionIdentity) ||
                !PCEIFileIdentityEqual(&priorProjectionIdentity,&observedProjectionIdentity)) return NO;
            id decoded=[NSPropertyListSerialization propertyListFromData:priorProjectionBytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
            if (![decoded isKindOfClass:[NSDictionary class]]) return NO;
            priorStateProjection=decoded;
        } else if (errno!=ENOENT) return NO;
    }
    NSDictionary *marks=nil; NSMutableDictionary *rolled=[NSMutableDictionary dictionary];
    NSArray *evidenceFiles=[self evidenceFiles], *stateFiles=[self stateItemFiles], *transitionFiles=[self transitionFiles], *evidenceTransitions=[self evidenceTransitionFiles];
    {   /* G5C9 CD-16: every authority store agrees with its committed high-water mark before anything is replayed */
        marks=[self authorityMarks];
        if (marks==nil) {
            [self noteAuthorityReadFailureAtPath:[self authorityMarkPath] what:@"authority high-water mark is missing or malformed"];
            return NO;
        }
        [self checkAuthorityStore:@"Evidence" files:evidenceFiles marks:marks rollForward:rolled];
        [self checkAuthorityStore:@"StateItems" files:stateFiles marks:marks rollForward:rolled];
        [self checkAuthorityStore:@"Transitions" files:transitionFiles marks:marks rollForward:rolled];
        [self checkAuthorityStore:@"EvidenceTransitions" files:evidenceTransitions marks:marks rollForward:rolled];
        if (_authorityReadFailure!=nil) return NO;
    }
    NSDictionary *replayedCue=nil;
    NSMutableDictionary *evidenceState=[self replayCurrentEvidenceStateFromHistoryWithRecords:evidenceRecords files:evidenceFiles transitions:evidenceTransitions correctionCue:&replayedCue];
    if (evidenceState==nil) return NO;
    NSString *filename=nil;
    if (_authorityReadFailure!=nil) return NO;   /* IR1 D-04: never derive current state from a partial history */
    NSMutableDictionary *stateItems=[NSMutableDictionary dictionary];
    NSEnumerator *se=[stateFiles objectEnumerator];
    while ((filename=[se nextObject])!=nil) {
        if (![[filename pathExtension] isEqualToString:@"plist"]) continue;
        NSString *identifier=[filename stringByDeletingPathExtension];
        if (PCEIsAuthorityRecordName(filename) &&   /* IR1 D-04: unreadable, not merely invalid */
            PCEReadBoundDictionaryPropertyList([[self stateItemsRoot] stringByAppendingPathComponent:filename])==nil)
            [self noteAuthorityReadFailureAtPath:[[self stateItemsRoot] stringByAppendingPathComponent:filename] what:@"state record is present but unreadable or malformed"];
        NSDictionary *item=[self validatedStateItemRecordForIdentifier:identifier];
        if (item!=nil) [stateItems setObject:item forKey:identifier];
        else if (PCEIsAuthorityRecordName(filename))   /* G5C9 CD-17 */
            [self noteAuthorityReadFailureAtPath:[[self stateItemsRoot] stringByAppendingPathComponent:filename]
                                            what:@"state record is present but fails validation"];
    }
    /* Dependencies must resolve to replay-admissible immutable state records. */
    NSMutableArray *invalidStateItems=[NSMutableArray array];
    NSEnumerator *stateKeyEnumerator=[stateItems keyEnumerator];
    NSString *stateIdentifier=nil;
    while ((stateIdentifier=[stateKeyEnumerator nextObject])!=nil) {
        NSDictionary *item=[stateItems objectForKey:stateIdentifier];
        NSEnumerator *dependencyEnumerator=[[item objectForKey:@"dependencyStateItemIdentifiers"] objectEnumerator];
        NSString *dependency=nil;
        while ((dependency=[dependencyEnumerator nextObject])!=nil) {
            if ([stateItems objectForKey:dependency]==nil) {
                [invalidStateItems addObject:stateIdentifier];
                [self noteAuthorityReadFailureAtPath:[self stateItemsRoot]   /* G5C9 CD-17: a missing dependency is damage */
                                                what:[NSString stringWithFormat:@"state item %@ depends on %@, which is not a valid record", stateIdentifier, dependency]];
                break;
            }
        }
    }
    [stateItems removeObjectsForKeys:invalidStateItems];

    /* Live creation only admits dependencies that already have current authority.
       Therefore retained immutable state must admit at least one topological
       ordering too. A cycle (or any item depending on a cycle) could never have
       been created by the live API and must not acquire authority during replay. */
    NSMutableDictionary *dependencyAdmissible=[NSMutableDictionary dictionary];
    BOOL dependencyProgress=YES;
    while (dependencyProgress) {
        dependencyProgress=NO;
        NSArray *candidateIdentifiers=[stateItems allKeys];
        NSEnumerator *candidateEnumerator=[candidateIdentifiers objectEnumerator];
        NSString *candidateIdentifier=nil;
        while ((candidateIdentifier=[candidateEnumerator nextObject])!=nil) {
            if ([dependencyAdmissible objectForKey:candidateIdentifier]!=nil) continue;
            NSDictionary *candidate=[stateItems objectForKey:candidateIdentifier];
            NSArray *dependencies=[candidate objectForKey:@"dependencyStateItemIdentifiers"];
            BOOL allDependenciesAdmitted=YES;
            NSEnumerator *dependencyEnumerator=[dependencies objectEnumerator];
            NSString *dependency=nil;
            while ((dependency=[dependencyEnumerator nextObject])!=nil) {
                if ([dependencyAdmissible objectForKey:dependency]==nil) {
                    allDependenciesAdmitted=NO;
                    break;
                }
            }
            if (allDependenciesAdmitted) {
                [dependencyAdmissible setObject:candidate forKey:candidateIdentifier];
                dependencyProgress=YES;
            }
        }
    }
    if ([dependencyAdmissible count]!=[stateItems count])   /* G5C9 CD-17: a dependency cycle never loses items silently */
        [self noteAuthorityReadFailureAtPath:[self stateItemsRoot] what:@"state items depend on one another cyclically"];
    stateItems=[NSMutableDictionary dictionaryWithDictionary:dependencyAdmissible];

    NSMutableDictionary *transitionsByState=[NSMutableDictionary dictionary];
    NSEnumerator *te=[transitionFiles objectEnumerator];
    while ((filename=[te nextObject])!=nil) {
        if (![[filename pathExtension] isEqualToString:@"plist"]) continue;
        NSDictionary *transition=[self authorityRecordNamed:filename inRoot:[self transitionsRoot]];
        id identifier=[transition objectForKey:@"stateItemIdentifier"];
        if (transition==nil) continue;
        if (!PCEValidTransitionOrdinal([transition objectForKey:@"transitionOrdinal"])) {
            [self noteAuthorityReadFailureAtPath:[[self transitionsRoot] stringByAppendingPathComponent:filename] what:@"state transition ordinal is invalid"];
            return NO;
        }
        if (!PCESafeIdentifier(identifier) || [stateItems objectForKey:identifier]==nil) {
            [self noteAuthorityReadFailureAtPath:[[self transitionsRoot] stringByAppendingPathComponent:filename] what:@"state transition parent is invalid or unavailable"];
            return NO;
        }
        NSMutableArray *items=[transitionsByState objectForKey:identifier];
        if (items==nil) {
            items=[NSMutableArray array];
            [transitionsByState setObject:items forKey:identifier];
        }
        [items addObject:transition];
    }

    NSMutableDictionary *current=[NSMutableDictionary dictionary];
    stateKeyEnumerator=[stateItems keyEnumerator];
    while ((stateIdentifier=[stateKeyEnumerator nextObject])!=nil) {
        NSMutableArray *transitions=[transitionsByState objectForKey:stateIdentifier];
        if ([transitions count]==0U) continue;
        [transitions sortUsingDescriptors:[NSArray arrayWithObject:
            [[[NSSortDescriptor alloc] initWithKey:@"transitionOrdinal" ascending:YES] autorelease]]];
        NSString *currentStatus=@"";
        NSArray *currentRefs=[NSArray array];
        NSString *currentSuccessor=@"";
        NSString *lastTransition=@"";
        NSDate *updatedAt=nil;
        NSNumber *lastAuthorityOrdinal=nil;   /* G5C12 N-2 */
        unsigned long long expectedOrdinal=1ULL;
        BOOL chainValid=YES;
        NSEnumerator *transitionEnumerator=[transitions objectEnumerator];
        NSDictionary *transition=nil;
        while ((transition=[transitionEnumerator nextObject])!=nil) {
            id transitionIdentifier=[transition objectForKey:@"transitionIdentifier"];
            NSNumber *ordinal=[transition objectForKey:@"transitionOrdinal"];
            NSString *fromStatus=[transition objectForKey:@"fromStatus"];
            NSString *toStatus=[transition objectForKey:@"toStatus"];
            NSString *reason=[transition objectForKey:@"reason"];
            NSArray *refs=[transition objectForKey:@"evidenceReferences"];
            NSString *successor=[transition objectForKey:@"successorStateItemIdentifier"];
            if (!PCESafeIdentifier(transitionIdentifier) ||
                !PCEValidTransitionOrdinal(ordinal) || [ordinal unsignedLongLongValue]!=expectedOrdinal ||
                ![[transition objectForKey:@"stateItemIdentifier"] isEqualToString:stateIdentifier] ||
                ![fromStatus isKindOfClass:[NSString class]] || ![fromStatus isEqualToString:currentStatus] ||
                ![self isValidStatus:toStatus] ||
                ![reason isKindOfClass:[NSString class]] || [reason length]==0U ||
                ![[transition objectForKey:@"creator"] isKindOfClass:[NSString class]] ||
                !PCESafeIdentifier([transition objectForKey:@"taskIdentifier"]) ||
                ![[transition objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] ||
                ![[transition objectForKey:@"validationAuthority"] isEqualToString:PCETransitionValidationAuthority] ||
                ![[transition objectForKey:@"validationResult"] isEqualToString:@"ACCEPTED"] ||
                ![self replayEvidenceReferencesAreStructurallyValid:refs
                    verificationRequired:NO
                    validatedEvidenceRecords:evidenceRecords]) {
                chainValid=NO;
                break;
            }
            if (expectedOrdinal==1U && ([toStatus isEqualToString:PCEStatusSuperseded] ||
                [toStatus isEqualToString:PCEStatusReopened])) {
                chainValid=NO;
                break;
            }
            if (([currentStatus isEqualToString:PCEStatusDisproved] ||
                 [currentStatus isEqualToString:PCEStatusSuperseded]) &&
                ![toStatus isEqualToString:PCEStatusReopened]) {
                chainValid=NO;
                break;
            }
            if ([toStatus isEqualToString:PCEStatusReopened] && !PCEReopenedStepAdmissible(currentStatus,currentRefs,refs)) {
                chainValid=NO;
                break;
            }
            if ([toStatus isEqualToString:PCEStatusSuperseded]) {
                if (!PCESafeIdentifier(successor) || [successor isEqualToString:stateIdentifier] ||
                    [stateItems objectForKey:successor]==nil) {
                    chainValid=NO;
                    break;
                }
            }
            else if (successor!=nil && ![successor isKindOfClass:[NSString class]]) {
                chainValid=NO;
                break;
            }
            currentStatus=toStatus;
            currentRefs=[self normalisedEvidenceReferences:refs];
            currentSuccessor=([successor isKindOfClass:[NSString class]]?successor:@"");
            lastTransition=transitionIdentifier;
            updatedAt=[transition objectForKey:@"createdAt"];
            lastAuthorityOrdinal=([[transition objectForKey:@"authorityStoreOrdinal"] isKindOfClass:[NSNumber class]]
                ? [transition objectForKey:@"authorityStoreOrdinal"] : nil);
            expectedOrdinal++;
        }
        if (!chainValid) {   /* G5C9 CD-17: a broken transition chain is damage; the item never silently loses its status */
            [self noteAuthorityReadFailureAtPath:[self transitionsRoot]
                                            what:[NSString stringWithFormat:@"state item %@ has a transition chain that does not replay", stateIdentifier]];
            continue;
        }
        {
            NSMutableDictionary *replayedEntry=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                currentStatus,@"status",@"RECORDED_SCIENTIFIC_JUDGMENT",@"statusAuthority",@"NOT_ESTABLISHED",@"scientificVerificationByPantheon",lastTransition,@"transitionIdentifier",
                [NSNumber numberWithUnsignedInt:(unsigned int)(expectedOrdinal-1ULL)],@"transitionOrdinal",
                currentRefs,@"evidenceReferences",currentSuccessor,@"successorStateItemIdentifier",
                [NSArray array],@"derivedWarnings",(updatedAt!=nil?updatedAt:[NSDate date]),@"updatedAt",nil];
            if (lastAuthorityOrdinal!=nil)   /* G5C12 N-2: the last transition's durable recency */
                [replayedEntry setObject:lastAuthorityOrdinal forKey:@"authorityStoreOrdinal"];
            [current setObject:replayedEntry forKey:stateIdentifier];
        }
    }
    if (_authorityReadFailure!=nil) return NO;   /* IR1 D-04 */
    if (!readOnly && [rolled count]>0U) {
        if (priorProjectionPresent) {
            NSData *again=PCEReadBoundRegularFileWithLimit(priorProjectionPath,PCEMaximumAuthorityPlistBytes);
            if (again==nil || ![priorProjectionBytes isEqualToData:again] || !PCEImmutableFileIdentityAtPath(priorProjectionPath,&observedProjectionIdentity) ||
                !PCEIFileIdentityEqual(&priorProjectionIdentity,&observedProjectionIdentity)) return NO;
        } else {
            struct stat observed;
            if (lstat([priorProjectionPath fileSystemRepresentation],&observed)==0 || errno!=ENOENT) return NO;
        }
    }
    if ([rolled count]>0U && readOnly) return NO;
    if ([rolled count]>0U) {
        NSMutableDictionary *advanced=[NSMutableDictionary dictionaryWithDictionary:marks];
        [advanced addEntriesFromDictionary:rolled];
        if (!PCDurableWriteObject(advanced, [self authorityMarkPath])) {
            _authorityRecoveryUncertain=YES;   /* G5C16 S5/S6: the rename may have happened with only the directory sync failing */
            [self noteAuthorityReadFailureAtPath:[self authorityMarkPath] what:@"authority high-water mark could not be rolled forward"];
            return NO;
        }
        [self declareDerivedPath:[self authorityMarkPath]];
        {   /* G5C16 S5/S6: the roll-forward committed; one identifier per store whose mark moved */
            NSEnumerator *rolledStores=[[rolled allKeys] objectEnumerator]; NSString *rolledStore=nil;
            while ((rolledStore=[rolledStores nextObject])!=nil) [_authorityRecoveryRecords addObject:[@"AuthorityHWM." stringByAppendingString:rolledStore]];
        }
    }
    /* Read-only callers receive the historical base snapshot, before warning
       projection, and never publish either disposable cache. */
    if (readOnly) {
        if (evidenceOut!=NULL) *evidenceOut=[NSDictionary dictionaryWithDictionary:evidenceState];
        if (currentOut!=NULL) *currentOut=[NSDictionary dictionaryWithDictionary:current];
        return YES;
    }

    /* Build the complete warning projection over the validated immutable graph.
       Traversal crosses a state without a current entry, just as the live
       dependent lookup does; only existing current entries receive warnings. */
    NSMutableDictionary *dependents=[NSMutableDictionary dictionary], *warningSets=[NSMutableDictionary dictionary];
    for (NSString *identifier in stateItems) {
        for (NSString *dependency in [[stateItems objectForKey:identifier] objectForKey:@"dependencyStateItemIdentifiers"]) {
            NSMutableArray *children=[dependents objectForKey:dependency];
            if (children==nil) { children=[NSMutableArray array]; [dependents setObject:children forKey:dependency]; }
            [children addObject:identifier];
        }
    }
    for (NSString *identifier in current) [warningSets setObject:[NSMutableSet set] forKey:identifier];
    for (NSString *identifier in current) {
        NSDictionary *entry=[current objectForKey:identifier];
        if (PCEIDependencyStatusStale([[[entry objectForKey:@"status"] description] UTF8String]))
            PCEReplayWarningDescendants(identifier,PCEWarningStaleDependency,dependents,warningSets,[NSMutableSet set]);
        BOOL contaminated=NO;
        for (NSString *ref in [self normalisedEvidenceReferences:[entry objectForKey:@"evidenceReferences"]]) {
            if (![[[self derivedAuthorityAssessmentForEvidenceIdentifier:ref snapshot:evidenceState
                    records:evidenceRecords premiseBudget:PCEDerivedAuthorityDefaultPremiseBudget] objectForKey:@"current"] boolValue]) {
                contaminated=YES; break;
            }
        }
        if (contaminated) {
            [[warningSets objectForKey:identifier] addObject:PCEWarningContaminatedEvidence];
            PCEReplayWarningDescendants(identifier,PCEWarningContaminatedDependency,dependents,warningSets,[NSMutableSet set]);
        }
    }
    NSArray *warningOrder=[NSArray arrayWithObjects:PCEWarningStaleDependency,PCEWarningContaminatedEvidence,PCEWarningContaminatedDependency,nil];
    for (NSString *identifier in [current allKeys]) {
        NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithDictionary:[current objectForKey:identifier]];
        NSSet *computed=[warningSets objectForKey:identifier];
        NSDictionary *prior=[priorStateProjection objectForKey:identifier];
        id oldWarnings=([prior isKindOfClass:[NSDictionary class]] ? [prior objectForKey:@"derivedWarnings"] : nil);
        id oldDate=([prior isKindOfClass:[NSDictionary class]] ? [prior objectForKey:@"warningUpdatedAt"] : nil);
        BOOL priorValid=PCEValidPriorWarnings(oldWarnings) && (oldDate==nil || [oldDate isKindOfClass:[NSDate class]]);
        BOOL same=priorValid && [[NSSet setWithArray:oldWarnings] isEqualToSet:computed];
        if (same) {
            [entry setObject:oldWarnings forKey:@"derivedWarnings"];
            if (oldDate!=nil) [entry setObject:oldDate forKey:@"warningUpdatedAt"];
        } else {
            NSMutableArray *ordered=[NSMutableArray array];
            for (NSString *warning in warningOrder) if ([computed containsObject:warning]) [ordered addObject:warning];
            [entry setObject:ordered forKey:@"derivedWarnings"];
            if ((priorValid && !same) || [ordered count]>0U) [entry setObject:[NSDate date] forKey:@"warningUpdatedAt"];
        }
        [current setObject:entry forKey:identifier];
    }
    if (_authorityReadFailure!=nil) return NO;

    /* Never publish values derived from a failed or changed first observation. */
    if (priorProjectionPresent) {
        NSData *again=PCEReadBoundRegularFileWithLimit(priorProjectionPath,PCEMaximumAuthorityPlistBytes);
        if (again==nil || ![priorProjectionBytes isEqualToData:again] || !PCEImmutableFileIdentityAtPath(priorProjectionPath,&observedProjectionIdentity) ||
            !PCEIFileIdentityEqual(&priorProjectionIdentity,&observedProjectionIdentity)) return NO;
    } else {
        struct stat observed;
        if (lstat([priorProjectionPath fileSystemRepresentation],&observed)==0 || errno!=ENOENT) return NO;
    }

    /* Equal caches retain their exact bytes only after file and parent sync,
       followed by a bound byte and identity recheck. */
    pc_mj_host_section_begin("EPI.LEDGER.PROJECTION.EVIDENCE_STATE");
    /* A failed confirmation cannot leave a former projection proof usable. */
    [self completeCurrentEvidenceStatePublicationWithIdentity:nil];
    pcei_file_identity evidenceProof, evidenceAfterIdentity;
    int evidenceConfirmed=PCEConfirmEqualProjection([self currentEvidenceStatePath],evidenceState,&evidenceProof);
    BOOL evidenceReady=NO;
    if (evidenceConfirmed==1) {
        NSDictionary *identity=[self currentEvidenceStateFileIdentity];
        if (identity!=nil && PCEImmutableFileIdentityAtPath([self currentEvidenceStatePath],&evidenceAfterIdentity) &&
            PCEIFileIdentityEqual(&evidenceProof,&evidenceAfterIdentity)) {
            [self completeCurrentEvidenceStatePublicationWithIdentity:identity];
            evidenceReady=YES;
        }
    } else if (evidenceConfirmed==0) evidenceReady=[self writeCurrentEvidenceState:evidenceState];
    pc_mj_host_section_end();
    if (!evidenceReady) return NO;

    pc_mj_host_section_begin("EPI.LEDGER.PROJECTION.CURRENT_STATE");
    if (priorProjectionPresent) {
        NSData *again=PCEReadBoundRegularFileWithLimit(priorProjectionPath,PCEMaximumAuthorityPlistBytes);
        if (again==nil || ![priorProjectionBytes isEqualToData:again] || !PCEImmutableFileIdentityAtPath(priorProjectionPath,&observedProjectionIdentity) ||
            !PCEIFileIdentityEqual(&priorProjectionIdentity,&observedProjectionIdentity)) { pc_mj_host_section_end(); return NO; }
    } else {
        struct stat observed;
        if (lstat([priorProjectionPath fileSystemRepresentation],&observed)==0 || errno!=ENOENT) { pc_mj_host_section_end(); return NO; }
    }
    int stateConfirmed=PCEConfirmEqualProjection([self currentStatePath],current,NULL);
    BOOL stateReady=(stateConfirmed==1 || (stateConfirmed==0 && [self writeCurrentState:current]));
    pc_mj_host_section_end();
    if (!stateReady) return NO;
    _authorityHealthy=YES;
    if (_authorityHealthy) {
        [self installScientificCorrectionCue:replayedCue];
        if (_scientificCorrectionCue==nil && replayedCue!=nil) [self stageScientificCorrectionCue:replayedCue];
    }
    return _authorityHealthy;
}

- (BOOL)ensureAuthorityReady
{
    /* CurrentState.plist and CurrentEvidenceState.plist are disposable projections,
       never continuing authority. Rebuild from append-only history at every
       authority-bearing mutation boundary so a same-process cache edit, stale
       projection, or prior partial refresh cannot influence the next mutation. */
    [_authorityRecoveryRecords release];
    _authorityRecoveryRecords=[[NSMutableArray alloc] init];   /* G5C16 S5/S6: per-call record of the owner recovery writes below */
    _authorityRecoveryUncertain=NO;
    _authorityHealthy=NO;
    if (_authorityReadFailure!=nil) return NO;   /* IR1 D-04: latched in this scope; the owner's next scope re-tests */
    if (![self rebuildDerivedCachesFromHistory]) return NO;
    _authorityHealthy=YES;
    return _authorityHealthy;
}

- (NSMutableDictionary *)loadCurrentState
{
    NSMutableDictionary *current = PCEReadBoundMutableDictionaryPropertyList([self currentStatePath]);
    if (current == nil) [self noteAuthorityReadFailureAtPath:[self currentStatePath] what:@"current state projection is unavailable or malformed"];
    return current;
}

- (BOOL)writeCurrentState:(NSDictionary *)currentState
{
    if (currentState == nil) return NO;
    [self noteAuthorityMutation];
    BOOL ok=PCDurableWriteObject(currentState, [self currentStatePath]);
    if (ok) [self declareDerivedPath:[self currentStatePath]];
    return ok;
}

- (NSMutableDictionary *)loadCurrentEvidenceState
{
    return PCEReadBoundMutableDictionaryPropertyList([self currentEvidenceStatePath]);
}

/* CURRENT_EVIDENCE_STATE_IDENTITY_CACHE.
 *
 * CurrentEvidenceState.plist is a disposable projection rebuilt from the
 * append-only ledger; this cache never becomes authority.  Without the cache every evidence validity question would reparse the complete (and monotonically growing) plist.  A mature investigation can ask the same
 * question hundreds of times inside one synchronous derivation.
 *
 * Reuse is therefore keyed to the actual on-disk file identity rather than a
 * turn, timer, or model-visible state.  Atomic replacement changes at least
 * the file number or modification metadata.  If identity cannot be proved,
 * callers fail closed and the cache is not used. */
- (NSDictionary *)currentEvidenceStateFileIdentity
{
    NSString *path=[self currentEvidenceStatePath];
    NSDictionary *attributes=[[NSFileManager defaultManager]
        fileAttributesAtPath:path traverseLink:NO];
    if (![attributes isKindOfClass:[NSDictionary class]]) return nil;
    NSString *type=[attributes objectForKey:NSFileType];
    if (![type isEqualToString:NSFileTypeRegular]) return nil;

    id modified=[attributes objectForKey:NSFileModificationDate];
    id size=[attributes objectForKey:NSFileSize];
    id fileNumber=[attributes objectForKey:NSFileSystemFileNumber];
    id fileSystemNumber=[attributes objectForKey:NSFileSystemNumber];
    if (modified==nil || size==nil || fileNumber==nil) return nil;

    NSMutableDictionary *identity=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        modified,@"modified",size,@"size",fileNumber,@"fileNumber",nil];
    if (fileSystemNumber!=nil) [identity setObject:fileSystemNumber forKey:@"fileSystemNumber"];
    return identity;
}

- (void)invalidateCurrentEvidenceStateReadCache
{
    @synchronized(self) {
        [_currentEvidenceStateReadCache release];
        _currentEvidenceStateReadCache=nil;
        [_currentEvidenceStateReadCacheIdentity release];
        _currentEvidenceStateReadCacheIdentity=nil;
    }
}

- (NSDictionary *)copyCurrentEvidenceStateSnapshotForRead
{
    unsigned int attempt=0U;
    for (attempt=0U; attempt<2U; attempt++) {
        NSDictionary *before=[self currentEvidenceStateFileIdentity];
        if (before==nil || _authorityReadFailure!=nil) return nil;

        NSDictionary *cachedSnapshot=nil;   /* IR1: GCC 4.0 hazard scan — no value return inside @synchronized */
        @synchronized(self) {
            if (_authorityReadFailure==nil && _currentEvidenceStateReadCache!=nil &&
                _currentEvidenceStateReadCacheIdentity!=nil &&
                [_currentEvidenceStateReadCacheIdentity isEqualToDictionary:before])
                cachedSnapshot=[_currentEvidenceStateReadCache retain];
        }
        if (cachedSnapshot!=nil) return cachedSnapshot;

        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        NSMutableDictionary *decoded=[self loadCurrentEvidenceState];
        NSDictionary *snapshot=(decoded!=nil ? [[NSDictionary alloc] initWithDictionary:decoded] : nil);
        NSDictionary *after=[[self currentEvidenceStateFileIdentity] retain];
        [pool drain];

        /* PROJECTION_PROVENANCE.  The projection is disposable and
         * is only read authority when it is the exact file this instance wrote
         * (or already proved).  A foreign/edited/stale projection is
         * re-proved against a read-only replay of append-only history; if the
         * VALID set differs it FAILS CLOSED (callers see PROJECTION_UNAVAILABLE /
         * not current) until the next authority boundary rebuilds it. */
        BOOL validated=(snapshot!=nil && after!=nil && _authorityReadFailure==nil && [before isEqualToDictionary:after]), cacheReady=NO;
        if (validated) {
            BOOL proven=NO;
            @synchronized(self) {
                proven=(_currentEvidenceStateProvenIdentity!=nil &&
                    [_currentEvidenceStateProvenIdentity isEqualToDictionary:after]);
            }
            if (!proven) {
                NSAutoreleasePool *replayPool=[[NSAutoreleasePool alloc] init];
                NSDictionary *replayed=nil;
                (void)[self rebuildDerivedCachesFromHistoryReadOnly:YES current:NULL evidence:&replayed];
                NSDictionary *afterReplay=[self currentEvidenceStateFileIdentity];
                proven=(replayed!=nil && _authorityReadFailure==nil && afterReplay!=nil && [afterReplay isEqualToDictionary:after] &&
                    [self currentEvidenceStateProjection:snapshot matchesHistoryReplay:replayed]);
                [replayPool drain];
                if (proven) {
                    @synchronized(self) {
                        if (_authorityReadFailure!=nil) proven=NO;
                        else { [_currentEvidenceStateProvenIdentity release]; _currentEvidenceStateProvenIdentity=[after copy]; }
                    }
                }
                if (!proven) {
                    [after release];
                    [snapshot release];
                    [self invalidateCurrentEvidenceStateReadCache];
                    _authorityHealthy=NO;
                    return nil;
                }
            }
        }

        if (validated) {
            @synchronized(self) {
                if (_authorityReadFailure==nil && [_currentEvidenceStateProvenIdentity isEqualToDictionary:after]) {
                    [_currentEvidenceStateReadCache release]; _currentEvidenceStateReadCache=[snapshot retain];
                    [_currentEvidenceStateReadCacheIdentity release]; _currentEvidenceStateReadCacheIdentity=[after copy];
                    cacheReady=YES;
                }
            }
            if (cacheReady) { [after release]; return snapshot; }
        }

        [after release];
        [snapshot release];
        [self invalidateCurrentEvidenceStateReadCache];
    }
    return nil;
}

- (BOOL)writeCurrentEvidenceState:(NSDictionary *)state
{
    [self noteAuthorityMutation];
    BOOL ok=PCDurableWriteObject((state != nil ? state : [NSDictionary dictionary]), [self currentEvidenceStatePath]);
    if (ok) [self declareDerivedPath:[self currentEvidenceStatePath]];
    [self completeCurrentEvidenceStatePublicationWithIdentity:(ok ? [self currentEvidenceStateFileIdentity] : nil)];
    return ok;
}

/* A newly written projection and an exactly confirmed unchanged projection
 * install the same read-cache proof.  nil deliberately revokes former proof
 * after failed publication/confirmation; the next read may not use old data. */
- (void)completeCurrentEvidenceStatePublicationWithIdentity:(NSDictionary *)identity
{
    [self invalidateCurrentEvidenceStateReadCache];
    @synchronized(self) {
        [_currentEvidenceStateProvenIdentity release];
        _currentEvidenceStateProvenIdentity=[identity copy];
    }
    [self noteAuthorityMutation];
}

- (NSDictionary *)treeManifestIdentityForDirectoryAtPath:(NSString *)directoryPath
                                                   error:(NSString **)errorMessage
{ return [[self class] treeManifestIdentityForDirectoryAtPath:directoryPath error:errorMessage]; }

+ (NSDictionary *)treeManifestIdentityForDirectoryAtPath:(NSString *)directoryPath
                                                   error:(NSString **)errorMessage
{
    NSString *failure=nil;
    NSDictionary *identity=PCETreeManifestIdentity([directoryPath stringByStandardizingPath],&failure);
    if (identity==nil && errorMessage!=NULL)
        *errorMessage=(failure!=nil ? failure : @"TREE_MANIFEST_IDENTITY_FAILED");
    return identity;
}

- (NSString *)evidenceObjectPathForIdentifier:(NSString *)identifier sourcePath:(NSString *)sourcePath
{
    struct stat st;
    BOOL regular=([sourcePath isKindOfClass:[NSString class]] && [sourcePath length]>0U &&
        lstat([sourcePath fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode));
    NSString *extension = (regular && [sourcePath pathExtension] != nil && [[sourcePath pathExtension] length] > 0)
        ? [NSString stringWithFormat:@".%@", [sourcePath pathExtension]] : @".plist";
    return [[self evidenceObjectsRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@%@", identifier, extension]];
}

- (NSDictionary *)recordEvidenceWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                                   sha256:(NSString *)sha256
                             retainedPath:(NSString *)retainedPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage
{
    NSDictionary *policy=PCEEvidenceKindPolicy(kind);
    NSString *subjectIdentity=[policy objectForKey:@"subjectIdentity"];
    if ([sha256 isKindOfClass:[NSString class]] && [sha256 length] > 0 &&
        [retainedPath isKindOfClass:[NSString class]] && [retainedPath length] > 0) {
        NSString *actual=nil;
        if ([subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"]) {
            NSDictionary *tree=PCETreeManifestIdentity(retainedPath,NULL);
            actual=[tree objectForKey:@"sha256"];
        } else {
            actual=PCESHA256ForFile(retainedPath);
        }
        if (actual == nil || [actual caseInsensitiveCompare:sha256] != NSOrderedSame)
            return PCEEnvironmentRefusal(PCEErrorSubjectHashMismatch, PC_DISP_SCIENTIFIC,
                @"Caller-provided artifact hash did not match Pantheon Code's recalculated subject identity.",
                PCEFacts(@"RECORD_EVIDENCE_SUBJECT_HASH", @"retained_path", retainedPath));
    }
    NSString *subjectPath=([subjectIdentity isEqualToString:@"REGULAR_FILE_SHA256_V1"] ||
        [subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"]) ? retainedPath : nil;
    return [self recordEvidenceWithKind:kind summary:summary details:details
        retainedPath:retainedPath subjectPath:subjectPath creator:creator error:errorMessage];
}

- (NSDictionary *)recordEvidenceWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                             retainedPath:(NSString *)retainedPath
                              subjectPath:(NSString *)subjectPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage
{
    NSArray *recoveredByAuthority=nil;
    NSDictionary *bodyResult=nil;
    BOOL recoveryUncertain=NO;
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    if (![self ensureAuthorityReady]) {
        bodyResult=PCEHostFaultWithMutation(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"LEDGER_AUTHORITY_RECONSTRUCTION_SUCCEEDS",
            PCEFacts(@"ENSURE_AUTHORITY_READY", @"ledger_root", _storageRoot),
            (_authorityRecoveryUncertain ? PC_MUT_UNKNOWN : ([_authorityRecoveryRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE)),
            ((!_authorityRecoveryUncertain && [_authorityRecoveryRecords count] > 0U) ? [NSArray arrayWithArray:_authorityRecoveryRecords] : nil),
            @"Epistemic authority could not be reconstructed from append-only history; mutation is refused.");   /* G5C16 S5/S6: the failed authority step may have made owner recovery writes */
        return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
    }
    recoveredByAuthority=[NSArray arrayWithArray:_authorityRecoveryRecords];
    recoveryUncertain=_authorityRecoveryUncertain;
    bodyResult=[self recordEvidenceAfterAuthorityWithKind:kind summary:summary details:details retainedPath:retainedPath subjectPath:subjectPath creator:creator error:errorMessage];
    if ([recoveredByAuthority count] != 0U || recoveryUncertain) bodyResult=PCELedgerResultWithMutationAfterRecovery(bodyResult,recoveredByAuthority,recoveryUncertain);
    return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}

/* G5C16 S5/S6: the body of the mutator above, run only after -ensureAuthorityReady succeeded (the validation and the writes
 * keep their original order; the authority step stays first because every lookup below depends on a rebuilt authority). */
- (NSDictionary *)recordEvidenceAfterAuthorityWithKind:(NSString *)kind
                                  summary:(NSString *)summary
                                  details:(NSDictionary *)details
                             retainedPath:(NSString *)retainedPath
                              subjectPath:(NSString *)subjectPath
                                  creator:(NSString *)creator
                                    error:(NSString **)errorMessage
{
    if (![kind isKindOfClass:[NSString class]] || [kind length] == 0) {
        if (errorMessage != NULL) *errorMessage = @"Evidence kind is required.";
        return PCEHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EVIDENCE_KIND_PRESENT",
            PCEFacts(@"RECORD_EVIDENCE_KIND", @"ledger_root", _storageRoot), @"Evidence kind is required.");   /* G5C16 PD-4 */
    }

    NSDictionary *policy=PCEEvidenceKindPolicy(kind);
    NSString *subjectIdentity=[policy objectForKey:@"subjectIdentity"];
    NSString *verificationPolicy=[policy objectForKey:@"verificationPolicy"];
    NSDictionary *effectiveDetails=([details isKindOfClass:[NSDictionary class]] ? details : [NSDictionary dictionary]);
    NSDictionary *instrumentCalibrationBinding=nil;
    if ([kind isEqualToString:@"TOOL_RESULT"]) {
        NSString *toolName=[effectiveDetails objectForKey:@"toolName"];
        NSDictionary *calibrationPolicy=PCEInstrumentCalibrationPolicy(toolName);
        if ([[calibrationPolicy objectForKey:@"scientificInstrument"] boolValue]) {
            NSMutableDictionary *augmented=[NSMutableDictionary dictionaryWithDictionary:effectiveDetails];
            [augmented removeObjectForKey:@"instrumentCalibrationBinding"];
            instrumentCalibrationBinding=calibrationPolicy;
            [augmented setObject:instrumentCalibrationBinding forKey:@"instrumentCalibrationBinding"];
            effectiveDetails=augmented;
        } else if ([effectiveDetails objectForKey:@"instrumentCalibrationBinding"]!=nil) {
            /* Calibration authority is machine-owned; non-scientific callers
             * cannot smuggle a fabricated binding through evidence details. */
            NSMutableDictionary *augmented=[NSMutableDictionary dictionaryWithDictionary:effectiveDetails];
            [augmented removeObjectForKey:@"instrumentCalibrationBinding"];
            effectiveDetails=augmented;
        }
    }
    if ([subjectPath isKindOfClass:[NSString class]] && [subjectPath length]>0U &&
        ![subjectIdentity isEqualToString:@"REGULAR_FILE_SHA256_V1"] &&
        ![subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"])
        return PCEHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EVIDENCE_KIND_SUBJECT_POLICY_REGISTERED",
            [NSDictionary dictionaryWithObjectsAndKeys:@"RECORD_EVIDENCE_KIND", @"stage", kind, @"kind",
                subjectPath, @"subject_path", nil],
            @"This evidence kind is not registered to carry a subject-artifact binding.");   /* G5C16 PD-4 */

    /* G5C16 A.3: the subject binding is computed before the first durable write of this call, so a subject that cannot
     * be bound (an ENVIRONMENT refusal) leaves no immutable evidence object behind (mutation NONE is then true). */
    NSString *subjectSHA256 = @"";
    unsigned long long subjectSize = 0ULL;
    unsigned long long subjectEntryCount = 0ULL;
    NSString *standardSubjectPath = @"";
    NSString *subjectIdentityKind=@"NONE";
    if ([subjectPath isKindOfClass:[NSString class]] && [subjectPath length] > 0) {
        standardSubjectPath = [subjectPath stringByStandardizingPath];
        if ([subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"]) {
            NSString *treeFailure=nil;
            NSDictionary *tree=PCETreeManifestIdentity(standardSubjectPath,&treeFailure);
            if (tree==nil)
                return PCEEnvironmentRefusal(PCEErrorSubjectHashMismatch, PC_DISP_SCIENTIFIC,
                    [NSString stringWithFormat:@"Directory subject could not be bound by TREE_MANIFEST_V1 (%@).",(treeFailure!=nil?treeFailure:@"unknown")],
                    PCEFacts(@"RECORD_EVIDENCE_SUBJECT_BINDING", @"subject_path", standardSubjectPath));
            subjectIdentityKind=@"TREE_MANIFEST_V1";
            subjectSHA256=[tree objectForKey:@"sha256"];
            subjectSize=[[tree objectForKey:@"regularFileBytes"] unsignedLongLongValue];
            subjectEntryCount=[[tree objectForKey:@"entryCount"] unsignedLongLongValue];
        } else {
            NSString *fileHash=nil; unsigned long long fileSize=0ULL;
            if (!PCEBoundRegularFileSHA256AndSize(standardSubjectPath,&fileHash,&fileSize) || fileHash==nil)
                return PCEEnvironmentRefusal(PCEErrorSubjectHashMismatch, PC_DISP_SCIENTIFIC,
                    @"Subject artifact could not be read for cryptographic binding.",
                    PCEFacts(@"RECORD_EVIDENCE_SUBJECT_BINDING", @"subject_path", standardSubjectPath));
            subjectIdentityKind=@"REGULAR_FILE_SHA256_V1";
            subjectSHA256=fileHash; subjectSize=fileSize; subjectEntryCount=1ULL;
        }
    }

    /* Source novelty is an ephemeral owner outcome. An imported file is new among comparable retained subjects. Legacy
     * records without a comparable source digest are skipped; unreadable
     * retained records leave the answer unknown. */
    NSString *sourceContentNovelty=nil;
    if ([kind isEqualToString:@"ARTIFACT_IMPORT"]) {
        sourceContentNovelty=@"UNKNOWN";
        if ([subjectIdentityKind isEqualToString:@"REGULAR_FILE_SHA256_V1"] &&
            [retainedPath isKindOfClass:[NSString class]] &&
            [standardSubjectPath isEqualToString:[retainedPath stringByStandardizingPath]] && [subjectSHA256 length]==64U) {
            NSArray *files=PCERecordDirectoryListing([self evidenceRoot]);
            BOOL incomplete=(files==nil), matched=NO;
            for (NSString *file in files) {
                if (!PCEIsAuthorityRecordName(file)) continue;
                NSString *priorID=[file stringByDeletingPathExtension];
                NSDictionary *prior=[self validatedEvidenceRecordForIdentifier:priorID];
                if (prior==nil) { incomplete=YES; continue; }
                NSString *priorSubject=[prior objectForKey:@"subjectSHA256"];
                if (![[prior objectForKey:@"subjectIdentityKind"] isEqualToString:@"REGULAR_FILE_SHA256_V1"] ||
                    ![priorSubject isKindOfClass:[NSString class]] || [priorSubject length]!=64U) continue;
                if ([priorSubject caseInsensitiveCompare:subjectSHA256]==NSOrderedSame) matched=YES;
            }
            sourceContentNovelty=(matched ? @"SAME" : (incomplete ? @"UNKNOWN" : @"NEW"));
        }
    }

    NSString *identifier = [self newIdentifierWithPrefix:@"EVD"];
    if (identifier == nil)
        return PCEHostFault(@"EVIDENCE_IDENTIFIER_RESERVATION_FAILED", @"EVIDENCE_IDENTIFIER_RESERVED",
            PCEFacts(@"MINT_EVD_IDENTIFIER", @"ledger_root", _storageRoot),
            @"The ledger could not atomically reserve a canonical identifier in its durable namespace.");
    NSDate *createdAt = [NSDate date];
    NSString *objectPath = [self evidenceObjectPathForIdentifier:identifier sourcePath:retainedPath];
    NSData *objectData = nil;
    BOOL structuredObject=YES, directoryObject=NO;

    if ([retainedPath isKindOfClass:[NSString class]] && [retainedPath length] > 0) {
        struct stat retainedStat;
        if (lstat([retainedPath fileSystemRepresentation],&retainedStat)!=0)
            return PCEEnvironmentRefusal(PCEErrorEvidenceIntegrityFailed, PC_DISP_SCIENTIFIC,
                @"Retained evidence path does not exist or cannot be inspected.",
                PCEFacts(@"RECORD_EVIDENCE_RETAINED_PATH", @"retained_path", retainedPath));
        /* G5C16 S5/S6 (owner decision 9 Oct, Ledger): this validation of the retained path's shape needs nothing the writes below produce, so it
         * runs before any evidence-object write (the same refusal, in the same cases, with the same provenance and disposition). */
        if (!S_ISREG(retainedStat.st_mode) && !(S_ISDIR(retainedStat.st_mode) && [subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"]))
            return PCEEnvironmentRefusal(PCEErrorEvidenceIntegrityFailed, PC_DISP_SCIENTIFIC,
                @"Retained evidence path is not a regular file and this evidence kind is not registered for directory-tree identity.",
                PCEFacts(@"RECORD_EVIDENCE_RETAINED_PATH", @"retained_path", retainedPath));
        if (S_ISREG(retainedStat.st_mode)) {
            structuredObject=NO;
            objectData = PCEReadBoundRegularFile(retainedPath);
            if (objectData == nil)
                return PCEEnvironmentRefusal(PCEErrorEvidenceIntegrityFailed, PC_DISP_SCIENTIFIC,
                    @"Retained evidence bytes could not be read.",
                    PCEFacts(@"RECORD_EVIDENCE_RETAINED_BYTES", @"retained_path", retainedPath));
            /* E-04: the subject hash above and these object bytes are two separate reads of the same file when the subject is the
             * retained file itself (the shipped shorthand always binds it so); bind them to one another before any write, so a
             * record cannot name a hash that its own immutable object does not have. */
            if ([subjectIdentityKind isEqualToString:@"REGULAR_FILE_SHA256_V1"] &&
                [standardSubjectPath isEqualToString:[retainedPath stringByStandardizingPath]]) {
                NSString *boundHash=PCESHA256ForData(objectData);
                if (boundHash==nil || [boundHash caseInsensitiveCompare:subjectSHA256]!=NSOrderedSame)
                    return PCEEnvironmentRefusal(PCEErrorSubjectHashMismatch, PC_DISP_SCIENTIFIC,
                        @"Subject artifact changed while it was being retained; its bytes no longer match the bound subject hash.",
                        PCEFacts(@"RECORD_EVIDENCE_SUBJECT_BINDING", @"subject_path", standardSubjectPath));
            }
            [self noteAuthorityMutation];
            if (!PCDurableWriteObject(objectData, objectPath)) {
                [self noteAuthorityMutation];   /* RC579.10: a failed durable write can follow a completed rename */
                return PCEHostFaultWithMutation(@"EVIDENCE_OBJECT_WRITE_FAILED", @"EVIDENCE_OBJECT_DURABLE",
                    PCEFacts(@"RECORD_EVIDENCE_OBJECT_BYTES", @"path", objectPath), PC_MUT_UNKNOWN, nil,   /* a failed durable write can follow a completed rename */
                    @"Could not persist immutable evidence object bytes.");
            }
            [self noteAuthorityMutation];   /* RC579.10: bump again after the write - closes the window in which a reader could memo the old bytes at the new generation */
        } else if (S_ISDIR(retainedStat.st_mode) && [subjectIdentity isEqualToString:@"TREE_MANIFEST_V1"]) {
            directoryObject=YES;
            /* Directory-shaped subjects stay in their retained candidate/workspace
             * location.  The immutable evidence object is a structured capture;
             * the subject itself is independently bound and revalidated through
             * TREE_MANIFEST_V1 below.  Never recursively copy a live candidate
             * tree into the generic regular-file evidence-object path. */
            NSDictionary *payload = [NSDictionary dictionaryWithObjectsAndKeys:
                kind, @"kind",
                (summary != nil ? summary : @""), @"summary",
                effectiveDetails, @"details",
                (creator != nil ? creator : @"unknown"), @"creator",
                createdAt, @"capturedAt",
                (_taskIdentifier != nil ? _taskIdentifier : @""), @"taskIdentifier",
                (_freshnessEpochs != nil ? _freshnessEpochs : [NSDictionary dictionary]), @"freshnessEpochs",
                @"DIRECTORY_SUBJECT_BOUND_BY_TREE_MANIFEST", @"retainedArtifactForm",
                [retainedPath stringByStandardizingPath], @"originRetainedPath",
                nil];
            objectData=[NSPropertyListSerialization dataFromPropertyList:payload format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        }   /* the only other shape (neither a regular file nor a TREE_MANIFEST_V1 directory) was refused above, before any write */
    }
    else {
        NSDictionary *payload = [NSDictionary dictionaryWithObjectsAndKeys:
            kind, @"kind",
            (summary != nil ? summary : @""), @"summary",
            effectiveDetails, @"details",
            (creator != nil ? creator : @"unknown"), @"creator",
            createdAt, @"capturedAt",
            (_taskIdentifier != nil ? _taskIdentifier : @""), @"taskIdentifier",
            (_freshnessEpochs != nil ? _freshnessEpochs : [NSDictionary dictionary]), @"freshnessEpochs",
            nil];
        objectData=[NSPropertyListSerialization dataFromPropertyList:payload format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    }

    if (objectData==nil) return PCEHostFault(@"EVIDENCE_OBJECT_WRITE_FAILED", @"EVIDENCE_OBJECT_DURABLE", PCEFacts(@"RECORD_EVIDENCE_OBJECT_STRUCTURED", @"path", objectPath), @"Could not serialize immutable evidence object.");
    NSString *objectSHA256 = PCESHA256ForData(objectData);
    unsigned long long objectSize = (unsigned long long)[objectData length];
    BOOL verificationEligible = NO;
    if ([verificationPolicy isEqualToString:PCEVerificationPolicyAlways])
        verificationEligible = YES;
    else if ([verificationPolicy isEqualToString:PCEVerificationPolicyPriorEvidence])
        verificationEligible = [self evidenceReferencesSupportVerification:[effectiveDetails objectForKey:@"priorEvidenceReferences"]];
    else if ([verificationPolicy isEqualToString:PCEVerificationPolicyConcreteEvidence])
        verificationEligible = [self evidenceReferencesSupportVerification:[effectiveDetails objectForKey:@"concrete_evidence_refs"]];
    else if ([verificationPolicy isEqualToString:PCEVerificationPolicyQualificationEvidence])
        verificationEligible = [self evidenceReferencesSupportVerification:[effectiveDetails objectForKey:@"qualificationEvidenceReferences"]];
    if (verificationEligible && (PCEIsPublicWebToolResult(kind,effectiveDetails) || PCEIsIncompleteCommandToolResult(kind,effectiveDetails))) verificationEligible=NO;
    if ([kind isEqualToString:@"EXPERIMENTAL_TOOL_OUTPUT"] &&
        [[effectiveDetails objectForKey:@"toolName"] isEqual:@"binary_lab_request_kext_decompilation"] &&
        [[effectiveDetails objectForKey:@"pharosSchemaVersion"] isEqual:[NSNumber numberWithInt:1]]) verificationEligible=NO;
    /* W3G2-02: a kind registered with a subject identity is eligible only because its bytes are bound; with no retained bytes and
     * no subject there is nothing to rebind, so it is not eligible (recorded, citable, never VERIFIED authority). */
    if (verificationEligible && subjectIdentity!=nil && ![subjectIdentity isEqualToString:@"NONE"] &&
        [subjectIdentityKind isEqualToString:@"NONE"] && !([retainedPath isKindOfClass:[NSString class]] && [retainedPath length] > 0))
        verificationEligible = NO;
    /* NEVER and unknown policies intentionally remain NO.  In particular,
     * REPAIR_CANDIDATE_ARTIFACT is explicitly non-verification-eligible:
     * construction existence is not behavioural or scientific verification. */

    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        identifier, @"evidenceIdentifier",
        kind, @"kind",
        (summary != nil ? summary : @""), @"summary",
        effectiveDetails, @"details",
        objectPath, @"evidenceObjectPath",
        (objectSHA256 != nil ? objectSHA256 : @""), @"evidenceObjectSHA256",
        [NSNumber numberWithUnsignedLongLong:objectSize], @"evidenceObjectSize",
        (retainedPath != nil ? retainedPath : @""), @"originRetainedPath",
        standardSubjectPath, @"subjectPath",
        subjectSHA256, @"subjectSHA256",
        [NSNumber numberWithUnsignedLongLong:subjectSize], @"subjectSize",
        subjectIdentityKind, @"subjectIdentityKind",
        [NSNumber numberWithUnsignedLongLong:subjectEntryCount], @"subjectManifestEntryCount",
        verificationPolicy, @"verificationPolicy",
        ([policy objectForKey:@"reason"]!=nil ? [policy objectForKey:@"reason"] : @""), @"verificationPolicyReason",
        (creator != nil ? creator : @"unknown"), @"creator",
        [NSNumber numberWithBool:verificationEligible], @"verificationEligible",
        (_investigationIdentifier != nil ? _investigationIdentifier : @""), @"investigationIdentifier",
        (_taskIdentifier != nil ? _taskIdentifier : @""), @"taskIdentifier",
        (_freshnessEpochs != nil ? _freshnessEpochs : [NSDictionary dictionary]), @"freshnessEpochs",
        createdAt, @"createdAt",
        nil];
    /* these identify the immutable evidence object,
     * never a model-supplied subject hash. */
    [record setObject:(objectSHA256 != nil ? objectSHA256 : @"") forKey:@"sha256"];
    [record setObject:objectPath forKey:@"retainedPath"];
    if (([_ownerMutationCapability isEqual:@"binary_lab_record_state"] || [_ownerMutationCapability isEqual:@"binary_lab_transition_state"] || [_ownerMutationCapability isEqual:@"binary_lab_request_capability"]) && PCESafeIdentifier(_ownerMutationTransaction) && PCESafeIdentifier(_ownerMutationLineage)) {
        [record setObject:_ownerMutationTransaction forKey:@"ownerMutationTransaction"];
        [record setObject:_ownerMutationLineage forKey:@"ownerMutationLineage"];
    }
    [record setObject:[NSNumber numberWithUnsignedLongLong:[self nextAuthorityStoreOrdinal:@"Evidence"]]
               forKey:@"authorityStoreOrdinal"];   /* G5C12 N-2: durable recency */
    if (instrumentCalibrationBinding!=nil)
        [record setObject:instrumentCalibrationBinding forKey:@"instrumentCalibrationBinding"];

    NSData *recordData=nil;
    if (structuredObject) {
    NSMutableDictionary *provenance=[NSMutableDictionary dictionaryWithDictionary:record];
    recordData=[NSPropertyListSerialization dataFromPropertyList:provenance format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (recordData!=nil && [recordData length]>PCEMaximumAuthorityPlistBytes && structuredObject) {
        NSMutableDictionary *authority=[NSMutableDictionary dictionaryWithDictionary:PCEAuthorityRecordSummary(record)];
        if ([authority objectForKey:PCEAuthoritySummaryPremisesKey]==[NSNull null]) [authority removeObjectForKey:PCEAuthoritySummaryPremisesKey];
        [provenance setObject:authority forKey:@"details"];
        [provenance setObject:@"EVIDENCE_OBJECT_PAYLOAD_V1" forKey:@"detailsRepresentation"];
        recordData=[NSPropertyListSerialization dataFromPropertyList:provenance format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    }
    id checked=(recordData!=nil && [recordData length]<=PCEMaximumAuthorityPlistBytes ? [NSPropertyListSerialization propertyListFromData:recordData mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    if (recordData==nil || objectSHA256==nil || [recordData length]>PCEMaximumAuthorityPlistBytes || ![checked isKindOfClass:[NSDictionary class]] ||
        ![[checked objectForKey:@"details"] isKindOfClass:[NSDictionary class]] || ![[checked objectForKey:@"evidenceIdentifier"] isEqual:identifier] ||
        ![[checked objectForKey:@"kind"] isEqual:kind] || ![[checked objectForKey:@"creator"] isKindOfClass:[NSString class]] ||
        ![[checked objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] || ![[checked objectForKey:@"verificationEligible"] isKindOfClass:[NSNumber class]] ||
        ![[checked objectForKey:@"investigationIdentifier"] isEqual:_investigationIdentifier] || !PCESafeIdentifier([checked objectForKey:@"taskIdentifier"]) ||
        ![[checked objectForKey:@"evidenceObjectPath"] isEqual:objectPath] || !PCEPathIsContainedByRoot(objectPath,[self evidenceObjectsRoot]) ||
        ![[checked objectForKey:@"evidenceObjectSHA256"] isEqual:objectSHA256] || [[checked objectForKey:@"evidenceObjectSize"] unsignedLongLongValue]!=objectSize)
        return PCEHostFault(@"EVIDENCE_WRITE_FAILED", @"EVIDENCE_DURABLE", PCEFacts(@"RECORD_EVIDENCE_RECORD", @"path", objectPath), @"Evidence provenance cannot be represented within the authority reader limit.");
    [self noteAuthorityMutation];
    if (!PCDurableWriteObject(objectData, objectPath)) {
        [self noteAuthorityMutation];
        return PCEHostFaultWithMutation(@"EVIDENCE_OBJECT_WRITE_FAILED", @"EVIDENCE_OBJECT_DURABLE", PCEFacts((directoryObject ? @"RECORD_EVIDENCE_OBJECT_DIRECTORY_SUBJECT" : @"RECORD_EVIDENCE_OBJECT_STRUCTURED"), @"path", objectPath), PC_MUT_UNKNOWN, nil, @"Could not persist immutable structured evidence object.");
    }
    [self noteAuthorityMutation];
    NSData *storedObject=PCEReadBoundRegularFileWithLimit(objectPath,objectSize);
    if (storedObject==nil || ![storedObject isEqualToData:objectData]) {
        NSString *rollbackProof=nil;
        BOOL objectRemoved=PCERemoveWithProof(objectPath, &rollbackProof);
        [self noteAuthorityMutation];   /* RC579.10: after the rollback removal, whatever its outcome */
        if (objectRemoved)
            return PCEHostFaultWithMutation(@"EVIDENCE_OBJECT_WRITE_FAILED", @"EVIDENCE_OBJECT_REREADABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:@"RECORD_EVIDENCE_OBJECT_REREAD", @"stage", objectPath, @"path",
                    rollbackProof, @"rollback_proof", nil],
                PC_MUT_ROLLED_BACK, [NSArray arrayWithObject:identifier],
                @"Immutable evidence object could not be re-read after persistence; the uncommitted object was removed.");
        return PCEHostFaultWithMutation(@"EVIDENCE_OBJECT_WRITE_FAILED", @"EVIDENCE_OBJECT_REREADABLE",
            PCEFacts(@"RECORD_EVIDENCE_OBJECT_REREAD", @"path", objectPath), PC_MUT_UNKNOWN, nil,
            @"Immutable evidence object could not be re-read after persistence.");
    }

    }
    NSString *recordPath = [[self evidenceRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist", identifier]];
    [self noteAuthorityMutation];
    int recordWrite=PCDurableWriteObjectStatus((structuredObject ? (id)recordData : (id)record), recordPath);
    if (recordWrite == -2) {
        /* Rev5 (Haiku W1-20-001): the record is IN PLACE (rename done) and only the directory sync failed.  Removing the object now
         * would leave a visible record naming a deleted object and report ROLLED_BACK falsely.  Retry the sync once; if it still
         * fails, the evidence stays committed-but-not-proven-durable: the object is kept and the outcome is reported as such. */
        if (pc_df_sync_parent_directory([recordPath fileSystemRepresentation]) == 0) recordWrite = 0;
        else {
            [self noteAuthorityMutation];
            _authorityHealthy=NO;
            return PCEHostFaultWithMutation(@"EVIDENCE_WRITE_FAILED", @"EVIDENCE_DURABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:@"RECORD_EVIDENCE_RECORD_DIRECTORY_SYNC", @"stage", recordPath, @"path",
                    objectPath, @"object_path", nil],
                PC_MUT_UNKNOWN, [NSArray arrayWithObject:identifier],
                @"The evidence record was written but its directory could not be synced; it is visible but not proven durable. Nothing was removed.");
        }
    }
    if (recordWrite != 0) {
        NSString *rollbackProof=nil;
        BOOL objectRemoved=PCERemoveWithProof(objectPath, &rollbackProof);
        [self noteAuthorityMutation];   /* RC579.10: after the failed record write and the rollback removal */
        if (objectRemoved)
            return PCEHostFaultWithMutation(@"EVIDENCE_WRITE_FAILED", @"EVIDENCE_DURABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:@"RECORD_EVIDENCE_RECORD", @"stage", recordPath, @"path",
                    objectPath, @"object_path", rollbackProof, @"rollback_proof", nil],
                PC_MUT_ROLLED_BACK, [NSArray arrayWithObject:identifier],
                @"Could not persist evidence provenance record; the uncommitted immutable evidence object was removed.");
        return PCEHostFaultWithMutation(@"EVIDENCE_WRITE_FAILED", @"EVIDENCE_DURABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:@"RECORD_EVIDENCE_RECORD", @"stage", recordPath, @"path",
                objectPath, @"object_path", nil],
            PC_MUT_UNKNOWN, nil, @"Could not persist evidence provenance record; the immutable evidence object could not be proven removed.");
    }
    [self noteAuthorityMutation];   /* RC579.10: bump again after the write - closes the window in which a reader could memo the old bytes at the new generation */
    [self declareScientificCommit:identifier];
    if (![self advanceAuthorityMarkForStore:@"Evidence"])   /* G5C9 CD-16: the record is durable, its mark is not */
        return [self authorityReadFaultAfterCommittedRecords:[NSArray arrayWithObject:identifier]];

    NSMutableDictionary *evidenceState = [self loadCurrentEvidenceState];
    /* Match the replayed zero-transition entry byte-for-byte: owner currency
       fingerprints include this projection and must survive an unchanged reopen. */
    NSDictionary *valid = [NSDictionary dictionaryWithObjectsAndKeys:
        @"VALID", @"status", [NSNumber numberWithUnsignedInt:0U], @"evidenceTransitionOrdinal",
        @"", @"transitionIdentifier", @"", @"reason",
        createdAt, @"updatedAt", createdAt, @"createdAt",   /* G5C12 N-2: the record's own durable values, as replay derives them */
        [record objectForKey:@"authorityStoreOrdinal"], @"authorityStoreOrdinal", nil];
    [evidenceState setObject:valid forKey:identifier];
    if (evidenceState==nil || ![self writeCurrentEvidenceState:evidenceState]) {
        [self noteAuthorityReadFailureAtPath:[self currentEvidenceStatePath] what:@"current evidence projection could not be refreshed"];
        _authorityHealthy=NO;
        return PCRefusalWithExtras(PCEAuthorityCommittedFailure(@"EVIDENCE_STATE_WRITE_FAILED", @"EVIDENCE_STATE_DURABLE",
                [NSArray arrayWithObject:identifier], PCEFacts(@"RECORD_EVIDENCE_STATE", @"path", [self currentEvidenceStatePath]),
                @"Evidence authority was retained, but the derived current validity cache could not be refreshed."),
            [NSDictionary dictionaryWithObjectsAndKeys:identifier, @"evidence_identifier", record, @"committed_evidence_record", nil]);
    }

    NSDictionary *outcome=PCEOKResult(@"record_evidence", record);
    return (sourceContentNovelty!=nil ? PCRefusalWithExtras(outcome, [NSDictionary dictionaryWithObject:sourceContentNovelty forKey:@"source_content_novelty"]) : outcome);
}

- (BOOL)isEvidenceIdentifierCurrentlyValid:(NSString *)evidenceIdentifier
{
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length] == 0) return NO;
    NSDictionary *snapshot=[self copyCurrentEvidenceStateSnapshotForRead];
    if (snapshot==nil) return NO;
    NSDictionary *state=[snapshot objectForKey:evidenceIdentifier];
    NSString *status=[state objectForKey:@"status"];
    BOOL valid=[status isEqualToString:@"VALID"];
    [snapshot release];
    /* Fail closed: a missing/corrupt or concurrently changing derived validity
       projection must never make evidence verification-eligible. */
    return valid;
}

- (void)setRecordsSameStatusProjectionChanges:(BOOL)records { _recordSameStatusProjection=records; }

- (NSString *)currentEvidenceStatusForIdentifier:(NSString *)evidenceIdentifier
{
    NSDictionary *snapshot;
    NSString *status;
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length] == 0U) return nil;
    snapshot=[self copyCurrentEvidenceStateSnapshotForRead];
    if (snapshot==nil) return nil;
    status=[[[snapshot objectForKey:evidenceIdentifier] objectForKey:@"status"] retain];
    [snapshot release];
    if (![status isKindOfClass:[NSString class]]) { [status release]; return nil; }
    return [status autorelease];
}

- (NSArray *)mutationRecordsForEvidenceIdentifier:(NSString *)evidenceIdentifier
{
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length] == 0U) return [NSArray array];
    return [NSArray arrayWithObjects:evidenceIdentifier, [self authorityMarkPath], [self currentEvidenceStatePath], nil];
}

- (BOOL)evidenceIdentifierPassesCurrentIntegrity:(NSString *)evidenceIdentifier
{
    NSDictionary *evidence=[self evidenceForIdentifier:evidenceIdentifier];
    NSString *errorCode=nil;
    return (evidence!=nil && [self evidenceRecordPassesIntegrity:evidence errorCode:&errorCode]);
}

- (BOOL)hpUntimedEvidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode
{
    return [self hpUntimedEvidenceRecordPassesIntegrity:evidence errorCode:errorCode sourceReadFailure:NULL];
}

/* R3's Pharos source preflight needs the cause of a failed subject read.
 * Existing callers retain their original API and error-code vocabulary. */
- (BOOL)hpUntimedEvidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode sourceReadFailure:(pc_bfr_failure *)sourceReadFailure
{
    if (sourceReadFailure!=NULL) *sourceReadFailure=PC_BFR_OK;
    if (![evidence isKindOfClass:[NSDictionary class]]) {
        if (errorCode != NULL) *errorCode = PCEErrorEvidenceIntegrityFailed;
        return NO;
    }
    NSString *identifier=[evidence objectForKey:@"evidenceIdentifier"];
    NSDictionary *authoritative=[self validatedEvidenceRecordForIdentifier:identifier];
    if (authoritative==nil) {
        PCEEvidencePresence presence=[self evidenceRecordPresenceForIdentifier:identifier];
        BOOL unavailable=(presence!=PCEEvidencePresencePresent || [self evidenceRecordTemporarilyUnreadableForIdentifier:identifier] || [self authorityReadFailure]!=nil);
        if (errorCode != NULL) *errorCode=(unavailable ? @"EVIDENCE_STATE_UNAVAILABLE" : PCEErrorEvidenceIntegrityFailed);
        return NO;
    }
    {
        int validity=[self evidenceValidityForIdentifier:identifier];   /* closures O1: snapshot nil is a host fact */
        if (validity != 1) {
            if (errorCode != NULL) *errorCode=(validity < 0 ? @"EVIDENCE_STATE_UNAVAILABLE" : @"EVIDENCE_INVALIDATED");
            return NO;
        }
    }
    NSString *subjectPath=[authoritative objectForKey:@"subjectPath"];
    NSString *subjectSHA256=[authoritative objectForKey:@"subjectSHA256"];
    NSNumber *subjectSize=[authoritative objectForKey:@"subjectSize"];
    NSString *subjectIdentityKind=([[authoritative objectForKey:@"subjectIdentityKind"] isKindOfClass:[NSString class]]
        ? [authoritative objectForKey:@"subjectIdentityKind"] : @"REGULAR_FILE_SHA256_V1");
    if ([subjectPath isKindOfClass:[NSString class]] && [subjectPath length]>0U) {
        if (![subjectSHA256 isKindOfClass:[NSString class]] || [subjectSHA256 length]==0U ||
            ![subjectSize isKindOfClass:[NSNumber class]]) {
            if (errorCode != NULL) *errorCode=@"SUBJECT_BINDING_MALFORMED";   /* closures O1: the authoritative record is malformed */
            return NO;
        }
        NSTimeInterval hpSubjectStarted=[NSDate timeIntervalSinceReferenceDate];   /* RC579.5 diagnostics */
        if ([subjectIdentityKind isEqualToString:@"TREE_MANIFEST_V1"]) {
            NSDictionary *tree=PCETreeManifestIdentityWithReadFailure(subjectPath,NULL,sourceReadFailure);
            if (tree==nil && sourceReadFailure!=NULL && *sourceReadFailure==PC_BFR_OK) *sourceReadFailure=PC_BFR_IO;
            NSNumber *expectedEntries=[authoritative objectForKey:@"subjectManifestEntryCount"];
            if (tree==nil || ![[tree objectForKey:@"sha256"] isKindOfClass:[NSString class]] ||
                [[tree objectForKey:@"sha256"] caseInsensitiveCompare:subjectSHA256]!=NSOrderedSame ||
                [[tree objectForKey:@"regularFileBytes"] unsignedLongLongValue] != [subjectSize unsignedLongLongValue] ||
                ([expectedEntries isKindOfClass:[NSNumber class]] &&
                    [[tree objectForKey:@"entryCount"] unsignedLongLongValue] != [expectedEntries unsignedLongLongValue])) {
                if (errorCode != NULL) *errorCode=PCEErrorSubjectHashMismatch;
                return NO;
            }
        } else {
            NSString *actualSubjectHash=nil;
            unsigned long long actualSubjectSize=0ULL;
            if (!PCEBoundRegularFileSHA256AndSizeWithFailure(subjectPath,&actualSubjectHash,&actualSubjectSize,sourceReadFailure,NULL,NULL) ||
                actualSubjectHash==nil ||
                [actualSubjectHash caseInsensitiveCompare:subjectSHA256]!=NSOrderedSame ||
                actualSubjectSize != [subjectSize unsignedLongLongValue]) {
                if (errorCode != NULL) *errorCode=PCEErrorSubjectHashMismatch;
                return NO;
            }
        }
        PCHostPerfAdd(PC_HP_L_SUBJECT_HASH, [NSDate timeIntervalSinceReferenceDate]-hpSubjectStarted, [subjectSize unsignedLongLongValue]);
    }
    if (!PCEInstrumentCalibrationBindingMatchesCurrentPolicy(authoritative)) {
        if (errorCode != NULL) *errorCode=@"EVIDENCE_INSTRUMENT_CALIBRATION_STALE";
        return NO;
    }
    return YES;
}

/* RC579.5 diagnostics: time and count this ledger operation (nested calls are counted in each level); behaviour unchanged. */
- (BOOL)evidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode
{
    NSTimeInterval hpStarted=[NSDate timeIntervalSinceReferenceDate];
    BOOL hpResult=[self hpUntimedEvidenceRecordPassesIntegrity:evidence errorCode:errorCode];
    PCHostPerfAdd(PC_HP_L_INTEGRITY, [NSDate timeIntervalSinceReferenceDate]-hpStarted, 0ULL);
    return hpResult;
}

- (BOOL)evidenceRecordPassesIntegrity:(NSDictionary *)evidence errorCode:(NSString **)errorCode sourceReadFailure:(pc_bfr_failure *)sourceReadFailure
{
    NSTimeInterval started=[NSDate timeIntervalSinceReferenceDate];
    BOOL result=[self hpUntimedEvidenceRecordPassesIntegrity:evidence errorCode:errorCode sourceReadFailure:sourceReadFailure];
    PCHostPerfAdd(PC_HP_L_INTEGRITY,[NSDate timeIntervalSinceReferenceDate]-started,0ULL);
    return result;
}

- (BOOL)evidenceReferencesExist:(NSArray *)evidenceReferences
{
    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    if ([refs count] == 0) return NO;
    NSEnumerator *e = [refs objectEnumerator]; NSString *identifier = nil;
    while ((identifier = [e nextObject]) != nil)
        if ([self evidenceForIdentifier:identifier] == nil) return NO;
    return YES;
}


/* DERIVED_AUTHORITY_CURRENTNESS evaluated under 
 * DERIVED_AUTHORITY_TRAVERSAL_POLICY (see the policy block above).
 * Iterative depth-first walk with an explicit frame stack: `onPath` detects a
 * cycle, `complete` memoises objects whose whole premise sub-graph has been
 * proven current (diamonds are examined once).  Any failure anywhere fails the
 * whole evaluation closed.  `records` may be a replay-scoped validated-record
 * snapshot; when nil each record is validated from disk. */
static NSDictionary *PCEDerivedAuthorityAssessment(BOOL current, NSString *status, NSString *failing,
                                                   unsigned int visited, unsigned int budget)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        PCEDerivedAuthorityTraversalPolicy,@"policy",
        [NSNumber numberWithUnsignedInt:budget],@"premiseBudget",
        [NSNumber numberWithBool:current],@"current",
        status,@"status",
        (failing!=nil?failing:@""),@"failingEvidenceIdentifier",
        [NSNumber numberWithUnsignedInt:visited],@"visitedPremiseObjects",nil];
}

- (NSDictionary *)hpUntimedDerivedAuthorityAssessmentForEvidenceIdentifier:(NSString *)identifier
                                                         snapshot:(NSDictionary *)snapshot
                                                          records:(NSDictionary *)records
                                                    premiseBudget:(unsigned int)budget
{
    if (budget==0U) budget=PCEDerivedAuthorityDefaultPremiseBudget;
    if (!PCESafeIdentifier(identifier))
        return PCEDerivedAuthorityAssessment(NO,@"UNKNOWN_EVIDENCE",identifier,0U,budget);
    NSMutableSet *seen=[NSMutableSet set];        /* distinct objects examined (budgeted) */
    NSMutableSet *onPath=[NSMutableSet set];
    NSMutableSet *complete=[NSMutableSet set];
    NSMutableArray *frames=[NSMutableArray array]; /* each frame: [identifier, premises, NSNumber nextIndex] */
    NSString *pending=identifier;
    while (YES) {
        if (pending!=nil) {
            NSString *node=pending; pending=nil;
            if ([onPath containsObject:node])
                return PCEDerivedAuthorityAssessment(NO,@"PREMISE_CYCLE",node,(unsigned int)[seen count],budget);
            if (![complete containsObject:node]) {
                if (!PCESafeIdentifier(node))
                    return PCEDerivedAuthorityAssessment(NO,@"UNKNOWN_EVIDENCE",node,(unsigned int)[seen count],budget);
                if (![seen containsObject:node]) {
                    if ([seen count]>=budget)
                        return PCEDerivedAuthorityAssessment(NO,@"PREMISE_BUDGET_EXCEEDED",node,(unsigned int)[seen count],budget);
                    [seen addObject:node];
                }
                NSDictionary *state=[snapshot objectForKey:node];
                id stateStatus=([state isKindOfClass:[NSDictionary class]] ? [state objectForKey:@"status"] : nil);
                if (![stateStatus isEqual:@"VALID"] && ![stateStatus isEqual:@"INVALIDATED"])
                    return PCEDerivedAuthorityAssessment(NO,@"PROJECTION_UNAVAILABLE",node,(unsigned int)[seen count],budget);
                if ([stateStatus isEqual:@"INVALIDATED"])
                    return PCEDerivedAuthorityAssessment(NO,([node isEqualToString:identifier]?@"NOT_VALID":@"PREMISE_NOT_CURRENT"),node,(unsigned int)[seen count],budget);
                /* a validated bounded SUMMARY (parsed and hash-checked
                   inside its own pool) replaces the complete decoded record, so a
                   traversal no longer pins every premise's full `details` graph
                   in the caller's pool. */
                NSDictionary *record=(records!=nil ? [records objectForKey:node] : [self validatedAuthoritySummaryForIdentifier:node]);
                if (![record isKindOfClass:[NSDictionary class]])
                    return PCEDerivedAuthorityAssessment(NO,@"UNKNOWN_EVIDENCE",node,(unsigned int)[seen count],budget);
                NSArray *premises=PCEPremisesForAuthorityRecord(record);
                if (premises==nil)
                    return PCEDerivedAuthorityAssessment(NO,@"MALFORMED_PREMISES",node,(unsigned int)[seen count],budget);
                if ([premises count]==0U) [complete addObject:node];
                else {
                    [onPath addObject:node];
                    [frames addObject:[NSMutableArray arrayWithObjects:node,premises,[NSNumber numberWithUnsignedInt:0U],nil]];
                }
            }
        }
        if ([frames count]==0U) break;
        NSMutableArray *top=[frames lastObject];
        NSArray *topPremises=[top objectAtIndex:1U];
        unsigned int next=[[top objectAtIndex:2U] unsignedIntValue];
        if (next<[topPremises count]) {
            [top replaceObjectAtIndex:2U withObject:[NSNumber numberWithUnsignedInt:next+1U]];
            pending=[topPremises objectAtIndex:next];
        } else {
            NSString *done=[top objectAtIndex:0U];
            [onPath removeObject:done];
            [complete addObject:done];
            [frames removeLastObject];
        }
    }
    return PCEDerivedAuthorityAssessment(YES,@"CURRENT",nil,(unsigned int)[seen count],budget);
}

/* RC579.5 diagnostics: time and count this ledger operation; behaviour unchanged. */
- (NSDictionary *)derivedAuthorityAssessmentForEvidenceIdentifier:(NSString *)identifier
                                                         snapshot:(NSDictionary *)snapshot
                                                          records:(NSDictionary *)records
                                                    premiseBudget:(unsigned int)budget
{
    NSTimeInterval hpStarted=[NSDate timeIntervalSinceReferenceDate];
    NSDictionary *hpResult=[self hpUntimedDerivedAuthorityAssessmentForEvidenceIdentifier:identifier snapshot:snapshot records:records premiseBudget:budget];
    PCHostPerfAdd(PC_HP_L_DERIVED, [NSDate timeIntervalSinceReferenceDate]-hpStarted, 0ULL);
    return hpResult;
}

- (NSDictionary *)derivedAuthorityAssessmentForEvidenceIdentifier:(NSString *)evidenceIdentifier
                                                    premiseBudget:(unsigned int)premiseBudget
{
    unsigned int effectiveBudget=(premiseBudget==0U?PCEDerivedAuthorityDefaultPremiseBudget:premiseBudget);
    /* inside an open read scope, an identical question about the same
       evidence under the same authority generation is answered once. */
    BOOL memo=(effectiveBudget==PCEDerivedAuthorityDefaultPremiseBudget &&
        [evidenceIdentifier isKindOfClass:[NSString class]] && [self authorityReadScopeMemoUsable]);
    if (memo) {
        NSDictionary *cached=nil;
        @synchronized(self) { if (_authorityReadFailure==nil) cached=[[_authorityReadScopeAssessments objectForKey:evidenceIdentifier] retain]; }
        if (cached!=nil) return [cached autorelease];
    }
    unsigned long generationBefore;
    @synchronized(self) { generationBefore=_authorityMutationGeneration; }
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSDictionary *snapshot=[self copyCurrentEvidenceStateSnapshotForRead];
    BOOL projectionAvailable=(snapshot!=nil);
    NSDictionary *assessment=nil;
    if (!projectionAvailable)
        assessment=[PCEDerivedAuthorityAssessment(NO,@"PROJECTION_UNAVAILABLE",evidenceIdentifier,0U,effectiveBudget) retain];
    else {
        assessment=[[self derivedAuthorityAssessmentForEvidenceIdentifier:evidenceIdentifier
            snapshot:snapshot records:nil premiseBudget:premiseBudget] retain];
        [snapshot release];
    }
    [pool drain];
    if (memo && projectionAvailable) {
        @synchronized(self) {
            if (_authorityReadFailure==nil && _authorityReadScopeAssessments!=nil && _authorityMutationGeneration==generationBefore &&
                _authorityReadScopeGeneration==generationBefore)
                [_authorityReadScopeAssessments setObject:assessment forKey:evidenceIdentifier];
        }
    }
    return [assessment autorelease];
}

- (BOOL)evidenceIdentifierHasCurrentDerivedAuthority:(NSString *)evidenceIdentifier
{
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length]==0U) return NO;
    return [[[self derivedAuthorityAssessmentForEvidenceIdentifier:evidenceIdentifier
        premiseBudget:PCEDerivedAuthorityDefaultPremiseBudget] objectForKey:@"current"] boolValue];
}

- (NSArray *)derivedAuthorityPremiseClosureForEvidenceIdentifier:(NSString *)evidenceIdentifier
{
    NSMutableArray *closure=[NSMutableArray array];
    if (!PCESafeIdentifier(evidenceIdentifier)) return closure;
    NSMutableArray *queue=[NSMutableArray arrayWithObject:evidenceIdentifier];
    unsigned int cursor=0U;
    while (cursor<[queue count]) {
        NSString *identifier=[queue objectAtIndex:cursor++];
        if ([closure containsObject:identifier]) continue;
        /* Policy budget: an incomplete closure is never returned as if it
           were complete (callers treat nil conservatively). */
        if ([closure count]>=PCEDerivedAuthorityDefaultPremiseBudget) return nil;
        [closure addObject:identifier];
        NSDictionary *summary=[self validatedAuthoritySummaryForIdentifier:identifier];
        if (![summary isKindOfClass:[NSDictionary class]]) return nil;
        NSArray *premises=PCEPremisesForAuthorityRecord(summary);
        if (premises==nil) return nil;
        NSEnumerator *pe=[premises objectEnumerator]; NSString *premise=nil;
        while ((premise=[pe nextObject])!=nil)
            if (PCESafeIdentifier(premise) && ![closure containsObject:premise]) [queue addObject:premise];
    }
    return closure;
}

- (int)historicalInstrumentCalibrationBindingIntegrityForEvidenceIdentifier:(NSString *)evidenceIdentifier
{
    NSDictionary *record=[self evidenceForIdentifier:evidenceIdentifier];
    if (![record isKindOfClass:[NSDictionary class]]) return -1;
    return PCEHistoricalCalibrationBindingConsistent(record) ? 1 : 0;
}

- (NSDictionary *)instrumentCalibrationStateForEvidenceIdentifier:(NSString *)evidenceIdentifier
{
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length]==0U)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"applies",@"INVALID_EVIDENCE_IDENTIFIER",@"bindingState",nil];
    NSDictionary *record=[self evidenceForIdentifier:evidenceIdentifier];
    if (![record isKindOfClass:[NSDictionary class]])
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"applies",@"EVIDENCE_NOT_FOUND",@"bindingState",nil];
    NSDictionary *details=([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"details"] : nil);
    NSString *toolName=[details objectForKey:@"toolName"];
    NSDictionary *policy=PCEInstrumentCalibrationPolicy(toolName);
    if (![[record objectForKey:@"kind"] isEqualToString:@"TOOL_RESULT"] || ![[policy objectForKey:@"scientificInstrument"] boolValue])
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO],@"applies",@"NOT_APPLICABLE",@"bindingState",
            (toolName!=nil?toolName:@""),@"toolName",policy,@"currentPolicy",nil];
    NSDictionary *binding=([[record objectForKey:@"instrumentCalibrationBinding"] isKindOfClass:[NSDictionary class]] ?
        [record objectForKey:@"instrumentCalibrationBinding"] :
        ([[details objectForKey:@"instrumentCalibrationBinding"] isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"instrumentCalibrationBinding"] : nil));
    NSString *state=nil;
    BOOL current=NO;
    if (binding==nil) state=@"UNBOUND_REQUALIFICATION_REQUIRED";
    else if (PCEInstrumentCalibrationBindingMatchesCurrentPolicy(record)) { state=@"CURRENT"; current=YES; }
    else state=@"STALE_REQUALIFICATION_REQUIRED";
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES],@"applies",state,@"bindingState",
        [NSNumber numberWithBool:current],@"bindingCurrent",
        [NSNumber numberWithBool:(!current)],@"requalificationRequired",
        (toolName!=nil?toolName:@""),@"toolName",
        ([policy objectForKey:@"calibrationStatus"]?:@"UNCALIBRATED"),@"currentCalibrationStatus",
        ([policy objectForKey:@"authorityCeiling"]?:@"EXPLORATORY_ONLY_NOT_VERIFICATION_BASIS"),@"currentAuthorityCeiling",
        policy,@"currentPolicy",(binding!=nil?binding:[NSDictionary dictionary]),@"evidenceBinding",nil];
}

- (BOOL)evidenceReferences:(NSArray *)evidenceReferences
    haveCurrentInstrumentCalibrationInStatuses:(NSArray *)allowedStatuses
{
    NSArray *refs=[self normalisedEvidenceReferences:evidenceReferences];
    if ([refs count]==0U || ![allowedStatuses isKindOfClass:[NSArray class]] || [allowedStatuses count]==0U) return NO;
    NSEnumerator *e=[refs objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject])!=nil) {
        NSDictionary *evidence=[self evidenceForIdentifier:identifier];
        NSString *integrityError=nil;
        if (evidence==nil || ![self evidenceRecordPassesIntegrity:evidence errorCode:&integrityError]) return NO;
        NSDictionary *state=[self instrumentCalibrationStateForEvidenceIdentifier:identifier];
        if (![[state objectForKey:@"applies"] boolValue]) continue;
        if (![[state objectForKey:@"bindingState"] isEqualToString:@"CURRENT"]) return NO;
        NSString *status=[state objectForKey:@"currentCalibrationStatus"];
        if (![allowedStatuses containsObject:status]) return NO;
    }
    return YES;
}

- (NSDictionary *)instrumentCalibrationRequalificationSummaryWithLimit:(unsigned int)limit
{
    if (limit==0U) limit=32U;
    if (limit>256U) limit=256U;
    NSArray *identifiers=[self evidenceIdentifiersForKinds:[NSArray arrayWithObject:@"TOOL_RESULT"]];
    if (identifiers==nil) return [NSDictionary dictionaryWithObjectsAndKeys:
        @"INSTRUMENT_CALIBRATION_REQUALIFICATION_V1",@"schema_id",PCEInstrumentCalibrationGeneration,@"registry_generation",
        @"UNAVAILABLE",@"availability",[NSNumber numberWithBool:NO],@"pending_list_available",
        ([self authorityReadFailure]?:@"Evidence inventory is unavailable."),@"diagnostic",nil];
    unsigned int scientific=0U,current=0U,unbound=0U,stale=0U,unreadable=0U;
    NSMutableArray *pending=[NSMutableArray array];
    NSEnumerator *e=[identifiers objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject])!=nil) {
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        NSDictionary *state=[self instrumentCalibrationStateForEvidenceIdentifier:identifier];
        BOOL applies=[[state objectForKey:@"applies"] boolValue];
        NSString *bindingState=[[state objectForKey:@"bindingState"] description];
        /* Rev5 closure (Haiku W1-20-003): a TOOL_RESULT the ledger lists but cannot read cannot be shown to be current; it is counted
         * and listed as EVIDENCE_UNREADABLE (and requalification_required reads YES), never silently skipped. */
        if (!applies && [bindingState isEqualToString:@"EVIDENCE_NOT_FOUND"]) {
            unreadable++;
            if ([pending count]<(NSUInteger)limit) {
                NSDictionary *item=[[NSDictionary alloc] initWithObjectsAndKeys:
                    identifier,@"evidenceIdentifier",@"",@"toolName",@"EVIDENCE_UNREADABLE",@"bindingState",
                    @"UNKNOWN",@"currentCalibrationStatus",@"",@"currentAuthorityCeiling",nil];
                [pending addObject:item];
                [item release];
            }
        }
        if (applies) {
            scientific++;
            if ([bindingState isEqualToString:@"CURRENT"]) current++;
            else if ([bindingState isEqualToString:@"UNBOUND_REQUALIFICATION_REQUIRED"]) unbound++;
            else { stale++; }
            if (![bindingState isEqualToString:@"CURRENT"] && [pending count]<(NSUInteger)limit) {
                NSDictionary *item=[[NSDictionary alloc] initWithObjectsAndKeys:
                    identifier,@"evidenceIdentifier",([state objectForKey:@"toolName"]?:@""),@"toolName",
                    (bindingState?:@"UNKNOWN"),@"bindingState",
                    ([state objectForKey:@"currentCalibrationStatus"]?:@"UNCALIBRATED"),@"currentCalibrationStatus",
                    ([state objectForKey:@"currentAuthorityCeiling"]?:@""),@"currentAuthorityCeiling",nil];
                [pending addObject:item];
                [item release];
            }
        }
        [pool drain];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"INSTRUMENT_CALIBRATION_REQUALIFICATION_V1",@"schema_id",
        PCEInstrumentCalibrationGeneration,@"registry_generation",
        @"AVAILABLE",@"availability",[NSNumber numberWithBool:YES],@"pending_list_available",
        [NSNumber numberWithUnsignedInt:scientific],@"scientific_tool_result_count",
        [NSNumber numberWithUnsignedInt:current],@"current_bound_count",
        [NSNumber numberWithUnsignedInt:unbound],@"unbound_count",
        [NSNumber numberWithUnsignedInt:stale],@"stale_binding_count",
        [NSNumber numberWithUnsignedInt:unreadable],@"unreadable_tool_result_count",
        [NSNumber numberWithBool:((unbound+stale+unreadable)>0U)],@"requalification_required",
        pending,@"pending_evidence",[NSNumber numberWithBool:([pending count]<(NSUInteger)(unbound+stale+unreadable))],@"pending_list_truncated",nil];
}

- (NSDictionary *)writeTransitionForStateItem:(NSString *)stateItemIdentifier
                                    fromStatus:(NSString *)fromStatus
                                      toStatus:(NSString *)toStatus
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                           successorIdentifier:(NSString *)successorIdentifier
                              deferProjection:(BOOL)deferProjection
                                         error:(NSString **)errorMessage
{
    unsigned int transitionOrdinal = [self nextStateTransitionOrdinalForIdentifier:stateItemIdentifier];
    if (_authorityReadFailure != nil)   /* IR1 D-04: the ordinal may come from a partial history; never reuse one */
        return [self authorityReadFaultWithRecords:nil];
    NSString *transitionIdentifier = [self newIdentifierWithPrefix:@"TRN"];
    if (transitionIdentifier == nil)
        return PCEHostFault(@"TRANSITION_IDENTIFIER_RESERVATION_FAILED", @"TRANSITION_IDENTIFIER_RESERVED",
            PCEFacts(@"MINT_TRN_IDENTIFIER", @"ledger_root", _storageRoot),
            @"The ledger could not atomically reserve a canonical identifier in its durable namespace.");
    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    NSMutableDictionary *transition = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        transitionIdentifier, @"transitionIdentifier",
        [NSNumber numberWithUnsignedInt:transitionOrdinal], @"transitionOrdinal",
        stateItemIdentifier, @"stateItemIdentifier",
        (fromStatus != nil ? fromStatus : @""), @"fromStatus",
        toStatus, @"toStatus",
        (reason != nil ? reason : @""), @"reason",
        refs, @"evidenceReferences",
        (creator != nil ? creator : @"unknown"), @"creator",
        (successorIdentifier != nil ? successorIdentifier : @""), @"successorStateItemIdentifier",
        (_taskIdentifier != nil ? _taskIdentifier : @""), @"taskIdentifier",
        (_freshnessEpochs != nil ? _freshnessEpochs : [NSDictionary dictionary]), @"freshnessEpochs",
        PCETransitionValidationAuthority, @"validationAuthority",
        @"ACCEPTED", @"validationResult",
        [NSDate date], @"createdAt", nil];
    if (([_ownerMutationCapability isEqual:@"binary_lab_record_state"] || [_ownerMutationCapability isEqual:@"binary_lab_record_hypothesis_contract"] || [_ownerMutationCapability isEqual:@"binary_lab_transition_state"]) && PCESafeIdentifier(_ownerMutationTransaction) && PCESafeIdentifier(_ownerMutationLineage)) {
        [transition setObject:_ownerMutationTransaction forKey:@"ownerMutationTransaction"];
        [transition setObject:_ownerMutationLineage forKey:@"ownerMutationLineage"];
        [transition setObject:[NSNumber numberWithInt:2] forKey:@"ownerMutationWitnessVersion"];
    }
    [transition setObject:[NSNumber numberWithUnsignedLongLong:[self nextAuthorityStoreOrdinal:@"Transitions"]]
                   forKey:@"authorityStoreOrdinal"];   /* G5C12 N-2: durable recency */
    NSString *transitionPath = [[self transitionsRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist", transitionIdentifier]];
    [self noteAuthorityMutation];
    if (!PCDurableWriteObject(transition, transitionPath))
        return PCEHostFaultWithMutation(@"TRANSITION_WRITE_FAILED", @"TRANSITION_DURABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:@"WRITE_TRANSITION", @"stage", transitionPath, @"path",
                (stateItemIdentifier != nil ? stateItemIdentifier : @""), @"state_item_id", nil],
            PC_MUT_UNKNOWN, nil, @"Could not persist append-only state transition.");
    [self declareScientificCommit:transitionIdentifier];
    if (![self advanceAuthorityMarkForStore:@"Transitions"])   /* G5C9 CD-16: the transition is durable, its mark is not */
        return [self authorityReadFaultAfterCommittedRecords:[NSArray arrayWithObject:transitionIdentifier]];

    /* An implicit REOPEN is an intermediate row of the requested operation.
     * Its projection and dependent warnings are published only with the final row. */
    if (deferProjection) return PCEOKResult(@"transition_state",transition);

    NSMutableDictionary *current = [self loadCurrentState];
    if (current == nil) {
        _authorityHealthy=NO;
        return PCEAuthorityCommittedFailure(@"CURRENT_STATE_WRITE_FAILED", @"CURRENT_STATE_DURABLE",
            [NSArray arrayWithObject:transitionIdentifier], PCEFacts(@"WRITE_TRANSITION_CURRENT_STATE", @"path", [self currentStatePath]),
            @"The append-only transition committed, but CurrentState.plist could not be refreshed.");
    }
    NSMutableDictionary *previous = [NSMutableDictionary dictionaryWithDictionary:
        ([current objectForKey:stateItemIdentifier] != nil ? [current objectForKey:stateItemIdentifier] : [NSDictionary dictionary])];
    [previous setObject:toStatus forKey:@"status"];
    [previous setObject:@"RECORDED_SCIENTIFIC_JUDGMENT" forKey:@"statusAuthority"];
    [previous setObject:@"NOT_ESTABLISHED" forKey:@"scientificVerificationByPantheon"];
    [previous setObject:transitionIdentifier forKey:@"transitionIdentifier"];
    [previous setObject:[NSNumber numberWithUnsignedInt:transitionOrdinal] forKey:@"transitionOrdinal"];
    [previous setObject:refs forKey:@"evidenceReferences"];
    [previous setObject:(successorIdentifier != nil ? successorIdentifier : @"") forKey:@"successorStateItemIdentifier"];
    if ([previous objectForKey:@"derivedWarnings"] == nil)
        [previous setObject:[NSArray array] forKey:@"derivedWarnings"];
    [previous setObject:[transition objectForKey:@"createdAt"] forKey:@"updatedAt"];   /* G5C12 N-2: = replay */
    [previous setObject:[transition objectForKey:@"authorityStoreOrdinal"] forKey:@"authorityStoreOrdinal"];
    [current setObject:previous forKey:stateItemIdentifier];
    if (![self writeCurrentState:current]) {
        _authorityHealthy=NO;
        return PCEAuthorityCommittedFailure(@"CURRENT_STATE_WRITE_FAILED", @"CURRENT_STATE_DURABLE",
            [NSArray arrayWithObject:transitionIdentifier], PCEFacts(@"WRITE_TRANSITION_CURRENT_STATE", @"path", [self currentStatePath]),
            @"The append-only transition committed, but CurrentState.plist could not be refreshed.");
    }

    if (PCEIDependencyStatusStale([toStatus UTF8String])) {
        /* G5C7 (D13): retiring a premise (DISPROVED or SUPERSEDED) stales its
           dependants without changing their authored scientific status. */
        NSMutableSet *visited = [NSMutableSet set];
        [self propagateDependencyWarning:PCEWarningStaleDependency fromStateItem:stateItemIdentifier visited:visited creator:creator];
    }
    else {
        /* Dependency warnings are derived current state, not permanent labels.
           Reopening or re-establishing an upstream claim must recalculate its
           descendants so stale warnings do not become sticky.
           We never auto-promote a dependant that was previously demoted. */
        NSMutableSet *visited = [NSMutableSet set];
        [self refreshDependentWarningsFromStateItem:stateItemIdentifier visited:visited];
    }
    if (!_authorityHealthy)
        return PCEAuthorityCommittedFailure(@"DEPENDENT_RECONCILIATION_FAILED", @"DEPENDENT_RECONCILIATION_SUCCEEDS",
            [NSArray arrayWithObject:transitionIdentifier], PCEFacts(@"WRITE_TRANSITION_DEPENDENTS", @"state_item_id", stateItemIdentifier),
            @"The parent transition committed, but one or more derived dependent updates could not be reconciled cleanly.");   /* G5C16 PD-3(a) */
    return PCEOKResult(@"transition_state", transition);
}



- (NSDictionary *)createStateItemWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage
{
    NSArray *recoveredByAuthority=nil;
    NSDictionary *bodyResult=nil;
    BOOL recoveryUncertain=NO;
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    if (![self ensureAuthorityReady]) {
        bodyResult=PCEHostFaultWithMutation(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"LEDGER_AUTHORITY_RECONSTRUCTION_SUCCEEDS",
            PCEFacts(@"ENSURE_AUTHORITY_READY", @"ledger_root", _storageRoot),
            (_authorityRecoveryUncertain ? PC_MUT_UNKNOWN : ([_authorityRecoveryRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE)),
            ((!_authorityRecoveryUncertain && [_authorityRecoveryRecords count] > 0U) ? [NSArray arrayWithArray:_authorityRecoveryRecords] : nil),
            @"Epistemic authority could not be reconstructed from append-only history; mutation is refused.");   /* G5C16 S5/S6: the failed authority step may have made owner recovery writes */
        return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
    }
    recoveredByAuthority=[NSArray arrayWithArray:_authorityRecoveryRecords];
    recoveryUncertain=_authorityRecoveryUncertain;
    bodyResult=[self createStateItemAfterAuthorityWithClaim:claim category:category status:status confidence:confidence evidenceReferences:evidenceReferences dependencyStateItemIdentifiers:dependencyStateItemIdentifiers claimMetadata:claimMetadata creator:creator reason:reason error:errorMessage];
    if ([recoveredByAuthority count] != 0U || recoveryUncertain) bodyResult=PCELedgerResultWithMutationAfterRecovery(bodyResult,recoveredByAuthority,recoveryUncertain);
    return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}

- (NSDictionary *)createUnpublishedStateItemWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage
{
    NSArray *recoveredByAuthority=nil;
    NSDictionary *bodyResult=nil;
    BOOL recoveryUncertain=NO;
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    if (![self ensureAuthorityReady]) {
        bodyResult=PCEHostFaultWithMutation(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"LEDGER_AUTHORITY_RECONSTRUCTION_SUCCEEDS",
            PCEFacts(@"ENSURE_AUTHORITY_READY", @"ledger_root", _storageRoot),
            (_authorityRecoveryUncertain ? PC_MUT_UNKNOWN : ([_authorityRecoveryRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE)),
            ((!_authorityRecoveryUncertain && [_authorityRecoveryRecords count] > 0U) ? [NSArray arrayWithArray:_authorityRecoveryRecords] : nil),
            @"Epistemic authority could not be reconstructed from append-only history; mutation is refused.");   /* G5C16 S5/S6: the failed authority step may have made owner recovery writes */
        return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
    }
    recoveredByAuthority=[NSArray arrayWithArray:_authorityRecoveryRecords];
    recoveryUncertain=_authorityRecoveryUncertain;
    bodyResult=[self createUnpublishedStateItemAfterAuthorityWithClaim:claim category:category status:status confidence:confidence evidenceReferences:evidenceReferences dependencyStateItemIdentifiers:dependencyStateItemIdentifiers claimMetadata:claimMetadata creator:creator reason:reason error:errorMessage];
    if ([recoveredByAuthority count] != 0U || recoveryUncertain) bodyResult=PCELedgerResultWithMutationAfterRecovery(bodyResult,recoveredByAuthority,recoveryUncertain);
    return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}


/* G5C16 S5/S6: the body of the mutator above, run only after -ensureAuthorityReady succeeded (the validation and the writes
 * keep their original order; the authority step stays first because every lookup below depends on a rebuilt authority). */
- (NSDictionary *)createUnpublishedStateItemAfterAuthorityWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage
{
    if (![claim isKindOfClass:[NSString class]] || [claim length] == 0)
        return [self authorityReadRule:PCEModelRefusal(@"CLAIM_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A non-empty claim is required.")];
    if (![self isValidStatus:status])
        return [self authorityReadRule:PCEModelRefusal(@"INVALID_EPISTEMIC_STATUS", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"The requested epistemic status is not recognised.")];
    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    if ([refs count] > 0U && ![self evidenceReferencesExist:refs])   /* amend-provenance §5.2/§5.5: presence, then latch, then model */
        return [self unresolvedEvidenceRefusal:[self firstUnresolvedEvidenceReference:refs]
            modelRefusal:PCEModelRefusal(PCEErrorEvidenceReferenceNotFound, PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"Every evidence identifier supplied by a model or human must resolve to a retained Pantheon evidence object before it can enter current state.")];
    NSArray *dependencies = [self normalisedStringIdentifiers:dependencyStateItemIdentifiers];
    NSEnumerator *de = [dependencies objectEnumerator]; NSString *dependency = nil;
    while ((dependency = [de nextObject]) != nil)
        if ([self stateItemForIdentifier:dependency] == nil ||
            [self currentEntryForStateItemIdentifier:dependency] == nil) {
            /* amend-provenance §5.2 rule 3: a cited state item that is present but does not reconstruct is HOST */
            NSDictionary *integrity=[self stateItemIntegrityFaultForIdentifier:dependency invariant:@"STATE_ITEM_RECORD_VALID"];
            if (integrity != nil) return integrity;
            return [self authorityReadRule:PCEModelRefusal(@"DEPENDENCY_STATE_ITEM_NOT_FOUND", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC,
                @"A declared state dependency does not resolve to replay-admissible current state authority.")];
        }
    if ([status isEqualToString:PCEStatusSuperseded])
        return [self authorityReadRule:PCEModelRefusal(PCEErrorSupersededRequiresSuccessor, PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION,
            @"Create the successor state item first, then transition the older item to SUPERSEDED with its successor identifier.")];
    if ([status isEqualToString:PCEStatusReopened])
        return [self authorityReadRule:PCEModelRefusal(PCEErrorReopenRequiresPriorRejection, PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION,
            @"REOPENED may only be reached by transitioning an existing DISPROVED or SUPERSEDED item.")];

    NSString *identifier = [self newIdentifierWithPrefix:@"STATE"];
    if (identifier == nil)
        return PCEHostFault(@"STATE_IDENTIFIER_RESERVATION_FAILED", @"STATE_IDENTIFIER_RESERVED",
            PCEFacts(@"MINT_STATE_IDENTIFIER", @"ledger_root", _storageRoot),
            @"The ledger could not atomically reserve a canonical identifier in its durable namespace.");
    NSDictionary *item = [NSDictionary dictionaryWithObjectsAndKeys:
        identifier, @"stateItemIdentifier", claim, @"claim",
        (category != nil ? category : @"GENERAL"), @"category",
        (confidence != nil ? confidence : @"unspecified"), @"confidence",
        dependencies, @"dependencyStateItemIdentifiers",
        (claimMetadata != nil ? claimMetadata : [NSDictionary dictionary]), @"claimMetadata",
        (creator != nil ? creator : @"unknown"), @"creator",
        (_investigationIdentifier != nil ? _investigationIdentifier : @""), @"investigationIdentifier",
        (_taskIdentifier != nil ? _taskIdentifier : @""), @"taskIdentifier",
        (_freshnessEpochs != nil ? _freshnessEpochs : [NSDictionary dictionary]), @"freshnessEpochs",
        [NSDate date], @"createdAt", nil];
    NSString *itemPath = [[self stateItemsRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist", identifier]];
    [self noteAuthorityMutation];
    if (!PCDurableWriteObject(item, itemPath))
        return PCEHostFaultWithMutation(@"STATE_ITEM_WRITE_FAILED", @"STATE_ITEM_DURABLE",
            PCEFacts(@"CREATE_STATE_ITEM", @"path", itemPath), PC_MUT_UNKNOWN, nil, @"Could not persist immutable state item.");
    if (![self advanceAuthorityMarkForStore:@"StateItems"]) {   /* The unpublished item is known on this failure path. */
        [self declareScientificCommit:identifier];
        return [self authorityReadFaultAfterCommittedRecords:[NSArray arrayWithObject:identifier]];
    }

    return PCEOKResult(@"create_state", item);
}

/* A failed disposable CurrentState write can be retried only after the requested
 * final transition and all four authority marks replay exactly.  Intermediate
 * transitions and any unproven authority remain the original UNKNOWN refusal. */
- (NSDictionary *)recoverCompletedTransitionAfterCacheFailure:(NSDictionary *)failure state:(NSString *)stateID
    from:(NSString *)fromStatus to:(NSString *)toStatus reason:(NSString *)reason references:(NSArray *)references
    creator:(NSString *)creator successor:(NSString *)successor prior:(NSString *)prior expectedItem:(NSDictionary *)expectedItem
{
    if (![[failure objectForKey:@"code"] isEqual:@"CURRENT_STATE_WRITE_FAILED"] || _authorityReadFailure!=nil) return nil;
    NSArray *known=[failure objectForKey:@"known_surviving_records"];
    if (![known isKindOfClass:[NSArray class]]) return nil;
    NSDictionary *snapshot=[self readOnlyTransitionAuthoritySnapshot], *matched=nil, *matchedState=nil, *priorRecord=nil;
    NSDictionary *current=[[snapshot objectForKey:@"current"] objectForKey:stateID]; unsigned int matches=0U;
    for (NSDictionary *pair in [snapshot objectForKey:@"transitions"]) {
        NSDictionary *transition=[pair objectForKey:@"transition"], *item=[pair objectForKey:@"state"];
        NSString *identifier=[transition objectForKey:@"transitionIdentifier"];
        if (prior!=nil && [identifier isEqual:prior] && [[transition objectForKey:@"stateItemIdentifier"] isEqual:stateID] && [[transition objectForKey:@"toStatus"] isEqual:PCEStatusReopened]) priorRecord=transition;
        if (![known containsObject:identifier] || ![[transition objectForKey:@"stateItemIdentifier"] isEqual:stateID] ||
            ![[transition objectForKey:@"fromStatus"] isEqual:(fromStatus?:@"")] || ![[transition objectForKey:@"toStatus"] isEqual:toStatus] ||
            ![[transition objectForKey:@"reason"] isEqual:reason] || ![[transition objectForKey:@"evidenceReferences"] isEqual:references] ||
            ![[transition objectForKey:@"creator"] isEqual:(creator?:@"unknown")] || ![[transition objectForKey:@"successorStateItemIdentifier"] isEqual:(successor?:@"")] ||
            ![[current objectForKey:@"transitionIdentifier"] isEqual:identifier] || ![[current objectForKey:@"status"] isEqual:toStatus] ||
            (expectedItem!=nil && ![item isEqual:expectedItem])) continue;
        if (_ownerMutationTransaction!=nil && (![[transition objectForKey:@"ownerMutationTransaction"] isEqual:_ownerMutationTransaction] ||
            ![[transition objectForKey:@"ownerMutationLineage"] isEqual:_ownerMutationLineage] || ![[transition objectForKey:@"ownerMutationWitnessVersion"] isEqual:[NSNumber numberWithInt:2]])) continue;
        matched=transition; matchedState=item; matches++;
    }
    id priorTransaction=[priorRecord objectForKey:@"ownerMutationTransaction"], finalTransaction=[matched objectForKey:@"ownerMutationTransaction"];
    id priorLineage=[priorRecord objectForKey:@"ownerMutationLineage"], finalLineage=[matched objectForKey:@"ownerMutationLineage"];
    if (prior!=nil && (priorRecord==nil || ![fromStatus isEqual:PCEStatusReopened] ||
        [[priorRecord objectForKey:@"transitionOrdinal"] unsignedLongLongValue]+1ULL!=[[matched objectForKey:@"transitionOrdinal"] unsignedLongLongValue] ||
        !((priorTransaction==nil && finalTransaction==nil) || [priorTransaction isEqual:finalTransaction]) ||
        !((priorLineage==nil && finalLineage==nil) || [priorLineage isEqual:finalLineage]) ||
        (_ownerMutationTransaction!=nil && ![[priorRecord objectForKey:@"ownerMutationWitnessVersion"] isEqual:[NSNumber numberWithInt:2]]))) return nil;
    if (matches!=1U || ![self rebuildDerivedCachesFromHistory] || !_authorityHealthy || _authorityReadFailure!=nil) return nil;
    NSDictionary *confirmed=[self readOnlyTransitionAuthoritySnapshot], *confirmedCurrent=[[confirmed objectForKey:@"current"] objectForKey:stateID];
    BOOL same=NO, samePrior=(prior==nil); for (NSDictionary *pair in [confirmed objectForKey:@"transitions"]) {
        if ([[pair objectForKey:@"transition"] isEqual:matched] && [[pair objectForKey:@"state"] isEqual:matchedState]) same=YES;
        if (priorRecord!=nil && [[pair objectForKey:@"transition"] isEqual:priorRecord]) samePrior=YES;
    }
    if (!same || !samePrior || ![[confirmedCurrent objectForKey:@"transitionIdentifier"] isEqual:[matched objectForKey:@"transitionIdentifier"]] ||
        ![[confirmedCurrent objectForKey:@"status"] isEqual:toStatus]) return nil;
    return matched;
}

- (NSDictionary *)createStateItemAfterAuthorityWithClaim:(NSString *)claim
                                   category:(NSString *)category
                                     status:(NSString *)status
                                 confidence:(NSString *)confidence
                         evidenceReferences:(NSArray *)evidenceReferences
             dependencyStateItemIdentifiers:(NSArray *)dependencyStateItemIdentifiers
                              claimMetadata:(NSDictionary *)claimMetadata
                                    creator:(NSString *)creator
                                     reason:(NSString *)reason
                                      error:(NSString **)errorMessage
{
    NSDictionary *created=[self createUnpublishedStateItemAfterAuthorityWithClaim:claim category:category status:status confidence:confidence evidenceReferences:evidenceReferences dependencyStateItemIdentifiers:dependencyStateItemIdentifiers claimMetadata:claimMetadata creator:creator reason:reason error:errorMessage];
    if (![[created objectForKey:@"ok"] boolValue]) return created;
    NSDictionary *item=[created objectForKey:@"result"];
    NSString *identifier=[item objectForKey:@"stateItemIdentifier"];
    NSArray *refs=[self normalisedEvidenceReferences:evidenceReferences];
    NSDictionary *transition = [self writeTransitionForStateItem:identifier fromStatus:nil toStatus:status
        reason:(reason != nil ? reason : @"Initial state") evidenceReferences:refs creator:creator
        successorIdentifier:nil deferProjection:NO error:errorMessage];
    BOOL cacheRecovered=NO;
    if (![[transition objectForKey:@"ok"] boolValue]) {
        NSData *itemBytes=[NSPropertyListSerialization dataFromPropertyList:item format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        NSDictionary *normalizedItem=(itemBytes!=nil ? [NSPropertyListSerialization propertyListFromData:itemBytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
        NSDictionary *proved=(normalizedItem!=nil ? [self recoverCompletedTransitionAfterCacheFailure:transition state:identifier from:nil to:status
            reason:(reason?:@"Initial state") references:refs creator:creator successor:nil prior:nil expectedItem:normalizedItem] : nil);
        if (proved!=nil) { transition=PCEOKResult(@"transition_state",proved); cacheRecovered=YES; }
    }
    if (![[transition objectForKey:@"ok"] boolValue]) {
        [self noteIncompleteAuthorityAtPath:[self stateItemsRoot] what:@"initial state transition requires settlement"];
        return PCRefusalWithExtras(PCRefusalAddingKnownEffects(transition, [NSArray arrayWithObject:identifier], NO),
            [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"reconciliation_required"]);
    }
    [self recomputeWarningsForStateItem:identifier];
    if (!_authorityHealthy) {
        [self noteIncompleteAuthorityAtPath:[self currentStatePath] what:@"initial warning reconciliation requires settlement"];
        return PCEAuthorityCommittedFailure(@"DEPENDENT_RECONCILIATION_FAILED", @"DEPENDENT_RECONCILIATION_SUCCEEDS",
            [NSArray arrayWithObjects:identifier, [[transition objectForKey:@"result"] objectForKey:@"transitionIdentifier"], nil],
            PCEFacts(@"CREATE_STATE_ITEM_DEPENDENTS", @"state_item_id", identifier), @"The state item and initial transition committed, but warning reconciliation failed.");
    }

    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:item];
    [payload setObject:status forKey:@"status"];
    [payload setObject:@"RECORDED_SCIENTIFIC_JUDGMENT" forKey:@"statusAuthority"];
    [payload setObject:@"NOT_ESTABLISHED" forKey:@"scientificVerificationByPantheon"];
    [payload setObject:refs forKey:@"evidenceReferences"];
    [payload setObject:[[transition objectForKey:@"result"] objectForKey:@"transitionIdentifier"] forKey:@"transitionIdentifier"];
    if (cacheRecovered) [payload setObject:[NSArray arrayWithObject:@"The committed state and transition were verified and their disposable projections rebuilt."] forKey:@"advisories"];
    return PCEOKResult(@"create_state", payload);
}

- (NSDictionary *)readOnlyTransitionAuthoritySnapshot
{
    NSDictionary *current=nil;
    NSMutableArray *pairs=[NSMutableArray array];
    if (_authorityReadFailure!=nil || ![self rebuildDerivedCachesFromHistoryReadOnly:YES current:&current]) return nil;
    for (NSString *file in [self transitionFiles]) {
        if (!PCEIsAuthorityRecordName(file)) continue;
        NSDictionary *transition=[self authorityRecordNamed:file inRoot:[self transitionsRoot]];
        if (transition==nil) return nil;
        if (!PCEValidTransitionOrdinal([transition objectForKey:@"transitionOrdinal"])) {
            [self noteAuthorityReadFailureAtPath:[[self transitionsRoot] stringByAppendingPathComponent:file] what:@"state transition ordinal is invalid"];
            return nil;
        }
        NSDictionary *state=[self stateItemForIdentifier:[transition objectForKey:@"stateItemIdentifier"]];
        if (state==nil || _authorityReadFailure!=nil) return nil;
        [pairs addObject:[NSDictionary dictionaryWithObjectsAndKeys:state,@"state",transition,@"transition",nil]];
    }
    if (_authorityReadFailure!=nil) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:current,@"current",pairs,@"transitions",nil];
}

- (int)stateItemPublicationAfterAuthority:(NSString *)identifier
{
    if ([self stateItemForIdentifier:identifier]==nil || _authorityReadFailure!=nil) return -1;
    BOOL hasTransition=NO;
    for (NSString *file in [self transitionFiles]) {
        if (!PCEIsAuthorityRecordName(file)) continue;
        NSDictionary *record=[self authorityRecordNamed:file inRoot:[self transitionsRoot]];
        if (record==nil || _authorityReadFailure!=nil) return -1;
        if ([[record objectForKey:@"stateItemIdentifier"] isEqual:identifier]) hasTransition=YES;
    }
    if (_authorityReadFailure!=nil) return -1;
    if (!hasTransition) return 0;
    return ([self currentEntryForStateItemIdentifier:identifier]!=nil && _authorityReadFailure==nil ? 1 : -1);
}

- (int)stateItemPublication:(NSString *)identifier
{
    if (![self ensureAuthorityReady] || _authorityRecoveryUncertain || [_authorityRecoveryRecords count]>0U) return -1;
    return [self stateItemPublicationAfterAuthority:identifier];
}

- (NSDictionary *)publishInitialTransitionForStateItem:(NSString *)identifier status:(NSString *)status evidenceReferences:(NSArray *)references creator:(NSString *)creator reason:(NSString *)reason error:(NSString **)errorMessage
{
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    BOOL ready=[self ensureAuthorityReady];
    NSArray *recovered=[NSArray arrayWithArray:_authorityRecoveryRecords];
    BOOL uncertain=_authorityRecoveryUncertain;
    int publication=(ready ? [self stateItemPublicationAfterAuthority:identifier] : -1);
    NSDictionary *result;
    if (publication<0) result=PCEHostFault(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"STATE_ITEM_RECORD_VALID", PCEFacts(@"PUBLISH_INITIAL_TRANSITION", @"state_item_id", identifier), @"The state item or its history could not be validated.");
    else if (publication!=0) result=PCEHostFault(@"STATE_ITEM_ALREADY_PUBLISHED", @"STATE_ITEM_ALREADY_PUBLISHED", PCEFacts(@"PUBLISH_INITIAL_TRANSITION", @"state_item_id", identifier), @"The state item already has a transition.");
    else if (![self isValidStatus:status] || [status isEqualToString:PCEStatusSuperseded] || [status isEqualToString:PCEStatusReopened] ||
             (reason!=nil && (![reason isKindOfClass:[NSString class]] || [reason length]==0U))) result=PCEHostFault(@"STATE_ITEM_INITIAL_TRANSITION_INVALID", @"STATE_ITEM_INITIAL_TRANSITION_VALID", PCEFacts(@"PUBLISH_INITIAL_TRANSITION", @"state_item_id", identifier), @"The initial transition status or reason is invalid.");
    else if ([[self normalisedEvidenceReferences:references] count]>0U && ![self evidenceReferencesExist:references]) result=PCEHostFault(@"STATE_ITEM_INITIAL_TRANSITION_INVALID", @"STATE_ITEM_INITIAL_TRANSITION_VALID", PCEFacts(@"PUBLISH_INITIAL_TRANSITION", @"state_item_id", identifier), @"The initial transition's evidence could not be validated.");
    else {
        result=[self writeTransitionForStateItem:identifier fromStatus:nil toStatus:status reason:(reason!=nil ? reason : @"Initial state") evidenceReferences:[self normalisedEvidenceReferences:references] creator:creator successorIdentifier:nil deferProjection:NO error:errorMessage];
        if ([[result objectForKey:@"ok"] boolValue]) {
            [self recomputeWarningsForStateItem:identifier];
            if (!_authorityHealthy) result=PCEAuthorityCommittedFailure(@"DEPENDENT_RECONCILIATION_FAILED", @"DEPENDENT_RECONCILIATION_SUCCEEDS",
                [NSArray arrayWithObject:[[result objectForKey:@"result"] objectForKey:@"transitionIdentifier"]],
                PCEFacts(@"PUBLISH_INITIAL_TRANSITION", @"state_item_id", identifier), @"The transition committed, but warning reconciliation failed.");
        }
    }
    if ([recovered count]!=0U || uncertain) result=PCELedgerResultWithMutationAfterRecovery(result,recovered,uncertain);
    return [self result:result addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}


- (NSDictionary *)currentEntryForStateItemIdentifier:(NSString *)stateItemIdentifier
{
    if ([self hasIncompleteScientificMutation]) return nil;
    if (![stateItemIdentifier isKindOfClass:[NSString class]]) return nil;
    return [[self loadCurrentState] objectForKey:stateItemIdentifier];
}

- (NSDictionary *)stateItemForIdentifier:(NSString *)stateItemIdentifier
{
    if ([self hasIncompleteScientificMutation]) return nil;
    return [self validatedStateItemRecordForIdentifier:stateItemIdentifier];
}

- (NSString *)currentTransitionReasonForStateItemIdentifier:(NSString *)stateItemIdentifier
{
    NSDictionary *current=[self currentEntryForStateItemIdentifier:stateItemIdentifier];
    NSString *transitionIdentifier=[current objectForKey:@"transitionIdentifier"];
    if (![transitionIdentifier isKindOfClass:[NSString class]] || [transitionIdentifier length]==0U) return nil;
    NSDictionary *transition=[self authorityRecordNamed:[transitionIdentifier stringByAppendingString:@".plist"] inRoot:[self transitionsRoot]];
    NSString *reason=[transition objectForKey:@"reason"];
    return ([reason isKindOfClass:[NSString class]] && [[transition objectForKey:@"stateItemIdentifier"] isEqual:stateItemIdentifier] ? reason : nil);
}

- (NSString *)currentStatusForStateItemIdentifier:(NSString *)stateItemIdentifier
{
    NSDictionary *entry=[self currentEntryForStateItemIdentifier:stateItemIdentifier];
    id status=[entry objectForKey:@"status"];
    return ([status isKindOfClass:[NSString class]] && [(NSString *)status length]>0U ? (NSString *)status : nil);
}

- (NSDictionary *)citationScopeForEvidenceKind:(NSString *)kind
{
    NSDictionary *policy=PCEEvidenceKindPolicy(kind);
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [policy objectForKey:@"verificationPolicy"],@"verification_policy",
        [policy objectForKey:@"reason"],@"scope",nil];
}

- (NSDictionary *)evidenceForIdentifier:(NSString *)evidenceIdentifier
{
    NSDictionary *record;
    if ([self hasIncompleteScientificMutation]) return nil;
    record=[self validatedEvidenceRecordForIdentifier:evidenceIdentifier];
    if (PCEIsPublicWebToolResult([record objectForKey:@"kind"],[record objectForKey:@"details"]) ||
        PCEIsIncompleteCommandToolResult([record objectForKey:@"kind"],[record objectForKey:@"details"])) {
        NSMutableDictionary *qualified=[NSMutableDictionary dictionaryWithDictionary:record];
        [qualified setObject:[NSNumber numberWithBool:NO] forKey:@"verificationEligible"];
        return qualified;
    }
    return record;
}

- (int)evidenceIdentifierIssuanceState:(NSString *)evidenceIdentifier
{
    NSString *root=[self evidenceRoot];
    NSString *claims=[_storageRoot stringByAppendingPathComponent:@".PantheonIdentityClaims"];
    NSString *namespace=[claims stringByAppendingPathComponent:@"EVD"];
    NSDictionary *marks=[self authorityMarks];
    id evidenceMark=[marks objectForKey:@"Evidence"];
    struct stat st;
    NSDictionary *snapshot=nil;
    BOOL stateContainsIdentifier=NO;
    if (![evidenceIdentifier isKindOfClass:[NSString class]]) return -1;
    if (![root isKindOfClass:[NSString class]] || lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) return -1;
    if (![evidenceMark isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)evidenceMark)==CFBooleanGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)evidenceMark) || [evidenceMark longLongValue]<0 ||
        [evidenceMark unsignedLongLongValue]>(unsigned long long)UINT_MAX) return -1;
    snapshot=[self copyCurrentEvidenceStateSnapshotForRead];
    if (snapshot==nil) return -1;
    stateContainsIdentifier=([snapshot objectForKey:evidenceIdentifier]!=nil);
    [snapshot release];
    if (stateContainsIdentifier) return 1;
    if (lstat([claims fileSystemRepresentation],&st)!=0)
        return (errno==ENOENT && [evidenceMark unsignedLongLongValue]==0ULL ? 0 : -1);
    if (!S_ISDIR(st.st_mode)) return -1;
    if (lstat([namespace fileSystemRepresentation],&st)!=0)
        return (errno==ENOENT && [evidenceMark unsignedLongLongValue]==0ULL ? 0 : -1);
    if (!S_ISDIR(st.st_mode)) return -1;
    return PCIdentityIssuedAtRoot(@"EVD",_storageRoot,evidenceIdentifier);
}

- (NSArray *)hpUntimedEvidenceIdentifiersForKinds:(NSArray *)kinds
{
    if (![kinds isKindOfClass:[NSArray class]]) return [NSArray array];
    NSMutableSet *wanted=[NSMutableSet set];
    NSEnumerator *kindEnumerator=[kinds objectEnumerator];
    id rawKind=nil;
    while ((rawKind=[kindEnumerator nextObject])!=nil) {
        if (![rawKind isKindOfClass:[NSString class]] || [(NSString *)rawKind length]==0U) continue;
        [wanted addObject:[(NSString *)rawKind uppercaseString]];
    }
    if ([wanted count]==0U) return [NSArray array];

    /* One operation-scoped validity snapshot is sufficient for this method's
       documented temporal-boundary snapshot semantics.  Parsing CurrentEvidenceState.plist once per evidence file would be O(N^2) state-plist work and would retain every decoded snapshot until the enclosing turn pool drains.  Retain exactly one decoded snapshot across this synchronous
       scan and continue to validate each immutable evidence record/object. */
    NSDictionary *currentEvidenceState=[self copyCurrentEvidenceStateSnapshotForRead];
    if (currentEvidenceState==nil) {
        /* provenance O-5: an unreadable evidence universe is never "no prior evidence".  nil + latch; every caller
         * refuses BINARY_LAB_HOST_OPERATION_FAILED (EVIDENCE_UNIVERSE_SNAPSHOT_READABLE). */
        [self noteAuthorityReadFailureAtPath:[self currentEvidenceStatePath] what:@"current evidence-state snapshot is unreadable"];
        return nil;
    }

    NSMutableArray *identifiers=[NSMutableArray array];
    NSArray *files=[self evidenceFiles];
    NSDictionary *marks=[self authorityMarks]; NSMutableDictionary *rolled=[NSMutableDictionary dictionary];
    if (marks!=nil) [self checkAuthorityStore:@"Evidence" files:files marks:marks rollForward:rolled];
    if (marks==nil || _authorityReadFailure!=nil || [rolled count]>0U) {
        [self noteAuthorityReadFailureAtPath:[self evidenceRoot] what:@"evidence inventory is unavailable or uncommitted"];
        [currentEvidenceState release]; return nil;
    }
    NSEnumerator *fileEnumerator=[files objectEnumerator];
    NSString *file=nil;
    while ((file=[fileEnumerator nextObject])!=nil) {
        if (![file isKindOfClass:[NSString class]] || ![file hasSuffix:@".plist"]) continue;
        NSAutoreleasePool *recordPool=[[NSAutoreleasePool alloc] init];
        NSString *identifier=[file stringByDeletingPathExtension];
        NSDictionary *state=[currentEvidenceState objectForKey:identifier];
        NSString *status=([[state objectForKey:@"status"] isKindOfClass:[NSString class]]
            ? [state objectForKey:@"status"] : @"");
        if (![status isEqualToString:@"VALID"]) {
            [recordPool drain];
            continue;
        }
        NSDictionary *record=[self validatedAuthoritySummaryForIdentifier:identifier];
        if (![record isKindOfClass:[NSDictionary class]]) {
            /* E-03 (CD-17): a record the current-state snapshot projects VALID that no longer validates is damage, never "not of
             * this kind".  Latch and return nil, as for the unreadable snapshot above; every caller refuses. */
            [self noteAuthorityReadFailureAtPath:[[self evidenceRoot] stringByAppendingPathComponent:file]
                                            what:@"evidence record projected VALID does not validate"];
            [recordPool drain];
            [currentEvidenceState release];
            return nil;
        }
        NSString *kind=([[record objectForKey:@"kind"] isKindOfClass:[NSString class]]
            ? [[record objectForKey:@"kind"] uppercaseString] : @"");
        if ([wanted containsObject:kind]) [identifiers addObject:identifier];
        [recordPool drain];
    }
    /* Evidence has a durable authorityStoreOrdinal minted under the ledger
     * high-water mark. Older stores without this field retain createdAt as the
     * documented tie/fallback basis; ID spelling is only a stable tie-break. */
    NSDictionary *orderContext=[NSDictionary dictionaryWithObjectsAndKeys:
        currentEvidenceState, @"entries", nil];
    NSArray *chronological=[identifiers sortedArrayUsingFunction:PCEEvidenceChronologicalCompare
        context:orderContext];
    [currentEvidenceState release];
    return chronological;
}

/* RC579.5 diagnostics: time and count this ledger operation (nested calls are counted in each level); behaviour unchanged. */
/* Recovery must not recreate an invalidated prior result. Inspect the same
 * validated immutable evidence records irrespective of their current status. */
- (int)historicalUserTestEvidenceForRequest:(NSString *)requestIdentifier
{
    if (![requestIdentifier isKindOfClass:[NSString class]] || [requestIdentifier length]==0U || ![self ensureAuthorityReady]) return -1;
    NSArray *files=[self evidenceFiles];
    if ([self authorityReadFailure]!=nil) return -1;
    for (NSString *file in files) {
        if (![file isKindOfClass:[NSString class]] || ![file hasSuffix:@".plist"]) continue;
        NSDictionary *record=[self evidenceForIdentifier:[file stringByDeletingPathExtension]];
        if (![record isKindOfClass:[NSDictionary class]]) return -1;
        if ([[record objectForKey:@"kind"] isEqual:@"USER_TEST"] && [[[record objectForKey:@"details"] objectForKey:@"requestIdentifier"] isEqual:requestIdentifier]) return 1;
    }
    return ([self authorityReadFailure]==nil ? 0 : -1);
}

- (int)historicalTargetAbsenceReceiptForKey:(NSString *)key identifier:(NSString **)identifier
{
    if(identifier)*identifier=nil;
    if (![key isKindOfClass:[NSString class]] || [key length]==0U || ![self ensureAuthorityReady]) return -1;
    NSArray *files=[self evidenceFiles]; if(files==nil || [self authorityReadFailure]!=nil) return -1;
    NSString *match=nil;
    for (NSString *file in files) {
        if (![file isKindOfClass:[NSString class]] || ![file hasSuffix:@".plist"]) continue;
        NSString *eid=[file stringByDeletingPathExtension]; NSDictionary *record=[self evidenceForIdentifier:eid];
        if (![record isKindOfClass:[NSDictionary class]] || [self authorityReadFailure]!=nil) return -1;
        if ([[record objectForKey:@"kind"] isEqual:@"TARGET_PATH_OBSERVATION"]) {
            id details=[record objectForKey:@"details"], receipt=([details isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"receiptKey"] : nil);
            if (![receipt isKindOfClass:[NSString class]] || [receipt length]==0U) return -1;
            if ([receipt isEqual:key]) { if(match!=nil) return -1; match=eid; }
        }
    }
    if ([self authorityReadFailure]!=nil) return -1;
    if (identifier!=NULL && match!=nil) *identifier=[[match copy] autorelease];
    return (match!=nil ? 1 : 0);
}

- (NSArray *)evidenceIdentifiersForKinds:(NSArray *)kinds
{
    NSTimeInterval hpStarted=[NSDate timeIntervalSinceReferenceDate];
    NSArray *hpResult=[self hpUntimedEvidenceIdentifiersForKinds:kinds];
    PCHostPerfAdd(PC_HP_L_KINDS, [NSDate timeIntervalSinceReferenceDate]-hpStarted, 0ULL);
    return hpResult;
}

+ (NSDictionary *)loaderDiagnosticAttributionWarningForToolResult:(NSDictionary *)envelope
{
    if (![envelope isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *result=([[envelope objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [envelope objectForKey:@"result"] : nil);
    if (![[result objectForKey:@"privateKPIAuthorizationDecision"] isEqual:@"REJECTED_PRIVATE_KPI_POLICY"]) return nil;
    id completed=[result objectForKey:@"exactKernelNoLoadDiagnosticCompleted"], observed=[result objectForKey:@"exactKernelNoLoadPrivateKPIRejectionObserved"];
    NSString *attribution=[result objectForKey:@"loaderDiagnosticAttribution"];
    BOOL current=([[result objectForKey:@"privateKPIAuthorizationAuthority"] isEqual:@"LOCAL_EXACT_KERNEL_NO_LOAD_DIAGNOSTIC"] &&
        [completed isKindOfClass:[NSNumber class]] && [completed boolValue] && [observed isKindOfClass:[NSNumber class]] && [observed boolValue] &&
        ([attribution isEqual:@"NOT_PROVIDED"] || [attribution isEqual:@"SUBJECT_AND_ATTEMPT_UNVERIFIED"]));
    if (current) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:@"LEGACY_LOADER_DIAGNOSTIC_ATTRIBUTION_UNVERIFIED",@"code",
        @"This earlier loader result reported a rejection without the current source-specific witness. The retained output is historical; the diagnostic's subject and attempt are not established by that result. Review the underlying observations before relying on the rejection.",@"detail",nil];
}

- (NSDictionary *)loaderDiagnosticAttributionWarningForEvidenceRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"kind"] isEqual:@"TOOL_RESULT"]) return nil;
    NSDictionary *details=([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"details"] : nil);
    if (![[details objectForKey:@"toolName"] isEqual:@"binary_lab_analyze_kext_loader_decision"]) return nil;
    return [PCEpistemicLedger loaderDiagnosticAttributionWarningForToolResult:[details objectForKey:@"result"]];
}

+ (NSDictionary *)derivativeScopeAdvisoryForQualificationDetails:(NSDictionary *)details
{
    if (![details isKindOfClass:[NSDictionary class]]) return nil;
    id derivativeFlag=[details objectForKey:@"derivative_only_authority"];
    BOOL derivative=(([derivativeFlag isKindOfClass:[NSNumber class]] && [derivativeFlag boolValue]) || [[details objectForKey:@"negative_authority_scope"] isEqual:@"DERIVATIVE_DIRECTORY_ONLY"]);
    NSString *oldNote=@"Derivative-directory absence authority is valid only together with the retained complete direct inventory of the declared upstream disk image; it does not permit an extracted subset to stand in for source-media coverage.";
    if (!derivative || ![[details objectForKey:@"source_media_scope_note"] isEqual:oldNote]) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:@"LEGACY_DERIVATIVE_SCOPE_NOTE_CONTRADICTS_QUALIFICATION",@"code",
        @"The historical scope note incorrectly says that derivative-directory authority requires an image inventory. This qualification is limited to the derivative directory and does not establish source-image coverage. The retained record has not been changed.",@"detail",nil];
}

- (NSDictionary *)derivativeScopeAdvisoryForEvidenceRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"kind"] isEqual:@"NEGATIVE_CLAIM_QUALIFICATION"]) return nil;
    return [PCEpistemicLedger derivativeScopeAdvisoryForQualificationDetails:[record objectForKey:@"details"]];
}

- (NSArray *)derivativeScopeAdvisoriesForBasisRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSMutableArray *queue=[NSMutableArray arrayWithObject:record], *warnings=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set]; NSUInteger cursor=0U;
    while (cursor<[queue count]) {
        NSDictionary *current=[queue objectAtIndex:cursor++];
        if (![[current objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) continue;
        NSDictionary *details=([[current objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [current objectForKey:@"details"] : nil);
        id refs=[details objectForKey:@"concrete_evidence_refs"];
        if (refs==nil) continue;
        if (![refs isKindOfClass:[NSArray class]]) return nil;
        for (id ref in refs) {
            if (![ref isKindOfClass:[NSString class]] || !PCESafeIdentifier(ref)) return nil;
            if ([seen containsObject:ref]) continue;
            [seen addObject:ref]; NSDictionary *premise=[self evidenceForIdentifier:ref];
            if (![premise isKindOfClass:[NSDictionary class]]) return nil;
            NSDictionary *advisory=[self derivativeScopeAdvisoryForEvidenceRecord:premise];
            if (advisory!=nil) { NSMutableDictionary *w=[NSMutableDictionary dictionaryWithDictionary:advisory]; [w setObject:ref forKey:@"evidence_id"]; [warnings addObject:w]; }
            if ([[premise objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) [queue addObject:premise];
        }
    }
    return warnings;
}

- (NSArray *)loaderDiagnosticAttributionWarningsForBasisRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSMutableArray *queue=[NSMutableArray arrayWithObject:record], *warnings=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set];
    NSUInteger cursor=0U;
    while (cursor<[queue count]) {
        NSDictionary *current=[queue objectAtIndex:cursor++];
        if (![[current objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) continue;
        NSDictionary *details=([[current objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [current objectForKey:@"details"] : nil);
        id refs=[details objectForKey:@"concrete_evidence_refs"];
        if (refs==nil) continue;
        if (![refs isKindOfClass:[NSArray class]]) return nil;
        for (id ref in refs) {
            if (![ref isKindOfClass:[NSString class]] || !PCESafeIdentifier(ref)) return nil;
            if ([seen containsObject:ref]) continue;
            [seen addObject:ref];
            NSDictionary *premise=[self evidenceForIdentifier:ref];
            if (![premise isKindOfClass:[NSDictionary class]]) return nil;
            NSDictionary *warning=[self loaderDiagnosticAttributionWarningForEvidenceRecord:premise];
            if (warning!=nil) { NSMutableDictionary *w=[NSMutableDictionary dictionaryWithDictionary:warning]; [w setObject:ref forKey:@"evidence_id"]; [warnings addObject:w]; }
            if ([[premise objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) [queue addObject:premise];
        }
    }
    return warnings;
}

- (NSDictionary *)ledgerItemForIdentifier:(NSString *)identifier
{
    NSDictionary *stateItem = [self stateItemForIdentifier:identifier];
    if (stateItem != nil) {
        NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:stateItem];
        NSDictionary *current = [self currentEntryForStateItemIdentifier:identifier];
        if (_authorityReadFailure != nil) return [self authorityReadFaultWithRecords:nil];
        if (current != nil) [payload setObject:current forKey:@"currentState"];
        NSMutableArray *history = [NSMutableArray array];
        NSEnumerator *te = [[self transitionFiles] objectEnumerator]; NSString *file = nil;
        while ((file = [te nextObject]) != nil) {
            NSDictionary *tr = [self authorityRecordNamed:file inRoot:[self transitionsRoot]];
            if ([[tr objectForKey:@"stateItemIdentifier"] isEqualToString:identifier]) [history addObject:tr];
        }
        [payload setObject:history forKey:@"transitionHistory"];
        return PCEOKResult(@"read_ledger_item", payload);
    }
    NSDictionary *evidence = [self evidenceForIdentifier:identifier];
    if (evidence != nil) {
        NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:evidence];
        [payload removeObjectForKey:@"derivativeScopeAdvisory"];
        [payload removeObjectForKey:@"derivativeScopeAdvisories"];
        [payload removeObjectForKey:@"derivativeScopeAdvisoriesState"];
        NSDictionary *scopeAdvisory=[self derivativeScopeAdvisoryForEvidenceRecord:evidence];
        if (scopeAdvisory!=nil) [payload setObject:scopeAdvisory forKey:@"derivativeScopeAdvisory"];
        [payload removeObjectForKey:@"loaderDiagnosticAttributionWarning"];
        [payload removeObjectForKey:@"loaderDiagnosticAttributionWarnings"];
        [payload removeObjectForKey:@"loaderDiagnosticAttributionWarningsState"];
        NSDictionary *diagnosticWarning=[self loaderDiagnosticAttributionWarningForEvidenceRecord:evidence];
        if (diagnosticWarning!=nil) [payload setObject:diagnosticWarning forKey:@"loaderDiagnosticAttributionWarning"];
        if ([[evidence objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) {
            NSArray *scopeWarnings=[self derivativeScopeAdvisoriesForBasisRecord:evidence];
            if (scopeWarnings==nil) [payload setObject:@"UNAVAILABLE" forKey:@"derivativeScopeAdvisoriesState"];
            else if ([scopeWarnings count]>0U) [payload setObject:scopeWarnings forKey:@"derivativeScopeAdvisories"];
            NSArray *premiseWarnings=[self loaderDiagnosticAttributionWarningsForBasisRecord:evidence];
            if (premiseWarnings==nil) [payload setObject:@"UNAVAILABLE" forKey:@"loaderDiagnosticAttributionWarningsState"];
            else if ([premiseWarnings count]>0U) [payload setObject:premiseWarnings forKey:@"loaderDiagnosticAttributionWarnings"];
        }
        NSDictionary *currentEvidenceSnapshot=[self copyCurrentEvidenceStateSnapshotForRead];
        NSDictionary *currentEvidence=[currentEvidenceSnapshot objectForKey:identifier];
        if (currentEvidence != nil) [payload setObject:currentEvidence forKey:@"currentEvidenceState"];
        [currentEvidenceSnapshot release];
        NSMutableArray *history = [NSMutableArray array];
        NSEnumerator *te = [[self evidenceTransitionFiles] objectEnumerator]; NSString *file = nil;
        while ((file = [te nextObject]) != nil) {
            NSDictionary *tr = [self authorityRecordNamed:file inRoot:[self evidenceTransitionsRoot]];
            if ([[tr objectForKey:@"evidenceIdentifier"] isEqualToString:identifier]) [history addObject:tr];
        }
        [payload setObject:history forKey:@"validityTransitionHistory"];
        return PCEOKResult(@"read_ledger_item", payload);
    }
    return [self authorityReadRule:PCEModelRefusal(@"LEDGER_ITEM_NOT_FOUND", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC,
        @"No state or evidence item exists with that identifier.")];
}

- (NSDictionary *)transitionStateItem:(NSString *)stateItemIdentifier
                             toStatus:(NSString *)status
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences
                              creator:(NSString *)creator
                  successorIdentifier:(NSString *)successorIdentifier
                                error:(NSString **)errorMessage
{
    NSArray *recoveredByAuthority=nil;
    NSDictionary *bodyResult=nil;
    BOOL recoveryUncertain=NO;
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    if (![self ensureAuthorityReady]) {
        bodyResult=PCEHostFaultWithMutation(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"LEDGER_AUTHORITY_RECONSTRUCTION_SUCCEEDS",
            PCEFacts(@"ENSURE_AUTHORITY_READY", @"ledger_root", _storageRoot),
            (_authorityRecoveryUncertain ? PC_MUT_UNKNOWN : ([_authorityRecoveryRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE)),
            ((!_authorityRecoveryUncertain && [_authorityRecoveryRecords count] > 0U) ? [NSArray arrayWithArray:_authorityRecoveryRecords] : nil),
            @"Epistemic authority could not be reconstructed from append-only history; mutation is refused.");   /* G5C16 S5/S6: the failed authority step may have made owner recovery writes */
        return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
    }
    recoveredByAuthority=[NSArray arrayWithArray:_authorityRecoveryRecords];
    recoveryUncertain=_authorityRecoveryUncertain;
    bodyResult=[self transitionStateItemAfterAuthority:stateItemIdentifier toStatus:status reason:reason evidenceReferences:evidenceReferences creator:creator successorIdentifier:successorIdentifier error:errorMessage];
    if ([recoveredByAuthority count] != 0U || recoveryUncertain) bodyResult=PCELedgerResultWithMutationAfterRecovery(bodyResult,recoveredByAuthority,recoveryUncertain);
    return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}

/* G5C16 S5/S6: the body of the mutator above, run only after -ensureAuthorityReady succeeded (the validation and the writes
 * keep their original order; the authority step stays first because every lookup below depends on a rebuilt authority). */
- (NSDictionary *)transitionStateItemAfterAuthority:(NSString *)stateItemIdentifier
                             toStatus:(NSString *)status
                               reason:(NSString *)reason
                   evidenceReferences:(NSArray *)evidenceReferences
                              creator:(NSString *)creator
                  successorIdentifier:(NSString *)successorIdentifier
                                error:(NSString **)errorMessage
{
    NSDictionary *item = [self stateItemForIdentifier:stateItemIdentifier];
    if (item == nil) {
        NSDictionary *integrity=[self stateItemIntegrityFaultForIdentifier:stateItemIdentifier invariant:@"STATE_ITEM_RECORD_VALID"];
        if (integrity != nil) return integrity;
        return [self authorityReadRule:PCEModelRefusal(@"STATE_ITEM_NOT_FOUND", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC,
            @"The requested state item does not exist.")];
    }
    if (![self isValidStatus:status])
        return [self authorityReadRule:PCEModelRefusal(@"INVALID_EPISTEMIC_STATUS", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"The requested epistemic status is not recognised.")];
    NSDictionary *current = [self currentEntryForStateItemIdentifier:stateItemIdentifier];
    if (_authorityReadFailure != nil) return [self authorityReadFaultWithRecords:nil];
    NSString *fromStatus = [current objectForKey:@"status"];
    if (![fromStatus isKindOfClass:[NSString class]] || [fromStatus length] == 0)
        /* provenance O-8: the item exists, so a missing derived current status is a host invariant, never model input */
        return PCEHostFault(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"STATE_ITEM_HAS_CURRENT_STATE",
            PCEFacts(@"TRANSITION_STATE_ITEM", @"state_item_id", stateItemIdentifier), @"The state item has no derived current status.");
    /* RC585 Rev5 A1 (R1 family 4): a transition to the status the item already has is idempotent: nothing is written and the
     * call succeeds with unchanged=YES (the former "must change status" refusal is retired). */
    /* Audit LEDGER-W2-01 (projector) and component audit C01-01 (the model's own transition_state, owner-approved 15 Dec): a
     * same-status call is idempotent only when it changes nothing.  Changed evidence references or successor are recorded, and so
     * is a changed reason from the model (the projector's revisions keep their reference/successor rule).  REOPENED stays idempotent
     * on itself for the model's own calls, as before: a REOPENED step is admissible only from a rejection (PCEReopenedStepAdmissible,
     * live and on replay).  The hypothesis projector is excluded so that a projection it cannot complete still reports its failure. */
    if ([fromStatus isEqualToString:status] && [status isEqualToString:PCEStatusReopened] && !_recordSameStatusProjection)
        return PCEOKResult(@"transition_state", [NSDictionary dictionaryWithObjectsAndKeys:stateItemIdentifier, @"stateItemIdentifier",
            status, @"status", [NSNumber numberWithBool:YES], @"unchanged", nil]);
    if ([fromStatus isEqualToString:status] &&
        [[NSSet setWithArray:[self normalisedEvidenceReferences:[current objectForKey:@"evidenceReferences"]]] isEqualToSet:[NSSet setWithArray:[self normalisedEvidenceReferences:evidenceReferences]]] &&
        [([current objectForKey:@"successorStateItemIdentifier"] ?: @"") isEqual:(successorIdentifier ?: @"")] &&
        (_recordSameStatusProjection || ![reason isKindOfClass:[NSString class]] || [reason length] == 0 ||
         [reason isEqual:[self currentTransitionReasonForStateItemIdentifier:stateItemIdentifier]]))
        return PCEOKResult(@"transition_state", [NSDictionary dictionaryWithObjectsAndKeys:stateItemIdentifier, @"stateItemIdentifier",
            status, @"status", [NSNumber numberWithBool:YES], @"unchanged", nil]);

    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    if ([refs count] > 0U && ![self evidenceReferencesExist:refs])   /* amend-provenance §5.2/§5.5: presence, then latch, then model */
        return [self unresolvedEvidenceRefusal:[self firstUnresolvedEvidenceReference:refs]
            modelRefusal:PCEModelRefusal(PCEErrorEvidenceReferenceNotFound, PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"A proposed transition referenced evidence that Pantheon Code cannot resolve in the immutable evidence store.")];
    /* RC585 Rev5 A1 (R1 family 4): moving a DISPROVED or SUPERSEDED claim to another status no longer requires the model to file the
     * REOPENED step first: the host appends that REOPENED transition itself, with her reason, just before the requested one.  The
     * reopening rules themselves stay (A2: the rejection must be reviewed against its own retained evidence, below). */
    BOOL hostReopens=(([fromStatus isEqualToString:PCEStatusDisproved] || [fromStatus isEqualToString:PCEStatusSuperseded]) &&
        ![status isEqualToString:PCEStatusReopened]);
    if ([status isEqualToString:PCEStatusReopened] &&
        (!([fromStatus isEqualToString:PCEStatusDisproved] || [fromStatus isEqualToString:PCEStatusSuperseded]) ||
         ![reason isKindOfClass:[NSString class]] || [reason length] == 0))
        return [self authorityReadRule:PCEModelRefusal(PCEErrorReopenRequiresPriorRejection, PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION,
            @"REOPENED requires a prior rejection/supersession and explicit reconsideration rationale.")];
    NSArray *requestedRefs = nil;   /* E-02: the references the requested step cites (set with the REOPENED carry below) */
    if ([status isEqualToString:PCEStatusReopened] || hostReopens) {
        /* A3 R3 (bookkeeping): the host holds the evidence the DISPROVED/SUPERSEDED state cited, so it carries those refs into the
         * reopened entry's provenance itself (the prior state stays in the append-only history); the model is never asked to
         * re-cite them.  (Was the retired "reopen requires prior evidence" refusal.) */
        NSArray *priorRefs = [self normalisedEvidenceReferences:[current objectForKey:@"evidenceReferences"]];
        /* E-01/E-02: PCEPlanReopenReferences applies the replay's own REOPENED rule (PCEReopenedStepAdmissible) before any write. */
        NSArray *reopenRefs = nil, *targetRefs = nil;
        if (!PCEPlanReopenReferences(fromStatus, priorRefs, refs, status, &reopenRefs, &targetRefs))
            return [self authorityReadRule:PCEModelRefusal(PCEErrorReopenRequiresPriorRejection, PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION,
                @"REOPENED requires a prior rejection/supersession and explicit reconsideration rationale.")];
        refs = reopenRefs;
        requestedRefs = targetRefs;
    }
    if ([status isEqualToString:PCEStatusSuperseded] &&
        (![successorIdentifier isKindOfClass:[NSString class]] || [successorIdentifier length] == 0 ||
         [successorIdentifier isEqualToString:stateItemIdentifier] || [self stateItemForIdentifier:successorIdentifier] == nil ||
         [self currentEntryForStateItemIdentifier:successorIdentifier] == nil))
    {
        /* provenance B-14 / amend-provenance §5.5: a successor whose record is present but does not reconstruct is HOST */
        NSDictionary *integrity=(([successorIdentifier isKindOfClass:[NSString class]] && [successorIdentifier length] > 0 &&
                                  ![successorIdentifier isEqualToString:stateItemIdentifier])
            ? [self stateItemIntegrityFaultForIdentifier:successorIdentifier invariant:@"STATE_ITEM_RECORD_VALID"] : nil);
        if (integrity != nil) return integrity;
        return [self authorityReadRule:PCEModelRefusal(PCEErrorSupersededRequiresSuccessor, PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION,
            @"SUPERSEDED requires an existing different successor state item identifier.")];
    }
    if (![reason isKindOfClass:[NSString class]] || [reason length] == 0)
        return [self authorityReadRule:PCEModelRefusal(@"TRANSITION_REASON_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"Every state transition requires an explicit reason.")];

    NSString *hostReopenTransition=nil;
    if (hostReopens) {
        NSDictionary *reopened=[self writeTransitionForStateItem:stateItemIdentifier fromStatus:fromStatus toStatus:PCEStatusReopened
            reason:[NSString stringWithFormat:@"Reopened by Pantheon for the requested %@ transition: %@",status,reason]
            evidenceReferences:refs creator:creator successorIdentifier:nil deferProjection:YES error:errorMessage];
        if (![[reopened objectForKey:@"ok"] boolValue]) {
            if (PCRefusalMutationOf(reopened)!=PC_MUT_NONE) { [self noteIncompleteAuthorityAtPath:[self transitionsRoot] what:@"incomplete requested transition requires settlement"]; }
            return reopened;
        }
        hostReopenTransition=[[reopened objectForKey:@"result"] objectForKey:@"transitionIdentifier"];
        fromStatus=PCEStatusReopened;
    }
    /* E-02: the VERIFIED eligibility check above ran on the caller's own references; the prior rejection's carried references
     * belong to the REOPENED step only (they may be ineligible for verification, and replay requires every VERIFIED reference to
     * be eligible), so a VERIFIED step cites exactly what was checked. */
    NSDictionary *result = [self writeTransitionForStateItem:stateItemIdentifier fromStatus:fromStatus toStatus:status
        reason:reason evidenceReferences:(requestedRefs!=nil ? requestedRefs : refs)
        creator:creator successorIdentifier:successorIdentifier deferProjection:NO error:errorMessage];
    BOOL cacheRecovered=NO;
    if (![status isEqual:PCEStatusReopened] && ![[result objectForKey:@"ok"] boolValue]) {
        NSDictionary *proved=[self recoverCompletedTransitionAfterCacheFailure:result state:stateItemIdentifier from:fromStatus to:status
            reason:reason references:(requestedRefs!=nil ? requestedRefs : refs) creator:creator successor:successorIdentifier prior:hostReopenTransition expectedItem:nil];
        if (proved!=nil) { result=PCEOKResult(@"transition_state",proved); cacheRecovered=YES; }
    }
    if (hostReopens && ![[result objectForKey:@"ok"] boolValue]) {
        [self noteIncompleteAuthorityAtPath:[self transitionsRoot] what:@"incomplete requested transition requires settlement"];
        return PCRefusalAddingKnownEffects(result, ([hostReopenTransition isKindOfClass:[NSString class]] ? [NSArray arrayWithObject:hostReopenTransition] : [NSArray array]), NO);
    }
    if (![[result objectForKey:@"ok"] boolValue] && PCRefusalMutationOf(result)!=PC_MUT_NONE) {
        [self noteIncompleteAuthorityAtPath:[self transitionsRoot] what:@"requested transition requires settlement"];
    }
    if (hostReopens && [[result objectForKey:@"ok"] boolValue] && [hostReopenTransition isKindOfClass:[NSString class]]) {
        NSMutableDictionary *withReopen=[NSMutableDictionary dictionaryWithDictionary:result];
        NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:([[result objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"result"] : [NSDictionary dictionary])];
        [payload setObject:hostReopenTransition forKey:@"hostAppendedReopenTransitionIdentifier"];
        [withReopen setObject:payload forKey:@"result"];
        result=withReopen;
    }
    if ([[result objectForKey:@"ok"] boolValue]) {
        [self recomputeWarningsForStateItem:stateItemIdentifier];
        /* Audit LEDGER-W2-03: descendants were refreshed before this item's new evidence was assessed; refresh them again. */
        if (_authorityHealthy) [self refreshDependentWarningsFromStateItem:stateItemIdentifier visited:[NSMutableSet set]];
        if (!_authorityHealthy) {
            [self noteIncompleteAuthorityAtPath:[self currentStatePath] what:@"warning reconciliation requires settlement"];
            NSMutableArray *committed=[NSMutableArray array];
            if ([hostReopenTransition isKindOfClass:[NSString class]]) [committed addObject:hostReopenTransition];
            if ([[[result objectForKey:@"result"] objectForKey:@"transitionIdentifier"] isKindOfClass:[NSString class]])
                [committed addObject:[[result objectForKey:@"result"] objectForKey:@"transitionIdentifier"]];
            return PCEAuthorityCommittedFailure(@"DEPENDENT_RECONCILIATION_FAILED", @"DEPENDENT_RECONCILIATION_SUCCEEDS",
                committed,
                PCEFacts(@"TRANSITION_STATE_DEPENDENTS", @"state_item_id", stateItemIdentifier),
                @"The state transition committed, but derived warning reconciliation did not complete durably.");   /* G5C16 PD-3(a) */
        }
    }
    if (cacheRecovered && [[result objectForKey:@"ok"] boolValue]) {
        NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:[result objectForKey:@"result"]];
        [payload setObject:[NSArray arrayWithObject:@"The committed transition was verified and its disposable projections rebuilt."] forKey:@"advisories"];
        return PCEOKResult(@"transition_state",payload);
    }
    return result;
}

- (NSArray *)stateItemFiles
{
    NSArray *files = PCERecordDirectoryListing([self stateItemsRoot]);
    if (files == nil) {   /* IR1 D-04: present but unreadable is never "empty" */
        [self noteAuthorityReadFailureAtPath:[self stateItemsRoot] what:@"record directory is present but unreadable"];
        return [NSArray array];
    }
    return files;
}
- (NSArray *)evidenceFiles
{
    NSArray *files = PCERecordDirectoryListing([self evidenceRoot]);
    if (files == nil) {   /* IR1 D-04: present but unreadable is never "empty" */
        [self noteAuthorityReadFailureAtPath:[self evidenceRoot] what:@"record directory is present but unreadable"];
        return [NSArray array];
    }
    return files;
}
- (NSArray *)transitionFiles
{
    NSArray *files = PCERecordDirectoryListing([self transitionsRoot]);
    if (files == nil) {   /* IR1 D-04: present but unreadable is never "empty" */
        [self noteAuthorityReadFailureAtPath:[self transitionsRoot] what:@"record directory is present but unreadable"];
        return [NSArray array];
    }
    return files;
}
- (NSArray *)evidenceTransitionFiles
{
    NSArray *files = PCERecordDirectoryListing([self evidenceTransitionsRoot]);
    if (files == nil) {   /* IR1 D-04: present but unreadable is never "empty" */
        [self noteAuthorityReadFailureAtPath:[self evidenceTransitionsRoot] what:@"record directory is present but unreadable"];
        return [NSArray array];
    }
    return files;
}

/* IR1 D-04: read one listed authority record.  A visible .plist that cannot be read or parsed latches the read failure
 * (it is never skipped as if absent); a non-record name returns nil without latching. */
- (NSDictionary *)authorityRecordNamed:(NSString *)file inRoot:(NSString *)root
{
    NSDictionary *record;
    if (!PCEIsAuthorityRecordName(file)) return nil;
    record = PCEReadBoundDictionaryPropertyList([root stringByAppendingPathComponent:file]);
    if (record == nil)
        [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:file] what:@"authority record is present but unreadable or malformed"];
    return record;
}

- (void)noteAuthorityReadFailureAtPath:(NSString *)path what:(NSString *)what
{
    /* G5C12 N-1: any authority-read failure discards every retained proof; the next replay proves every record again.
     * Discard scope and projection proof caches too; matching file identity cannot prove a failed authority read. */
    @synchronized(self) {
        [_immutableEvidenceProofs removeAllObjects];
        [self clearAuthorityReadScopeMemo];
        [self invalidateCurrentEvidenceStateReadCache];
        [_currentEvidenceStateProvenIdentity release];
        _currentEvidenceStateProvenIdentity=nil;
        [_scientificCorrectionPending release]; _scientificCorrectionPending=nil;
        if (_authorityReadFailure == nil) {
            PCHostPerfAdd(PC_HP_E_LATCH, 0.0, 0ULL);
            _authorityReadFailure = [[NSString alloc] initWithFormat:@"Epistemic Ledger %@: %@", what, (path != nil ? path : @"")];
            [_authorityReadFailurePath release];
            _authorityReadFailurePath = [(path != nil ? path : @"") copy];
            _authorityHealthy = NO;
        }
    }
}

- (void)noteIncompleteAuthorityAtPath:(NSString *)path what:(NSString *)what
{
    @synchronized(self) {
        [self noteAuthorityReadFailureAtPath:path what:what];
        if (![_authorityReadFailure hasPrefix:PCEIncompleteAuthorityPrefix]) {
            NSString *marked=[[PCEIncompleteAuthorityPrefix stringByAppendingString:_authorityReadFailure] retain];
            [_authorityReadFailure release];
            _authorityReadFailure=marked;
        }
    }
}

- (void)resetAuthorityReadFailure
{
    @synchronized(self) {
        if ([self hasIncompleteScientificMutation]) return;
        [_authorityReadFailure release]; _authorityReadFailure=nil;
        [_authorityReadFailurePath release]; _authorityReadFailurePath=nil;
    }
}

/* Private owner-to-owner gate: a retained revision whose projection did not
 * complete cannot be used as scientific authority in this open scope. */
- (void)markIncompleteProjectionForSettlement
{
    [self noteIncompleteAuthorityAtPath:[self currentStatePath] what:@"scientific projection requires settlement"];
}

- (BOOL)hasIncompleteScientificMutation
{
    BOOL incomplete;
    @synchronized(self) { incomplete=[_authorityReadFailure hasPrefix:PCEIncompleteAuthorityPrefix]; }
    return incomplete;
}

- (NSString *)authorityReadFailure
{
    NSString *failure=nil;
    @synchronized(self) {
        failure=([_authorityReadFailure hasPrefix:PCEIncompleteAuthorityPrefix] ? [[_authorityReadFailure substringFromIndex:[PCEIncompleteAuthorityPrefix length]] retain] : [_authorityReadFailure retain]);
    }
    return [failure autorelease];
}

/* Only an actual temporary I/O failure on the exact latched evidence file
 * qualifies. Missing, malformed and non-evidence records remain host faults. */
- (BOOL)authorityReadFailureIsTemporaryEvidenceRead
{
    if ([self hasIncompleteScientificMutation] || _authorityReadFailure==nil || ![_authorityReadFailurePath isKindOfClass:[NSString class]]) return NO;
    NSString *path=_authorityReadFailurePath;
    if (![[path stringByDeletingLastPathComponent] isEqualToString:[self evidenceRoot]] ||
        ![[path pathExtension] isEqualToString:@"plist"]) return NO;
    NSString *identifier=[[path lastPathComponent] stringByDeletingPathExtension];
    return PCESafeIdentifier(identifier) && [self evidenceRecordTemporarilyUnreadableForIdentifier:identifier];
}

- (unsigned int)nextStateTransitionOrdinalForIdentifier:(NSString *)stateItemIdentifier
{
    unsigned int maxOrdinal = 0U;
    unsigned int matchingCount = 0U;
    NSEnumerator *e = [[self transitionFiles] objectEnumerator];
    NSString *filename = nil;
    while ((filename = [e nextObject]) != nil) {
        NSDictionary *transition = [self authorityRecordNamed:filename inRoot:[self transitionsRoot]];
        if (transition==nil) continue;
        NSNumber *ordinal = [transition objectForKey:@"transitionOrdinal"];
        if (!PCEValidTransitionOrdinal(ordinal)) {
            [self noteAuthorityReadFailureAtPath:[[self transitionsRoot] stringByAppendingPathComponent:filename] what:@"state transition ordinal is invalid"];
            return 0U;
        }
        if (![[transition objectForKey:@"stateItemIdentifier"] isEqualToString:stateItemIdentifier]) continue;
        matchingCount++;
        if ([ordinal unsignedIntValue] > maxOrdinal)
            maxOrdinal = [ordinal unsignedIntValue];
    }
    if (matchingCount > maxOrdinal) maxOrdinal = matchingCount;
    if (maxOrdinal==UINT_MAX) {
        [self noteAuthorityReadFailureAtPath:[self transitionsRoot] what:@"state transition ordinal has no representable successor"];
        return 0U;
    }
    return maxOrdinal + 1U;
}

- (unsigned int)nextEvidenceTransitionOrdinalForIdentifier:(NSString *)evidenceIdentifier
{
    unsigned int maxOrdinal = 0U;
    unsigned int matchingCount = 0U;
    NSEnumerator *e = [[self evidenceTransitionFiles] objectEnumerator];
    NSString *filename = nil;
    while ((filename = [e nextObject]) != nil) {
        NSDictionary *transition = [self authorityRecordNamed:filename inRoot:[self evidenceTransitionsRoot]];
        if (![[transition objectForKey:@"evidenceIdentifier"] isEqualToString:evidenceIdentifier]) continue;
        matchingCount++;
        NSNumber *ordinal = [transition objectForKey:@"evidenceTransitionOrdinal"];
        if ([ordinal isKindOfClass:[NSNumber class]] && [ordinal unsignedIntValue] > maxOrdinal)
            maxOrdinal = [ordinal unsignedIntValue];
    }
    if (matchingCount > maxOrdinal) maxOrdinal = matchingCount;
    return maxOrdinal + 1U;
}

- (void)addDerivedWarning:(NSString *)warning toStateItem:(NSString *)stateItemIdentifier
{
    if (_authorityReadFailure != nil) { _authorityHealthy=NO; return; }
    if (![warning isKindOfClass:[NSString class]] || [warning length] == 0) return;
    NSMutableDictionary *current = [self loadCurrentState];
    if (current == nil) { _authorityHealthy=NO; return; }
    NSDictionary *existing = [current objectForKey:stateItemIdentifier];
    if (existing == nil) return;
    NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithDictionary:existing];
    NSMutableArray *warnings = [NSMutableArray arrayWithArray:
        ([[entry objectForKey:@"derivedWarnings"] isKindOfClass:[NSArray class]] ? [entry objectForKey:@"derivedWarnings"] : [NSArray array])];
    if (![warnings containsObject:warning]) [warnings addObject:warning];
    [entry setObject:warnings forKey:@"derivedWarnings"];
    [entry setObject:[NSDate date] forKey:@"warningUpdatedAt"];
    [current setObject:entry forKey:stateItemIdentifier];
    if (![self writeCurrentState:current]) _authorityHealthy=NO;
}

- (void)removeDerivedWarning:(NSString *)warning fromStateItem:(NSString *)stateItemIdentifier
{
    if (_authorityReadFailure != nil) { _authorityHealthy=NO; return; }
    NSMutableDictionary *current = [self loadCurrentState];
    if (current == nil) { _authorityHealthy=NO; return; }
    NSDictionary *existing = [current objectForKey:stateItemIdentifier];
    if (existing == nil) return;
    NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithDictionary:existing];
    NSMutableArray *warnings = [NSMutableArray arrayWithArray:
        ([[entry objectForKey:@"derivedWarnings"] isKindOfClass:[NSArray class]] ? [entry objectForKey:@"derivedWarnings"] : [NSArray array])];
    [warnings removeObject:warning];
    [entry setObject:warnings forKey:@"derivedWarnings"];
    [current setObject:entry forKey:stateItemIdentifier];
    if (![self writeCurrentState:current]) _authorityHealthy=NO;
}

- (NSArray *)dependentStateItemIdentifiersFor:(NSString *)stateItemIdentifier
{
    NSMutableArray *dependents = [NSMutableArray array];
    NSEnumerator *e = [[self stateItemFiles] objectEnumerator]; NSString *filename = nil;
    while ((filename = [e nextObject]) != nil) {
        if (![[filename pathExtension] isEqualToString:@"plist"]) continue;
        NSString *identifier=[filename stringByDeletingPathExtension];
        if (PCEIsAuthorityRecordName(filename) &&   /* IR1 D-04: unreadable, not merely invalid */
            PCEReadBoundDictionaryPropertyList([[self stateItemsRoot] stringByAppendingPathComponent:filename])==nil)
            [self noteAuthorityReadFailureAtPath:[[self stateItemsRoot] stringByAppendingPathComponent:filename] what:@"state record is present but unreadable or malformed"];
        NSDictionary *item=[self validatedStateItemRecordForIdentifier:identifier];
        if (item==nil) {   /* G5C9 CD-17: an invalid item is never silently left out of the dependents */
            if (PCEIsAuthorityRecordName(filename))
                [self noteAuthorityReadFailureAtPath:[[self stateItemsRoot] stringByAppendingPathComponent:filename]
                                                what:@"state record is present but fails validation"];
            continue;
        }
        NSArray *dependencies=[item objectForKey:@"dependencyStateItemIdentifiers"];
        if ([dependencies containsObject:stateItemIdentifier])
            [dependents addObject:identifier];
    }
    return dependents;
}

- (void)propagateDependencyWarning:(NSString *)warning
                    fromStateItem:(NSString *)stateItemIdentifier
                          visited:(NSMutableSet *)visited
                          creator:(NSString *)creator
{
    if ([visited containsObject:stateItemIdentifier]) return;
    [visited addObject:stateItemIdentifier];
    NSArray *dependents = [self dependentStateItemIdentifiersFor:stateItemIdentifier];
    NSEnumerator *e = [dependents objectEnumerator]; NSString *dependent = nil;
    while ((dependent = [e nextObject]) != nil) {
        [self addDerivedWarning:warning toStateItem:dependent];
        [self propagateDependencyWarning:warning fromStateItem:dependent visited:visited creator:creator];
    }
}

- (void)refreshDependentWarningsFromStateItem:(NSString *)stateItemIdentifier
                                     visited:(NSMutableSet *)visited
{
    /* Audit LEDGER-W2-02/03: every descendant is recomputed, then recomputed again until no warning set changes, so a
     * node reached through several parents never keeps a value read before one of them was updated.  The graph is
     * finite, so this settles within one pass per descendant; the bound only guards against a malformed graph. */
    NSMutableArray *order=[NSMutableArray array], *queue=[NSMutableArray arrayWithObject:stateItemIdentifier];
    NSUInteger pass, limit;
    [visited addObject:stateItemIdentifier];
    while ([queue count]>0U) {
        NSString *next=[[[queue objectAtIndex:0U] retain] autorelease];
        NSEnumerator *e;
        NSString *dependent;
        [queue removeObjectAtIndex:0U];
        e=[[self dependentStateItemIdentifiersFor:next] objectEnumerator];
        while ((dependent=[e nextObject])!=nil) {
            if ([visited containsObject:dependent]) continue;
            [visited addObject:dependent]; [order addObject:dependent]; [queue addObject:dependent];
        }
    }
    limit=[order count]+1U;
    for (pass=0U; pass<limit; pass++) {
        BOOL changed=NO;
        NSEnumerator *e=[order objectEnumerator];
        NSString *dependent;
        while ((dependent=[e nextObject])!=nil) {
            id before=[[[[self currentEntryForStateItemIdentifier:dependent] objectForKey:@"derivedWarnings"] copy] autorelease];
            [self recomputeWarningsForStateItem:dependent];
            if (!_authorityHealthy) return;
            if (![[[self currentEntryForStateItemIdentifier:dependent] objectForKey:@"derivedWarnings"] isEqual:before]) changed=YES;
        }
        if (!changed) break;
    }
}

- (void)recomputeWarningsForStateItem:(NSString *)stateItemIdentifier
{
    NSDictionary *item = [self stateItemForIdentifier:stateItemIdentifier];
    if (item == nil) return;
    NSArray *dependencies = [item objectForKey:@"dependencyStateItemIdentifiers"];
    BOOL stale = NO;
    BOOL contaminatedDependency = NO;
    NSEnumerator *de = [dependencies objectEnumerator]; NSString *dependency = nil;
    while ((dependency = [de nextObject]) != nil) {
        NSDictionary *entry = [self currentEntryForStateItemIdentifier:dependency];
        if (_authorityReadFailure != nil) { _authorityHealthy=NO; return; }
        NSString *status = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"status"] : nil);
        if (![entry isKindOfClass:[NSDictionary class]] || ![self isValidStatus:status] || ![[entry objectForKey:@"derivedWarnings"] isKindOfClass:[NSArray class]]) {
            [self noteAuthorityReadFailureAtPath:[self currentStatePath] what:@"dependency current state is missing or malformed"];
            _authorityHealthy=NO; return;
        }
        NSArray *warnings = [entry objectForKey:@"derivedWarnings"];
        /* G5C7 (D13): a DISPROVED premise is as stale as a SUPERSEDED one. */
        if (PCEIDependencyStatusStale([status UTF8String])) stale = YES;
        if ([warnings containsObject:PCEWarningStaleDependency]) stale = YES;   /* audit LEDGER-W2-02: a retired ancestor stales the whole chain, as replay does */
        if ([warnings containsObject:PCEWarningContaminatedEvidence] || [warnings containsObject:PCEWarningContaminatedDependency])
            contaminatedDependency = YES;
    }
    NSDictionary *entry = [self currentEntryForStateItemIdentifier:stateItemIdentifier];
    if (_authorityReadFailure != nil) { _authorityHealthy=NO; return; }
    if (![entry isKindOfClass:[NSDictionary class]] || ![self isValidStatus:[entry objectForKey:@"status"]] || ![[entry objectForKey:@"evidenceReferences"] isKindOfClass:[NSArray class]]) {
        [self noteAuthorityReadFailureAtPath:[self currentStatePath] what:@"current state item is missing or malformed"];
        _authorityHealthy=NO; return;
    }
    NSArray *refs = [entry objectForKey:@"evidenceReferences"];
    BOOL directContaminated = NO;
    NSEnumerator *re = [refs objectEnumerator]; NSString *ref = nil;
    while ((ref = [re nextObject]) != nil) {
        NSDictionary *assessment=[self derivedAuthorityAssessmentForEvidenceIdentifier:ref premiseBudget:0U];
        if (![assessment isKindOfClass:[NSDictionary class]] || [[assessment objectForKey:@"status"] isEqual:@"PROJECTION_UNAVAILABLE"]) { _authorityHealthy=NO; return; }
        if (![[assessment objectForKey:@"current"] boolValue]) directContaminated = YES;
    }
    if (_authorityReadFailure != nil) { _authorityHealthy=NO; return; }
    if (stale) [self addDerivedWarning:PCEWarningStaleDependency toStateItem:stateItemIdentifier];
    else [self removeDerivedWarning:PCEWarningStaleDependency fromStateItem:stateItemIdentifier];
    if (contaminatedDependency) [self addDerivedWarning:PCEWarningContaminatedDependency toStateItem:stateItemIdentifier];
    else [self removeDerivedWarning:PCEWarningContaminatedDependency fromStateItem:stateItemIdentifier];
    if (directContaminated) [self addDerivedWarning:PCEWarningContaminatedEvidence toStateItem:stateItemIdentifier];
    else [self removeDerivedWarning:PCEWarningContaminatedEvidence fromStateItem:stateItemIdentifier];
}

- (NSDictionary *)invalidateEvidenceIdentifier:(NSString *)evidenceIdentifier
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                                         error:(NSString **)errorMessage
{
    NSArray *recoveredByAuthority=nil;
    NSDictionary *bodyResult=nil;
    BOOL recoveryUncertain=NO;
    NSUInteger recordsBefore=[_declaredScientificCommits count], pathsBefore=[_declaredDerivedPaths count];
    if (![self ensureAuthorityReady]) {
        bodyResult=PCEHostFaultWithMutation(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", @"LEDGER_AUTHORITY_RECONSTRUCTION_SUCCEEDS",
            PCEFacts(@"ENSURE_AUTHORITY_READY", @"ledger_root", _storageRoot),
            (_authorityRecoveryUncertain ? PC_MUT_UNKNOWN : ([_authorityRecoveryRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE)),
            ((!_authorityRecoveryUncertain && [_authorityRecoveryRecords count] > 0U) ? [NSArray arrayWithArray:_authorityRecoveryRecords] : nil),
            @"Epistemic authority could not be reconstructed from append-only history; mutation is refused.");   /* G5C16 S5/S6: the failed authority step may have made owner recovery writes */
        return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
    }
    recoveredByAuthority=[NSArray arrayWithArray:_authorityRecoveryRecords];
    recoveryUncertain=_authorityRecoveryUncertain;
    bodyResult=[self invalidateEvidenceAfterAuthorityIdentifier:evidenceIdentifier reason:reason evidenceReferences:evidenceReferences creator:creator error:errorMessage];
    if ([recoveredByAuthority count] != 0U || recoveryUncertain) bodyResult=PCELedgerResultWithMutationAfterRecovery(bodyResult,recoveredByAuthority,recoveryUncertain);
    return [self result:bodyResult addingCallEffectsSinceRecords:recordsBefore paths:pathsBefore];
}

/* G5C16 S5/S6: the body of the mutator above, run only after -ensureAuthorityReady succeeded (the validation and the writes
 * keep their original order; the authority step stays first because every lookup below depends on a rebuilt authority). */
- (NSDictionary *)invalidateEvidenceAfterAuthorityIdentifier:(NSString *)evidenceIdentifier
                                        reason:(NSString *)reason
                            evidenceReferences:(NSArray *)evidenceReferences
                                       creator:(NSString *)creator
                                         error:(NSString **)errorMessage
{
    NSDictionary *priorCue=[self scientificCorrectionContinuityCue];
    if (priorCue==nil && _scientificCorrectionPending!=nil && _authorityHealthy && _authorityReadFailure==nil &&
        [_currentEvidenceStateProvenIdentity isEqualToDictionary:[self currentEvidenceStateFileIdentity]] &&
        [[_scientificCorrectionPending objectForKey:@"mark"] isEqual:[[self authorityMarks] objectForKey:@"EvidenceTransitions"]] &&
        PCEScopeIdentityEqual([_scientificCorrectionPending objectForKey:@"directory"],PCECorrectionDirectoryIdentity([self evidenceTransitionsRoot])))
        priorCue=[_scientificCorrectionPending objectForKey:@"cue"];
    NSDictionary *evidence = [self evidenceForIdentifier:evidenceIdentifier];
    if (evidence == nil) {
        NSDictionary *integrity=[self evidenceIntegrityFaultForUnresolvedIdentifier:evidenceIdentifier];   /* §5.2 emitter first */
        if (integrity != nil) return integrity;
        return [self authorityReadRule:PCEModelRefusal(@"EVIDENCE_NOT_FOUND", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC,
            @"The requested evidence item does not exist.")];
    }
    if (![reason isKindOfClass:[NSString class]] || [reason length] == 0)
        return [self authorityReadRule:PCEModelRefusal(@"EVIDENCE_INVALIDATION_REASON_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"Evidence invalidation requires an explicit reason.")];
    {
        int validity=[self evidenceValidityForIdentifier:evidenceIdentifier];
        if (validity < 0)   /* an unreadable validity projection is not "already invalidated" (closures O1 row 6) */
            return PCEHostFault(@"VERIFIED_EVIDENCE_INTEGRITY_FAILED", @"EVIDENCE_INTEGRITY",
                [NSDictionary dictionaryWithObjectsAndKeys:evidenceIdentifier, @"evidence_identifier",
                    @"EVIDENCE_STATE_UNAVAILABLE", @"ledger_failure_code", [self currentEvidenceStatePath], @"path", nil],
                @"The current evidence validity projection could not be read.");
        if (validity == 0)
            return [self authorityReadRule:PCEModelRefusal(@"EVIDENCE_ALREADY_INVALIDATED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                @"Evidence is already INVALIDATED.")];
    }

    NSDictionary *preInvalidationState = [self loadCurrentState];
    if (preInvalidationState == nil) return [self authorityReadFaultWithRecords:nil];
    NSString *transitionIdentifier = [self newIdentifierWithPrefix:@"EVTRN"];
    if (transitionIdentifier == nil)
        return PCEHostFault(@"EVIDENCE_TRANSITION_IDENTIFIER_RESERVATION_FAILED", @"EVIDENCE_TRANSITION_IDENTIFIER_RESERVED",
            PCEFacts(@"MINT_EVTRN_IDENTIFIER", @"ledger_root", _storageRoot),
            @"The ledger could not atomically reserve a canonical identifier in its durable namespace.");
    unsigned int evidenceTransitionOrdinal = [self nextEvidenceTransitionOrdinalForIdentifier:evidenceIdentifier];
    if (_authorityReadFailure != nil)   /* IR1 D-04 */
        return [self authorityReadFaultWithRecords:nil];
    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    {
        NSString *failing=nil, *failureCode=nil;
        if (![self evidenceReferencesSupportVerification:refs failingIdentifier:&failing failureCode:&failureCode]) {
            /* amend-provenance §5.2/§5.5 (B-13): presence of an unresolved cited record first, then the integrity class of
             * the selector failure, then the latch (L1), then the model verdict. */
            NSDictionary *integrity=nil;
            if ([failureCode isEqualToString:@"EVIDENCE_RECORD_UNRESOLVED_AFTER_PRECHECK"])
                integrity=[self evidenceIntegrityFaultForUnresolvedIdentifier:failing];
            else
                integrity=[self verificationIntegrityFaultForReferences:refs failureCode:failureCode failingIdentifier:failing];
            if (integrity != nil) return integrity;
            return [self authorityReadRule:PCEModelRefusal(PCEErrorEvidenceInvalidationRequiresEvidence, PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                @"INVALIDATED is a validated evidence-state transition: it requires at least one separate, current, cryptographically valid verification-eligible evidence object.")];
        }
    }
    if ([refs containsObject:evidenceIdentifier])
        return [self authorityReadRule:PCEModelRefusal(PCEErrorEvidenceInvalidationRequiresEvidence, PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"An evidence object cannot serve as the evidence that invalidates itself; supply separate validating evidence.")];

    /* DERIVED_AUTHORITY_CURRENTNESS + SUPPORT_COLLAPSE_JOURNAL.
       Contamination roots are the state items whose evidence transitively
       derives authority from the invalidated object (directly, or through a
       Verification Basis / experiment / negative-claim premise).  The roots and
       their transitive dependents are declared inside the committing
       transition so an interruption before the automatic demotions can be
       completed exactly on replay. */
    NSMutableSet *contaminationRoots = [NSMutableSet set];
    NSMutableDictionary *premiseClosureCache = [NSMutableDictionary dictionary];
    NSEnumerator *rootKeys = [preInvalidationState keyEnumerator]; NSString *candidateRoot = nil;
    while ((candidateRoot = [rootKeys nextObject]) != nil) {
        NSArray *candidateRefs = [self normalisedEvidenceReferences:[[preInvalidationState objectForKey:candidateRoot] objectForKey:@"evidenceReferences"]];
        NSEnumerator *cre = [candidateRefs objectEnumerator]; NSString *candidateRef = nil;
        while ((candidateRef = [cre nextObject]) != nil) {
            NSArray *closure = [premiseClosureCache objectForKey:candidateRef];
            if (closure == nil) {
                closure = [self derivedAuthorityPremiseClosureForEvidenceIdentifier:candidateRef];
                /* Budget exceeded: the closure is incomplete, so treat the item
                   conservatively as a candidate for a contamination warning. */
                if (closure == nil) closure = [NSArray arrayWithObject:evidenceIdentifier];
                [premiseClosureCache setObject:closure forKey:candidateRef];
            }
            if ([closure containsObject:evidenceIdentifier]) { [contaminationRoots addObject:candidateRoot]; break; }
        }
    }
    NSMutableDictionary *transition = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        transitionIdentifier, @"evidenceTransitionIdentifier",
        [NSNumber numberWithUnsignedInt:evidenceTransitionOrdinal], @"evidenceTransitionOrdinal",
        evidenceIdentifier, @"evidenceIdentifier",
        @"VALID", @"fromStatus", PCEEvidenceInvalidated, @"toStatus",
        reason, @"reason", refs, @"evidenceReferences",
        (creator != nil ? creator : @"unknown"), @"creator",
        PCETransitionValidationAuthority, @"validationAuthority",
        @"ACCEPTED", @"validationResult",
        [NSDate date], @"createdAt", nil];
    NSString *path = [[self evidenceTransitionsRoot] stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.plist", transitionIdentifier]];
    [self noteAuthorityMutation];
    if (!PCDurableWriteObject(transition, path)) {
        [self noteIncompleteAuthorityAtPath:path what:@"evidence transition publication requires settlement"];
        return PCEHostFaultWithMutation(@"EVIDENCE_TRANSITION_WRITE_FAILED", @"EVIDENCE_TRANSITION_DURABLE",
            PCEFacts(@"INVALIDATE_EVIDENCE_TRANSITION", @"evidence_identifier", evidenceIdentifier),
            PC_MUT_UNKNOWN, nil, @"Could not retain append-only evidence invalidation transition.");
    }
    [self declareScientificCommit:transitionIdentifier];
    if (![self advanceAuthorityMarkForStore:@"EvidenceTransitions"])   /* G5C9 CD-16: the transition is durable, its mark is not */
        return [self authorityReadFaultAfterCommittedRecords:[NSArray arrayWithObject:transitionIdentifier]];

    NSMutableDictionary *state = [self loadCurrentEvidenceState];
    {   /* G5C12 N-2: creation recency is the evidence record's own; it does not move on invalidation */
        NSDictionary *prior = [state objectForKey:evidenceIdentifier];
        NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            PCEEvidenceInvalidated, @"status",
            transitionIdentifier, @"transitionIdentifier",
            [NSNumber numberWithUnsignedInt:evidenceTransitionOrdinal], @"evidenceTransitionOrdinal",
            reason, @"reason", [transition objectForKey:@"createdAt"], @"updatedAt", nil];
        if ([[prior objectForKey:@"createdAt"] isKindOfClass:[NSDate class]]) [entry setObject:[prior objectForKey:@"createdAt"] forKey:@"createdAt"];
        if ([[prior objectForKey:@"authorityStoreOrdinal"] isKindOfClass:[NSNumber class]])
            [entry setObject:[prior objectForKey:@"authorityStoreOrdinal"] forKey:@"authorityStoreOrdinal"];
        [state setObject:entry forKey:evidenceIdentifier];
    }
    if (state==nil || ![self writeCurrentEvidenceState:state]) {
        if ([contaminationRoots count]>0U) [self noteIncompleteAuthorityAtPath:[self currentEvidenceStatePath] what:@"current evidence projection could not be refreshed"];
        else [self noteAuthorityReadFailureAtPath:[self currentEvidenceStatePath] what:@"current evidence projection could not be refreshed"];
        _authorityHealthy=NO;
        return PCEAuthorityCommittedFailure(@"EVIDENCE_STATE_WRITE_FAILED", @"EVIDENCE_STATE_DURABLE",
            [NSArray arrayWithObject:transitionIdentifier], PCEFacts(@"INVALIDATE_EVIDENCE_STATE", @"path", [self currentEvidenceStatePath]),
            @"The append-only evidence invalidation committed, but derived evidence state could not be refreshed.");
    }

    NSArray *sortedRoots = [[contaminationRoots allObjects] sortedArrayUsingSelector:@selector(compare:)];
    NSEnumerator *keys = [sortedRoots objectEnumerator]; NSString *stateIdentifier = nil;
    while ((stateIdentifier = [keys nextObject]) != nil) {
        [self addDerivedWarning:PCEWarningContaminatedEvidence toStateItem:stateIdentifier];

    }
    NSEnumerator *roots = [sortedRoots objectEnumerator]; NSString *root = nil;
    while ((root = [roots nextObject]) != nil) {
        NSMutableSet *visited = [NSMutableSet set];
        [self propagateDependencyWarning:PCEWarningContaminatedDependency fromStateItem:root visited:visited creator:creator];
    }
    if (!_authorityHealthy) {
        [self noteIncompleteAuthorityAtPath:[self currentStatePath] what:@"evidence dependent reconciliation requires settlement"];
        return PCEAuthorityCommittedFailure(@"DEPENDENT_RECONCILIATION_FAILED", @"DEPENDENT_RECONCILIATION_SUCCEEDS",
            [NSArray arrayWithObject:transitionIdentifier], PCEFacts(@"INVALIDATE_EVIDENCE_DEPENDENTS", @"evidence_identifier", evidenceIdentifier),
            @"Evidence invalidation committed, but one or more dependent state reconciliations did not complete durably.");   /* G5C16 PD-3(a) */
    }

    NSMutableArray *cueRows=([[priorCue objectForKey:@"corrections"] isKindOfClass:[NSArray class]] ? [NSMutableArray arrayWithArray:[priorCue objectForKey:@"corrections"]] : nil);
    NSDictionary *cue=nil;
    pcei_file_identity proofBefore,proofAfter;
    if (cueRows!=nil && PCEImmutableFileIdentityAtPath(path,&proofBefore)) {
        NSDictionary *retained=PCEReadBoundDictionaryPropertyList(path);
        NSMutableDictionary *expected=[NSMutableDictionary dictionaryWithDictionary:transition], *actual=(retained!=nil ? [NSMutableDictionary dictionaryWithDictionary:retained] : nil);
        NSDate *created=[expected objectForKey:@"createdAt"], *retainedCreated=[actual objectForKey:@"createdAt"];
        [expected removeObjectForKey:@"createdAt"]; [actual removeObjectForKey:@"createdAt"];
        BOOL sameTime=([created isKindOfClass:[NSDate class]] && [retainedCreated isKindOfClass:[NSDate class]] &&
            (long long)[created timeIntervalSince1970]==(long long)[retainedCreated timeIntervalSince1970]);
        if (sameTime && [expected isEqualToDictionary:actual] && PCEImmutableFileIdentityAtPath(path,&proofAfter) && PCEIFileIdentityEqual(&proofBefore,&proofAfter) &&
            PCECorrectionCueInsert(cueRows,evidenceIdentifier,[state objectForKey:evidenceIdentifier])) {
            NSData *bytes=PCEReadBoundRegularFileWithLimit(path,PCEMaximumAuthorityPlistBytes);
            id decoded=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            NSString *newHash=(bytes!=nil ? PCESHA256ForData(bytes) : nil); pcei_file_identity hashAfter;
            NSMutableDictionary *proofs=[NSMutableDictionary dictionary], *hashes=[NSMutableDictionary dictionary]; BOOL proofsValid=
                newHash!=nil && [retained isEqualToDictionary:decoded] && PCEImmutableFileIdentityAtPath(path,&hashAfter) && PCEIFileIdentityEqual(&proofAfter,&hashAfter);
            for (NSDictionary *row in cueRows) {
                NSString *tid=[row objectForKey:@"transitionIdentifier"];
                NSData *proof=([tid isEqual:transitionIdentifier] ? [NSData dataWithBytes:&proofAfter length:sizeof(proofAfter)] : [[priorCue objectForKey:@"transitionProofs"] objectForKey:tid]);
                if (proof==nil) { proofsValid=NO; break; } [proofs setObject:proof forKey:tid];
                NSString *hash=([tid isEqual:transitionIdentifier] ? newHash : [[priorCue objectForKey:@"transitionHashes"] objectForKey:tid]);
                if (hash!=nil) [hashes setObject:hash forKey:tid];
            }
            if (proofsValid) cue=[NSDictionary dictionaryWithObjectsAndKeys:cueRows,@"corrections",[NSNumber numberWithUnsignedInteger:[[priorCue objectForKey:@"total"] unsignedIntegerValue]+1U],@"total",proofs,@"transitionProofs",hashes,@"transitionHashes",nil];
        }
    }
    if (cue!=nil) [self stageScientificCorrectionCue:cue];
    [self installScientificCorrectionCue:cue];
    return PCEOKResult(@"invalidate_evidence", transition);
}

- (NSDictionary *)fullViewForStateItem:(NSString *)identifier current:(NSDictionary *)current
{
    NSDictionary *item = [self stateItemForIdentifier:identifier];
    NSDictionary *entry = [current objectForKey:identifier];
    if (item == nil || entry == nil) return nil;
    NSMutableDictionary *view = [NSMutableDictionary dictionaryWithDictionary:item];
    [view addEntriesFromDictionary:entry];
    return view;
}

- (NSDictionary *)compactViewForStateItem:(NSString *)identifier current:(NSDictionary *)current
{
    NSDictionary *item = [self stateItemForIdentifier:identifier];
    NSDictionary *entry = [current objectForKey:identifier];
    if (item == nil || entry == nil) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:
        identifier, @"stateItemIdentifier",
        ([entry objectForKey:@"status"] != nil ? [entry objectForKey:@"status"] : @"UNKNOWN"), @"status",
        @"RECORDED_SCIENTIFIC_JUDGMENT", @"statusAuthority", @"NOT_ESTABLISHED", @"scientificVerificationByPantheon",
        ([item objectForKey:@"claim"] != nil ? [item objectForKey:@"claim"] : @""), @"claim",
        ([entry objectForKey:@"successorStateItemIdentifier"] != nil ? [entry objectForKey:@"successorStateItemIdentifier"] : @""), @"successorStateItemIdentifier",
        ([entry objectForKey:@"derivedWarnings"] != nil ? [entry objectForKey:@"derivedWarnings"] : [NSArray array]), @"derivedWarnings",
        nil];
}

- (NSArray *)relevantStateIdentifiersFromSeeds:(NSArray *)seeds
{
    NSArray *normalisedSeeds = [self normalisedStringIdentifiers:seeds];
    if ([normalisedSeeds count] == 0) return [NSArray array];
    NSMutableArray *queue = [NSMutableArray arrayWithArray:normalisedSeeds];
    NSMutableSet *seen = [NSMutableSet set];
    unsigned int cursor = 0U;
    while (cursor < [queue count]) {
        NSString *identifier = [queue objectAtIndex:cursor++];
        if ([seen containsObject:identifier]) continue;
        [seen addObject:identifier];
        NSDictionary *item = [self stateItemForIdentifier:identifier];
        NSArray *dependencies = [item objectForKey:@"dependencyStateItemIdentifiers"];
        NSEnumerator *de = [dependencies objectEnumerator]; NSString *d = nil;
        while ((d = [de nextObject]) != nil) if (![seen containsObject:d]) [queue addObject:d];
        NSEnumerator *ce = [[self dependentStateItemIdentifiersFor:identifier] objectEnumerator]; NSString *child = nil;
        while ((child = [ce nextObject]) != nil) if (![seen containsObject:child]) [queue addObject:child];
    }
    return [seen allObjects];
}


- (NSDictionary *)workingStateWithTokenBudget:(unsigned int)tokenBudget
                   relevantStateItemIdentifiers:(NSArray *)relevantStateItemIdentifiers
{
    /*
     * This object is itself model-facing when returned by binary_lab_working_state,
     * so the budget applies to the complete derived package, not only the hot item
     * array.  The canonical forensic stores remain unbounded/append-only; only this
     * derived view is compacted.
     */
    if (tokenBudget == 0U) tokenBudget = 8000U;
    if (tokenBudget < 512U) tokenBudget = 512U;
    if (tokenBudget > 32768U) tokenBudget = 32768U;
    unsigned int hardCharacterBudget = tokenBudget * 4U;

    NSDictionary *current = [self loadCurrentState];
    if (current == nil) return [self authorityReadFaultWithRecords:nil];
    NSMutableArray *activeSeeds = [NSMutableArray arrayWithArray:
        [self normalisedStringIdentifiers:relevantStateItemIdentifiers]];
    if ([activeSeeds count] == 0U) {
        /* G5C12 N-2: the seeds are a SET (their relevance closure is a set); every order is imposed below by recency */
        NSEnumerator *keys = [[current allKeys] objectEnumerator];
        NSString *identifier = nil;
        while ((identifier = [keys nextObject]) != nil) {
            NSString *status = [[current objectForKey:identifier] objectForKey:@"status"];
            if ([status isEqualToString:PCEStatusHypothesis] ||
                [status isEqualToString:PCEStatusReopened] ||
                [status isEqualToString:PCEStatusUnknown])
                [activeSeeds addObject:identifier];
        }
    }

    NSArray *relevant = [self relevantStateIdentifiersFromSeeds:activeSeeds];
    NSMutableSet *relevantSet = [NSMutableSet setWithArray:relevant];

    /* G5C12 N-2: one explicit order for hot placement, cold sampling and hard-ceiling trimming: dependency-relevant first,
     * then newest durable authority-store ordinal, then durable date, identifier only as a deterministic tie-break
     * (PCEIRecencyOrder).  GUID lexical order never decides which state the model sees. */
    NSMutableSet *candidateSet = [NSMutableSet setWithArray:relevant];
    [candidateSet addObjectsFromArray:[current allKeys]];
    NSDictionary *orderContext = [NSDictionary dictionaryWithObjectsAndKeys:current, @"entries", relevantSet, @"tier0", nil];
    NSArray *ordered = [[candidateSet allObjects] sortedArrayUsingFunction:PCEWorkingStateRecencyCompare context:orderContext];

    NSMutableArray *items = [NSMutableArray array];
    NSMutableArray *coldCandidates = [NSMutableArray array];
    NSMutableDictionary *counts = [NSMutableDictionary dictionary];
    unsigned int hotCharacterTarget = hardCharacterBudget / 2U;
    unsigned int hotCharacters = 0U;

    NSEnumerator *oe = [ordered objectEnumerator];
    NSString *identifier = nil;
    while ((identifier = [oe nextObject]) != nil) {
        NSDictionary *entry = [current objectForKey:identifier];
        NSString *status = [entry objectForKey:@"status"];
        NSString *statusKey = (status != nil ? status : PCEStatusUnknown);
        NSNumber *count = [counts objectForKey:statusKey];
        [counts setObject:[NSNumber numberWithUnsignedInt:
            (count != nil ? [count unsignedIntValue] + 1U : 1U)] forKey:statusKey];

        BOOL isRelevant = [relevantSet containsObject:identifier];
        BOOL noExplicitActiveProblem = ([activeSeeds count] == 0U);
        BOOL eligibleForHotContext = (isRelevant || noExplicitActiveProblem);
        BOOL intrinsicallyCompact = ([status isEqualToString:PCEStatusDisproved] ||
                                     [status isEqualToString:PCEStatusSuperseded]);
        NSDictionary *fullView = intrinsicallyCompact
            ? [self compactViewForStateItem:identifier current:current]
            : [self fullViewForStateItem:identifier current:current];
        NSDictionary *compactView = [self compactViewForStateItem:identifier current:current];
        unsigned int fullSize = (unsigned int)[[fullView description] length];
        unsigned int compactSize = (unsigned int)[[compactView description] length];

        if (eligibleForHotContext && fullView != nil &&
            hotCharacters + fullSize <= hotCharacterTarget) {
            [items addObject:fullView];
            hotCharacters += fullSize;
        }
        else if (eligibleForHotContext && compactView != nil &&
                 hotCharacters + compactSize <= hotCharacterTarget) {
            /* A relevant item may be compacted under pressure, but it is not lost. */
            NSMutableDictionary *budgetCompact = [NSMutableDictionary dictionaryWithDictionary:compactView];
            [budgetCompact setObject:@"COMPACT_BUDGET" forKey:@"contextForm"];
            [items addObject:budgetCompact];
            hotCharacters += (unsigned int)[[budgetCompact description] length];
        }
        else if (compactView != nil) {
            [coldCandidates addObject:compactView];
        }
    }

    /* Retain a small evidence synopsis; full objects remain addressable by ID. */
    NSMutableArray *latestEvidence = [NSMutableArray array];
    NSArray *evidenceFiles = [self evidenceFiles];
    /* G5C12 N-2: the genuinely most recent retained evidence, by the durable creation recency the derived evidence
     * projection carries (authority-store ordinal, then record date), never by filename/GUID order. */
    NSDictionary *evidenceProjection = [self copyCurrentEvidenceStateSnapshotForRead];
    NSDictionary *evidenceOrderContext = [NSDictionary dictionaryWithObjectsAndKeys:
        (evidenceProjection != nil ? evidenceProjection : [NSDictionary dictionary]), @"entries", nil];
    NSArray *evidenceByRecency = [[(evidenceProjection != nil ? [evidenceProjection allKeys] : [NSArray array])
        sortedArrayUsingFunction:PCEEvidenceRecencyCompare context:evidenceOrderContext] retain];
    [evidenceProjection release];
    [evidenceByRecency autorelease];
    NSUInteger evidenceIndex = 0U;
    while (evidenceIndex < [evidenceByRecency count] && [latestEvidence count] < 4U) {
        NSDictionary *evidence = PCEReadBoundDictionaryPropertyList(
            [[self evidenceRoot] stringByAppendingPathComponent:
                [NSString stringWithFormat:@"%@.plist", [evidenceByRecency objectAtIndex:evidenceIndex]]]);
        if (evidence != nil) {
            NSMutableDictionary *summary = [NSMutableDictionary dictionary];
            NSArray *keys = [NSArray arrayWithObjects:@"evidenceIdentifier",@"kind",@"summary",
                @"evidenceObjectSHA256",@"subjectSHA256",nil];
            NSEnumerator *ke = [keys objectEnumerator];
            NSString *key = nil;
            while ((key = [ke nextObject]) != nil)
                if ([evidence objectForKey:key] != nil)
                    [summary setObject:[evidence objectForKey:key] forKey:key];
            {   /* Rev5 closure (Haiku W1-20-004): latestEvidence is ordered by creation recency, so an INVALIDATED item can be listed;
                 * its current validity and verification eligibility travel with it, so the synopsis never presents it as current. */
                id evidenceKey = [evidenceByRecency objectAtIndex:evidenceIndex];
                int validity = [self evidenceValidityForIdentifier:evidenceKey];
                NSDictionary *validated=[self evidenceForIdentifier:evidenceKey];
                BOOL web=(PCEIsPublicWebToolResult([validated objectForKey:@"kind"],[validated objectForKey:@"details"]) ||
                    PCEIsIncompleteCommandToolResult([validated objectForKey:@"kind"],[validated objectForKey:@"details"]));
                id eligible=(web ? [validated objectForKey:@"verificationEligible"] : [evidence objectForKey:@"verificationEligible"]);
                NSDictionary *scopeAdvisory, *diagnosticWarning;
                [summary setObject:(validity == 1 ? @"VALID" : (validity == 0 ? @"NOT_VALID" : @"STATE_UNAVAILABLE")) forKey:@"currentValidity"];
                if (validated==nil && ([evidence objectForKey:@"detailsRepresentation"]!=nil ||
                    PCEIsPublicWebToolResult([evidence objectForKey:@"kind"],[evidence objectForKey:@"details"]))) eligible=nil;
                if ([eligible isKindOfClass:[NSNumber class]]) [summary setObject:eligible forKey:@"verificationEligible"];
                scopeAdvisory=[self derivativeScopeAdvisoryForEvidenceRecord:validated];
                if (scopeAdvisory!=nil) [summary setObject:scopeAdvisory forKey:@"derivativeScopeAdvisory"];
                diagnosticWarning=[self loaderDiagnosticAttributionWarningForEvidenceRecord:validated];
                if (diagnosticWarning!=nil) [summary setObject:diagnosticWarning forKey:@"loaderDiagnosticAttributionWarning"];
                if ([[validated objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) {
                    NSArray *scopeWarnings=[self derivativeScopeAdvisoriesForBasisRecord:validated];
                    if (scopeWarnings==nil) [summary setObject:@"UNAVAILABLE" forKey:@"derivativeScopeAdvisoriesState"];
                    else if ([scopeWarnings count]>0U) [summary setObject:scopeWarnings forKey:@"derivativeScopeAdvisories"];
                    NSArray *premiseWarnings=[self loaderDiagnosticAttributionWarningsForBasisRecord:validated];
                    if (premiseWarnings==nil) [summary setObject:@"UNAVAILABLE" forKey:@"loaderDiagnosticAttributionWarningsState"];
                    else if ([premiseWarnings count]>0U) [summary setObject:premiseWarnings forKey:@"loaderDiagnosticAttributionWarnings"];
                }
            }
            [latestEvidence addObject:summary];
        }
        evidenceIndex++;
    }

    /*
     * Cold state is indexed on disk by stable STATE-* identifiers.  Only a bounded
     * sample of that index is injected; the rest remains retrievable through
     * binary_lab_read_ledger_item when Pantheon surfaces a matching pathway.
     */
    NSMutableArray *coldIndex = [NSMutableArray array];
    unsigned int coldCandidateIndex = 0U;
    while (coldCandidateIndex < [coldCandidates count] && [coldIndex count] < 16U) {
        [coldIndex addObject:[coldCandidates objectAtIndex:coldCandidateIndex++]];
    }

    unsigned int seedCount = (unsigned int)[activeSeeds count];
    NSArray *boundedSeeds = [activeSeeds sortedArrayUsingFunction:PCEWorkingStateRecencyCompare context:orderContext];   /* G5C12 N-2 */
    if ([boundedSeeds count] > 16U)
        boundedSeeds = [boundedSeeds subarrayWithRange:NSMakeRange(0U, 16U)];

    NSMutableArray *hotRelevantIdentifiers = [NSMutableArray array];
    NSEnumerator *ie = [items objectEnumerator];
    NSDictionary *hotItem = nil;
    while ((hotItem = [ie nextObject]) != nil) {
        NSString *hotIdentifier = [hotItem objectForKey:@"stateItemIdentifier"];
        if ([hotIdentifier length] > 0 && [relevantSet containsObject:hotIdentifier])
            [hotRelevantIdentifiers addObject:hotIdentifier];
    }

    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        (_investigationIdentifier != nil ? _investigationIdentifier : @""), @"investigationIdentifier",
        items, @"items",
        counts, @"statusCounts",
        latestEvidence, @"latestEvidence",
        coldIndex, @"coldIndex",
        boundedSeeds, @"relevanceSeeds",
        [NSNumber numberWithUnsignedInt:seedCount], @"relevanceSeedCount",
        hotRelevantIdentifiers, @"relevantStateItemIdentifiers",
        [NSNumber numberWithUnsignedInt:(unsigned int)[relevant count]], @"relevantStateItemCount",
        [NSNumber numberWithUnsignedInt:(unsigned int)[current count]], @"totalStateItems",
        [NSNumber numberWithUnsignedInt:(unsigned int)[evidenceFiles count]], @"totalEvidenceRecords",
        [NSNumber numberWithUnsignedInt:tokenBudget], @"tokenBudget",
        [NSNumber numberWithUnsignedInt:hardCharacterBudget], @"hardCharacterBudget",
        @"NOT_ESTABLISHED", @"currentTruthAuthority",
        @"PANTHEON_VALIDATES_RECORD_INTEGRITY", @"modelWritePolicy",
        @"Status counts report retained judgments, not machine-verified scientific truth.", @"statusCountsNote",
        nil];

    /* Enforce the hard package ceiling against the complete serialized view. */
    while ((unsigned int)[[payload description] length] > hardCharacterBudget) {
        if ([coldIndex count] > 0U) {
            [coldIndex removeLastObject];
            continue;
        }
        if ([latestEvidence count] > 0U) {
            [latestEvidence removeLastObject];
            continue;
        }
        if ([items count] > 0U) {
            NSDictionary *removed = [items lastObject];
            NSDictionary *cold = [self compactViewForStateItem:
                [removed objectForKey:@"stateItemIdentifier"] current:current];
            if (cold != nil) [coldCandidates addObject:cold];
            [items removeLastObject];
            continue;
        }
        if ([hotRelevantIdentifiers count] > 0U) {
            [hotRelevantIdentifiers removeLastObject];
            continue;
        }
        /* The fixed metadata is deliberately tiny; this should only be reachable
           for an unrealistically small future minimum budget. */
        return PCEEnvironmentRefusal(@"STATE_CONTEXT_BUDGET_EXCEEDED", PC_DISP_CAPABILITY_ADMISSIBILITY,
            @"Pantheon Code could not construct even the minimal authoritative state envelope within the configured hard context budget.", nil);
    }

    /* Rebuild hot relevant identifiers after any hard-ceiling trimming. */
    [hotRelevantIdentifiers removeAllObjects];
    ie = [items objectEnumerator];
    while ((hotItem = [ie nextObject]) != nil) {
        NSString *hotIdentifier = [hotItem objectForKey:@"stateItemIdentifier"];
        if ([hotIdentifier length] > 0 && [relevantSet containsObject:hotIdentifier])
            [hotRelevantIdentifiers addObject:hotIdentifier];
    }

    unsigned int coldIndexTotalCount = (unsigned int)[coldCandidates count];
    unsigned int coldIndexOmittedCount = (coldIndexTotalCount > [coldIndex count]
        ? coldIndexTotalCount - (unsigned int)[coldIndex count] : 0U);
    [payload setObject:[NSNumber numberWithUnsignedInt:coldIndexTotalCount] forKey:@"coldIndexTotalCount"];
    [payload setObject:[NSNumber numberWithUnsignedInt:coldIndexOmittedCount] forKey:@"coldIndexOmittedCount"];

    /* Accounting fields are themselves part of the context.  Stabilise the
       reported size, then continue deterministic compaction until the actual
       final payload -- including that accounting -- is within the hard limit. */
    while (PCEStabiliseSerializedLength(payload, @"serializedCharacterEstimate") > hardCharacterBudget) {
        if ([coldIndex count] > 0U) {
            [coldIndex removeLastObject];
        }
        else if ([latestEvidence count] > 0U) {
            [latestEvidence removeLastObject];
        }
        else if ([items count] > 0U) {
            NSDictionary *removed = [items lastObject];
            NSString *removedIdentifier = [removed objectForKey:@"stateItemIdentifier"];
            NSDictionary *cold = [self compactViewForStateItem:removedIdentifier current:current];
            if (cold != nil) [coldCandidates addObject:cold];
            if ([removedIdentifier length] > 0U) [hotRelevantIdentifiers removeObject:removedIdentifier];
            [items removeLastObject];
        }
        else if ([hotRelevantIdentifiers count] > 0U) {
            [hotRelevantIdentifiers removeLastObject];
        }
        else {
            return PCEEnvironmentRefusal(@"STATE_CONTEXT_BUDGET_EXCEEDED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                @"Pantheon Code could not satisfy the configured hard context budget after deterministic compaction.", nil);
        }

        coldIndexTotalCount = (unsigned int)[coldCandidates count];
        coldIndexOmittedCount = (coldIndexTotalCount > [coldIndex count]
            ? coldIndexTotalCount - (unsigned int)[coldIndex count] : 0U);
        [payload setObject:[NSNumber numberWithUnsignedInt:coldIndexTotalCount] forKey:@"coldIndexTotalCount"];
        [payload setObject:[NSNumber numberWithUnsignedInt:coldIndexOmittedCount] forKey:@"coldIndexOmittedCount"];
    }

    if (PCEStabiliseSerializedLength(payload, @"serializedCharacterEstimate") > hardCharacterBudget)
        return PCEEnvironmentRefusal(@"STATE_CONTEXT_BUDGET_EXCEEDED", PC_DISP_CAPABILITY_ADMISSIBILITY,
            @"Pantheon Code could not stabilise the final working-state accounting within the configured hard context budget.", nil);

    return PCEOKResult(@"working_state", payload);
}

- (NSDictionary *)checkPathwayForStateItemIdentifiers:(NSArray *)stateItemIdentifiers
                                       proposedAction:(NSString *)proposedAction
                              reconsiderationRationale:(NSString *)reconsiderationRationale
{
    NSMutableArray *warnings = [NSMutableArray array];
    NSArray *identifiers = [self normalisedStringIdentifiers:stateItemIdentifiers];
    NSEnumerator *e = [identifiers objectEnumerator]; NSString *identifier = nil;
    while ((identifier = [e nextObject]) != nil) {
        NSDictionary *item = [self stateItemForIdentifier:identifier];
        NSDictionary *entry = [self currentEntryForStateItemIdentifier:identifier];
        if (_authorityReadFailure != nil) return [self authorityReadFaultWithRecords:nil];
        if (item == nil || entry == nil) continue;
        NSString *status = [entry objectForKey:@"status"];
        NSArray *derived = [entry objectForKey:@"derivedWarnings"];
        BOOL priorRejected = ([status isEqualToString:PCEStatusDisproved] || [status isEqualToString:PCEStatusSuperseded]);
        BOOL dependencyConcern = ([derived containsObject:PCEWarningStaleDependency] ||
                                  [derived containsObject:PCEWarningContaminatedEvidence] ||
                                  [derived containsObject:PCEWarningContaminatedDependency]);
        if (priorRejected || dependencyConcern) {
            [warnings addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                identifier,@"stateItemIdentifier",([item objectForKey:@"claim"]!=nil?[item objectForKey:@"claim"]:@""),@"claim",
                (status!=nil?status:@"UNKNOWN"),@"status",(derived!=nil?derived:[NSArray array]),@"derivedWarnings",
                ([entry objectForKey:@"evidenceReferences"]!=nil?[entry objectForKey:@"evidenceReferences"]:[NSArray array]),@"evidenceReferences",
                ([entry objectForKey:@"successorStateItemIdentifier"]!=nil?[entry objectForKey:@"successorStateItemIdentifier"]:@""),@"successorStateItemIdentifier",nil]];
        }
    }
    BOOL hasRationale = ([reconsiderationRationale isKindOfClass:[NSString class]] && [reconsiderationRationale length] > 0);
    BOOL requiresReconsideration = ([warnings count] > 0 && !hasRationale);
    return PCEOKResult(@"check_pathway", [NSDictionary dictionaryWithObjectsAndKeys:
        (proposedAction!=nil?proposedAction:@""),@"proposedAction",warnings,@"priorRejectedOrSupersededItems",
        [NSNumber numberWithBool:requiresReconsideration],@"requiresReconsideration",
        (reconsiderationRationale!=nil?reconsiderationRationale:@""),@"reconsiderationRationale",
        [NSNumber numberWithBool:([warnings count]==0 || hasRationale)],@"reviewAcknowledged",nil]);
}

/* ---- G5C16 provenance: L1, presence discriminators, O1 selector, RD-14 abandon ---- */

/* IR1 D-04 latch as a declared host fault: BINARY_LAB_HOST_OPERATION_FAILED, invariant EPISTEMIC_AUTHORITY_READABLE.
 * `records` names durable records this call already wrote (DECLARED); empty -> mutation NONE. */
/* The canonical records committed, but a later mark write is unconfirmed. */
- (NSDictionary *)authorityReadFaultAfterCommittedRecords:(NSArray *)records
{
    [self noteIncompleteAuthorityAtPath:[self authorityMarkPath] what:@"committed authority requires settlement"];
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:
        ([self authorityReadFailure] != nil ? [self authorityReadFailure] : @"authority read failure not latched"), @"authority_read_failure",
        (_authorityReadFailurePath != nil ? _authorityReadFailurePath : @""), @"path",
        (_storageRoot != nil ? _storageRoot : @""), @"ledger_root", nil];
    NSString *message=[NSString stringWithFormat:@"Canonical ledger records committed, but the authority high-water mark could not be confirmed. %@",
        ([self authorityReadFailure] != nil ? [self authorityReadFailure] : @"")];
    return PCRefusalAddingKnownEffects(PCEHostFaultWithMutation(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE", facts,
        PC_MUT_UNKNOWN, nil, message), records, YES);
}

- (NSDictionary *)authorityReadFaultWithRecords:(NSArray *)records
{
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        ([self authorityReadFailure] != nil ? [self authorityReadFailure] : @"authority read failure not latched"), @"authority_read_failure",
        (_authorityReadFailurePath != nil ? _authorityReadFailurePath : @""), @"path",
        (_storageRoot != nil ? _storageRoot : @""), @"ledger_root", nil];
    NSString *message=[NSString stringWithFormat:@"Retained Epistemic Ledger authority could not be read; no authority was derived from it. %@",
        ([self authorityReadFailure] != nil ? [self authorityReadFailure] : @"")];
    if ([records count] > 0U)
        return PCEHostFaultWithMutation(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE", facts,
            PC_MUT_DECLARED, records, message);
    return PCEHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE", facts, message);
}

/* Cross-cutting rule L1 (provenance A.2, as amended by amend-provenance §5.2: emitter first, latch second).  Every MODEL_*
 * refusal the ledger returns passes here: a latched authority-read failure means the verdict was reached over a partial
 * history, so it is returned as the host fault instead.  Cited-record presence (emitter-first) is decided by the caller
 * before this rule.  A HOST or ENVIRONMENT refusal passes unchanged. */
- (NSDictionary *)authorityReadRule:(NSDictionary *)refusal
{
    int provenance=PCRefusalProvenanceOf(refusal);
    if (_authorityReadFailure == nil) return refusal;
    if (provenance != PC_PROV_MODEL_INPUT && provenance != PC_PROV_MODEL_CHOICE) return refusal;
    return PCRefusalWithExtras([self authorityReadFaultWithRecords:nil],
        [NSDictionary dictionaryWithObject:([refusal objectForKey:@"code"] != nil ? [refusal objectForKey:@"code"] : @"")
                                    forKey:@"suppressed_model_code"]);
}

/* RC584 WO-14c (I-14.1): a record file name that the filesystem cannot hold cannot belong to a minted identifier, so a model-supplied
 * reference that derives one is an UNKNOWN reference (Absent), not an unreadable record.  Only the name derived from the identifier is
 * judged here (identifiers are ASCII by PCESafeIdentifier, so bytes == length); an ENAMETOOLONG for any other reason, and every other
 * errno (EIO, EACCES, ...) on a record that should exist, is still Unreadable (I-14.2). */
static BOOL PCERecordNameCannotExist(NSString *identifier)
{
    return ([identifier length]+strlen(".plist")>(NSUInteger)NAME_MAX);
}

static PCEEvidencePresence PCERecordPresenceAtPath(NSString *path, int *lstatErrno)
{
    struct stat st;
    if (lstatErrno != NULL) *lstatErrno=0;
    if (lstat((const char *)[path fileSystemRepresentation], &st) == 0) return PCEEvidencePresencePresent;
    if (lstatErrno != NULL) *lstatErrno=errno;
    if (errno == ENOENT || errno == ENOTDIR) return PCEEvidencePresenceAbsent;
    return PCEEvidencePresenceUnreadable;
}

- (PCEEvidencePresence)evidenceRecordPresenceForIdentifier:(NSString *)identifier path:(NSString **)path lstatErrno:(int *)lstatErrno
{
    NSString *recordPath;
    if (path != NULL) *path=nil;
    if (lstatErrno != NULL) *lstatErrno=0;
    if (!PCESafeIdentifier(identifier)) return PCEEvidencePresenceAbsent;
    if (PCERecordNameCannotExist(identifier)) return PCEEvidencePresenceAbsent;
    recordPath=[[self evidenceRoot] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    if (path != NULL) *path=recordPath;
    return PCERecordPresenceAtPath(recordPath, lstatErrno);
}

- (PCEEvidencePresence)evidenceRecordPresenceForIdentifier:(NSString *)identifier
{
    return [self evidenceRecordPresenceForIdentifier:identifier path:NULL lstatErrno:NULL];
}

/* Distinguish a read permission / I/O failure from an absent, non-regular or
 * malformed record. The latter retain their normal integrity handling. */
- (BOOL)evidenceRecordTemporarilyUnreadableForIdentifier:(NSString *)identifier
{
    NSString *path=nil; int error=0, fd; struct stat st;
    PCEEvidencePresence presence=[self evidenceRecordPresenceForIdentifier:identifier path:&path lstatErrno:&error];
    if (presence==PCEEvidencePresenceUnreadable) return (error==EACCES || error==EPERM || error==EIO || error==EMFILE || error==ENFILE);
    if (presence!=PCEEvidencePresencePresent || path==nil || lstat([path fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode)) return NO;
    fd=open([path fileSystemRepresentation],O_RDONLY | O_NONBLOCK
#ifdef O_NOFOLLOW
            | O_NOFOLLOW
#endif
            );
    if (fd<0) return (errno==EACCES || errno==EPERM || errno==EIO || errno==EMFILE || errno==ENFILE);
    (void)close(fd); return NO;
}

- (PCEEvidencePresence)stateItemRecordPresenceForIdentifier:(NSString *)identifier path:(NSString **)path lstatErrno:(int *)lstatErrno
{
    NSString *recordPath;
    if (path != NULL) *path=nil;
    if (lstatErrno != NULL) *lstatErrno=0;
    if (!PCESafeIdentifier(identifier)) return PCEEvidencePresenceAbsent;
    if (PCERecordNameCannotExist(identifier)) return PCEEvidencePresenceAbsent;
    recordPath=[[self stateItemsRoot] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    if (path != NULL) *path=recordPath;
    return PCERecordPresenceAtPath(recordPath, lstatErrno);
}


/* The first normalised reference that does not resolve (nil when every one resolves). */
- (NSString *)firstUnresolvedEvidenceReference:(NSArray *)evidenceReferences
{
    NSArray *refs=[self normalisedEvidenceReferences:evidenceReferences];
    NSEnumerator *e=[refs objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject]) != nil)
        if ([self evidenceForIdentifier:identifier] == nil) return identifier;
    return nil;
}

/* amend-provenance §5.2 rule 1 / §5.5 (B-13 host branch): a cited evidence id that did not resolve but whose record is
 * PRESENT (invalid) or UNREADABLE is a host integrity fault, VERIFIED_EVIDENCE_INTEGRITY_FAILED (2).  nil when ABSENT. */
- (NSDictionary *)evidenceIntegrityFaultForUnresolvedIdentifier:(NSString *)identifier
{
    NSString *path=nil; int lstatErrno=0;
    PCEEvidencePresence presence=[self evidenceRecordPresenceForIdentifier:identifier path:&path lstatErrno:&lstatErrno];
    if (presence == PCEEvidencePresenceAbsent) return nil;
    return PCEHostFault(@"VERIFIED_EVIDENCE_INTEGRITY_FAILED", @"EVIDENCE_INTEGRITY",
        [NSDictionary dictionaryWithObjectsAndKeys:
            (identifier != nil ? identifier : @""), @"evidence_identifier",
            (presence == PCEEvidencePresencePresent ? @"EVIDENCE_RECORD_INVALID" : @"EVIDENCE_RECORD_UNREADABLE"), @"ledger_failure_code",
            (path != nil ? path : @""), @"path",
            [NSNumber numberWithInt:lstatErrno], @"lstat_errno", nil],
        [NSString stringWithFormat:@"Retained evidence record %@ is present but does not validate; it cannot be cited.", identifier]);
}

/* amend-provenance §5.2 rule 3 / §5.5 (B-14 host branch): a cited state item that does not resolve but whose record is
 * PRESENT or UNREADABLE (or that resolves without derived current state, O-8) -> LEDGER_AUTHORITY_RECONSTRUCTION_FAILED (2). */
- (NSDictionary *)stateItemIntegrityFaultForIdentifier:(NSString *)identifier invariant:(NSString *)invariant
{
    NSString *path=nil; int lstatErrno=0;
    PCEEvidencePresence presence=[self stateItemRecordPresenceForIdentifier:identifier path:&path lstatErrno:&lstatErrno];
    BOOL resolves=([self stateItemForIdentifier:identifier] != nil);
    if (!resolves && presence == PCEEvidencePresenceAbsent) return nil;
    if (resolves && [self currentEntryForStateItemIdentifier:identifier] != nil) return nil;
    return PCEHostFault(@"LEDGER_AUTHORITY_RECONSTRUCTION_FAILED", invariant,
        [NSDictionary dictionaryWithObjectsAndKeys:
            (identifier != nil ? identifier : @""), @"state_item_id",
            (resolves ? @"STATE_ITEM_CURRENT_STATE_MISSING" :
                (presence == PCEEvidencePresencePresent ? @"STATE_ITEM_RECORD_INVALID" : @"STATE_ITEM_RECORD_UNREADABLE")), @"ledger_failure_code",
            (path != nil ? path : @""), @"path",
            [NSNumber numberWithInt:lstatErrno], @"lstat_errno", nil],
        [NSString stringWithFormat:@"Retained state item %@ is present but its authority does not reconstruct.", identifier]);
}

/* The shared EVIDENCE_REFERENCE_NOT_FOUND / EVIDENCE_INVALIDATION_REQUIRES_EVIDENCE ordering (amend-provenance §5.2):
 * emitter first (presence of the cited record), then the latch (L1), then the model verdict. */
- (NSDictionary *)unresolvedEvidenceRefusal:(NSString *)unresolvedIdentifier modelRefusal:(NSDictionary *)modelRefusal
{
    NSDictionary *integrity=[self evidenceIntegrityFaultForUnresolvedIdentifier:unresolvedIdentifier];
    if (integrity != nil) return integrity;
    return [self authorityReadRule:modelRefusal];
}

/* closures O1 step 1 / amend-provenance §5.3: the one implementation of the verification-support selector.  *code receives
 * exactly one of the ten ledger failure codes of the §5.3 table. */
- (BOOL)evidenceReferencesSupportVerification:(NSArray *)evidenceReferences
                            failingIdentifier:(NSString **)failingIdentifier
                                  failureCode:(NSString **)failureCode
{
    NSArray *refs = [self normalisedEvidenceReferences:evidenceReferences];
    NSEnumerator *e; NSString *identifier = nil;
    if (failingIdentifier != NULL) *failingIdentifier=nil;
    if (failureCode != NULL) *failureCode=nil;
    if ([refs count] == 0) {
        if (failureCode != NULL) *failureCode=@"EVIDENCE_REFERENCES_EMPTY";
        return NO;
    }
    e = [refs objectEnumerator];
    while ((identifier = [e nextObject]) != nil) {
        NSDictionary *evidence = [self evidenceForIdentifier:identifier];
        NSString *integrityError = nil;
        if (evidence == nil || ![[evidence objectForKey:@"verificationEligible"] boolValue]) {
            if (failingIdentifier != NULL) *failingIdentifier=identifier;
            if (failureCode != NULL)
                *failureCode=(evidence == nil ? @"EVIDENCE_RECORD_UNRESOLVED_AFTER_PRECHECK" : @"EVIDENCE_NOT_VERIFICATION_ELIGIBLE");
            return NO;
        }
        if (![self evidenceRecordPassesIntegrity:evidence errorCode:&integrityError]) {
            if (failingIdentifier != NULL) *failingIdentifier=identifier;
            if (failureCode != NULL) *failureCode=(integrityError != nil ? integrityError : PCEErrorEvidenceIntegrityFailed);
            return NO;
        }
        /* ADMISSION_CURRENTNESS_PARITY: the header contract says
           "current"; a creation-time verificationEligible snapshot is not
           currentness, so admission applies the same shared derived-authority
           rule every consumer applies. */
        NSDictionary *assessment=[self derivedAuthorityAssessmentForEvidenceIdentifier:identifier premiseBudget:0U];
        if (![[assessment objectForKey:@"current"] boolValue]) {
            if (failingIdentifier != NULL) *failingIdentifier=identifier;
            if (failureCode != NULL) *failureCode=([[assessment objectForKey:@"status"] isEqual:@"PROJECTION_UNAVAILABLE"] ? @"EVIDENCE_STATE_UNAVAILABLE" : @"EVIDENCE_DERIVED_AUTHORITY_NOT_CURRENT");
            return NO;
        }
    }
    return YES;
}

- (BOOL)evidenceReferencesSupportVerification:(NSArray *)evidenceReferences
{
    return [self evidenceReferencesSupportVerification:evidenceReferences failingIdentifier:NULL failureCode:NULL];
}

/* VERIFIED admission inside the ledger (record_state / transition_state).  amend-provenance §5.2 rule 1 ("emitter first, in
 * every capability"): a cited record that is present but corrupt, an unreadable validity projection, a malformed subject
 * binding or a record that vanished after the existence precheck of this same call -> VERIFIED_EVIDENCE_INTEGRITY_FAILED
 * (HOST, 2).  Every other failure (no refs, a non-eligible or invalidated record, subject drift, a non-current derived
 * authority, a stale calibration) is the model's citation: nil, and the caller returns VERIFIED_REQUIRES_EVIDENCE. */
- (NSDictionary *)verificationIntegrityFaultForReferences:(NSArray *)refs failureCode:(NSString *)code failingIdentifier:(NSString *)failing
{
    if (!([code isEqualToString:PCEErrorEvidenceIntegrityFailed] || [code isEqualToString:@"EVIDENCE_STATE_UNAVAILABLE"] ||
          [code isEqualToString:@"SUBJECT_BINDING_MALFORMED"] || [code isEqualToString:@"EVIDENCE_RECORD_UNRESOLVED_AFTER_PRECHECK"]))
        return nil;
    NSString *path=nil;
    (void)[self evidenceRecordPresenceForIdentifier:failing path:&path lstatErrno:NULL];
    return PCEHostFault(@"VERIFIED_EVIDENCE_INTEGRITY_FAILED", @"EVIDENCE_INTEGRITY",
        [NSDictionary dictionaryWithObjectsAndKeys:
            (failing != nil ? failing : @""), @"evidence_identifier", code, @"ledger_failure_code",
            (path != nil ? path : @""), @"path", nil],
        [NSString stringWithFormat:@"Cited evidence %@ failed the ledger's integrity check (%@).", (failing != nil ? failing : @""), code]);
}

/* -1 when the CurrentEvidenceState projection cannot be read, 0 not VALID, 1 VALID. */
- (int)evidenceValidityForIdentifier:(NSString *)evidenceIdentifier
{
    NSDictionary *snapshot; NSString *status; int valid;
    if (![evidenceIdentifier isKindOfClass:[NSString class]] || [evidenceIdentifier length] == 0) return 0;
    snapshot=[self copyCurrentEvidenceStateSnapshotForRead];
    if (snapshot == nil) return -1;
    status=[[snapshot objectForKey:evidenceIdentifier] objectForKey:@"status"];
    valid=([status isKindOfClass:[NSString class]] && [status isEqualToString:@"VALID"]) ? 1 : 0;
    [snapshot release];
    return valid;
}

/* G5C16 RD-14 (amend-final M3.3 item 2a): called by -[PCBinaryLabManager abandonScientificCommitScope].  Drains the
 * declared commits without any receipt or revalidation and resets the authority-read-failure latch.  Durable records stay
 * on disk; the caller names them in abandoned_record_ids. */
- (NSArray *)abandonDeclaredScientificCommits
{
    NSArray *drained=[self drainDeclaredScientificCommits];
    [self resetAuthorityReadFailure];
    return drained;
}

- (void)setOwnerMutationTransaction:(NSString *)transaction lineage:(NSString *)lineage capability:(NSString *)capability
{
    if (_ownerMutationTransaction!=transaction) { [_ownerMutationTransaction release]; _ownerMutationTransaction=[transaction copy]; }
    if (_ownerMutationLineage!=lineage) { [_ownerMutationLineage release]; _ownerMutationLineage=[lineage copy]; }
    if (_ownerMutationCapability!=capability) { [_ownerMutationCapability release]; _ownerMutationCapability=[capability copy]; }
}

- (void)declareScientificCommit:(NSString *)recordIdentifier
{
    if (![recordIdentifier isKindOfClass:[NSString class]] || [recordIdentifier length]==0U) return;
    if (_declaredScientificCommits==nil) _declaredScientificCommits=[[NSMutableArray alloc] init];
    [_declaredScientificCommits addObject:recordIdentifier];
}

/* G5C16 A.3: the declared commits since the last drain, without draining them (an emitter compares two snapshots to
 * declare what one call committed). */
- (NSArray *)declaredScientificCommitsSnapshot
{
    return (_declaredScientificCommits != nil ? [NSArray arrayWithArray:_declaredScientificCommits] : [NSArray array]);
}

- (void)declareDerivedPath:(NSString *)path
{
    if (![path isKindOfClass:[NSString class]] || ![path isAbsolutePath]) return;
    if (_declaredDerivedPaths==nil) _declaredDerivedPaths=[[NSMutableArray alloc] init];
    [_declaredDerivedPaths addObject:path];
}

- (NSArray *)declaredDerivedPathsSnapshot
{ return (_declaredDerivedPaths!=nil ? [NSArray arrayWithArray:_declaredDerivedPaths] : [NSArray array]); }

- (NSDictionary *)result:(NSDictionary *)result addingCallEffectsSinceRecords:(NSUInteger)records paths:(NSUInteger)paths
{
    NSArray *ids=[self declaredScientificCommitsSnapshot], *derived=[self declaredDerivedPathsSnapshot];
    NSMutableArray *known=[NSMutableArray array];
    if ([[result objectForKey:@"ok"] boolValue] || PCRefusalProvenanceOf(result)!=PC_PROV_HOST) return result;
    if ([ids count]>records) [known addObjectsFromArray:[ids subarrayWithRange:NSMakeRange(records,[ids count]-records)]];
    if ([derived count]>paths) [known addObjectsFromArray:[derived subarrayWithRange:NSMakeRange(paths,[derived count]-paths)]];
    return ([known count]>0U ? PCRefusalAddingKnownEffects(result,known,YES) : result);
}

- (NSArray *)drainDeclaredScientificCommits
{
    NSArray *drained=(_declaredScientificCommits!=nil ? [NSArray arrayWithArray:_declaredScientificCommits] : [NSArray array]);
    [_declaredScientificCommits removeAllObjects];
    [_declaredDerivedPaths removeAllObjects];
    return drained;
}

- (void)dealloc
{
    [_ownerMutationTransaction release];
    [_ownerMutationLineage release];
    [_ownerMutationCapability release];
    [_authorityReadFailure release];
    [_authorityReadFailurePath release];
    [_immutableEvidenceProofs release];   /* G5C12 N-1 */
    [_declaredScientificCommits release];
    [_declaredDerivedPaths release];
    [_currentEvidenceStateReadCache release];
    [_currentEvidenceStateReadCacheIdentity release];
    [_authorityRecoveryRecords release];
    [self clearAuthorityReadScopeMemo];
    [_authorityReadScopeThread release];
    [_currentEvidenceStateProvenIdentity release];
    [_scientificCorrectionCue release];
    [_scientificCorrectionWitnesses release];
    [_scientificCorrectionDirectoryIdentity release];
    [_scientificCorrectionTransitionMark release];
    [_scientificCorrectionPending release];
    [_storageRoot release];
    [_investigationIdentifier release];
    [_taskIdentifier release];
    [_freshnessEpochs release];
    [super dealloc];
}

- (void)setFreshnessEpochs:(NSDictionary *)epochs
{
    NSDictionary *copy=([epochs isKindOfClass:[NSDictionary class]] ? [epochs copy] : nil);
    [_freshnessEpochs release];
    _freshnessEpochs=copy;
}

@end
