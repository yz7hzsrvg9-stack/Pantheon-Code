#include "../Stage16/PCAcquisitionCore.h"   /* A3: acquisition safety lives in the acquisition core */
#import "PCEpistemicRecordStore.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCEpistemicLedger.h"
@interface PCEpistemicLedger (PCEOIncompleteProjection)
- (void)markIncompleteProjectionForSettlement;
- (BOOL)hasIncompleteScientificMutation;
@end
#import "PCEpistemicConsequenceCore.h"
#import "PCEvidenceIntegrityCore.h"   /* verdicts, ordinal selection, retired-status rule: moved from the consequence core */
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include "../Stage16/PCFaultPoint.h"   /* IR1 R-05: Debug-only named fault points; ((void)0) in Release */
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#import "PCRefusalDeclaration.h"      /* G5C16 R3/RD-6: the one constructor of a declared refusal */

/* ACQ_ROUTE_EXHAUSTION_SHARED_REGISTRY — these functions are implemented by
 * PCBinaryLabManager.m so route authority is checked against the exact same
 * compiler qualification registry and semantic fingerprint logic that minted
 * the underlying per-contract acquisition-capability evidence. */
extern NSString *PCBinaryLabQualifiedBackendRegistryFingerprint(void);
extern BOOL PCBinaryLabEvidenceTypeHasQualifiedBackendForPlatform(NSString *evidenceType, NSString *osFamily, NSString *architecture);
@interface PCEpistemicRecordStore (BlockingAuthorityPrivate)
- (NSDictionary *)qualifyUnifiedResolutionBasis:(NSDictionary *)basis
                              gapIdentifier:(NSString *)gapID
                                    question:(NSString *)question
                              gapClaimClass:(NSString *)gapClaimClass
                                 environment:(NSString *)environment
                          evidenceReferences:(NSArray *)evidenceReferences
                        allowedDispositions:(NSArray *)allowedDispositions;
/* G5C7 consequence propagation (PCEpistemicConsequenceCore owns every decision). */
- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence;
- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier records:(NSArray *)records ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence;
- (NSString *)resolvedVerdictNameForGap:(NSDictionary *)gap;
- (BOOL)hypothesisLedgerFactsForState:(NSString *)stateID matchRecord:(NSDictionary *)record successorState:(NSString *)successorState;
- (NSDictionary *)projectHypothesisRecordIntoLedger:(NSDictionary *)record
                      successorHypothesisIdentifier:(NSString *)successorHypothesisIdentifier
                                            creator:(NSString *)creator;
@end

/* G5C7 HYPOTHESIS_LIFECYCLE refusal text: one statement per core decision. */
static NSString *PCEOHypothesisLifecycleMessage(pcec_hyp_check check)
{
    switch (check) {
    case PCEC_HYP_CREATE_MATURITY_INVALID: return @"A new hypothesis cannot be created SUPERSEDED: record it, then revise it to SUPERSEDED naming an existing distinct successor.";
    case PCEC_HYP_SUPERSESSION_SUCCESSOR_REQUIRED: return @"SUPERSEDED requires successor_hypothesis_id naming an existing, distinct hypothesis.";
    case PCEC_HYP_OK: break;
    }
    return @"The hypothesis lifecycle transition is not admissible.";
}

/* PLIST_READER_FAMILY (orchestrator copy of the ledger reader):
 * single read buffer (no second autoreleased dataWithData: copy) and the same
 * 32 MiB authority-plist ceiling; an oversize retained plist fails closed as
 * unreadable instead of being materialised on the 32-bit host. */
static const unsigned long long PCEOMaximumAuthorityPlistBytes = 32ULL * 1024ULL * 1024ULL;

static NSData *PCEOReadBoundRegularFileWithStat(NSString *path, struct stat *boundStat)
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
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        return nil;
    }
    targetBytes = (unsigned long long)opened.st_size;
    if (targetBytes > PCEOMaximumAuthorityPlistBytes) {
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
        opened.st_size != after.st_size || (boundStat!=NULL && (opened.st_mtimespec.tv_sec != after.st_mtimespec.tv_sec ||
        opened.st_mtimespec.tv_nsec != after.st_mtimespec.tv_nsec || opened.st_ctimespec.tv_sec != after.st_ctimespec.tv_sec ||
        opened.st_ctimespec.tv_nsec != after.st_ctimespec.tv_nsec)) || totalRead != targetBytes) {
        (void)close(descriptor);
        return nil;
    }
    if (boundStat!=NULL && (lstat([path fileSystemRepresentation], &before)!=0 || !S_ISREG(before.st_mode) ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mode!=after.st_mode || before.st_size!=after.st_size ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec)) { (void)close(descriptor); return nil; }
    (void)close(descriptor);
    if (boundStat!=NULL) *boundStat=after;
    return data;
}

static NSData *PCEOReadBoundRegularFile(NSString *path) { return PCEOReadBoundRegularFileWithStat(path,NULL); }

static NSDictionary *PCEOReadBoundDictionaryPropertyList(NSString *path)
{
    NSData *data = PCEOReadBoundRegularFile(path);
    id propertyList;
    if (data == nil) return nil;
    propertyList = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([propertyList isKindOfClass:[NSDictionary class]] ? propertyList : nil);
}

static NSString *PCEODataSHA256(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex=[NSMutableString string];
    if (![data isKindOfClass:[NSData class]] || [data length]>PCEOMaximumAuthorityPlistBytes) return nil;
    if (CC_SHA256([data bytes],(CC_LONG)[data length],digest)==NULL) return nil;
    for (unsigned int i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) [hex appendFormat:@"%02x",(unsigned int)digest[i]];
    return hex;
}

/* The writer publishes exactly these bytes; the caller witnesses those same
 * bytes after the write, including any intervening mutation.  The scoped,
 * thread-local context preserves the ordinary writeRecord override and hooks. */
typedef struct { id record; NSData *bytes; } PCEORecordWriteWitness;
static pthread_key_t PCEORecordWriteWitnessKey;
static pthread_once_t PCEORecordWriteWitnessOnce=PTHREAD_ONCE_INIT;
static int PCEORecordWriteWitnessKeyStatus=-1;
static void PCEORecordWriteWitnessKeyInit(void)
{
    PCEORecordWriteWitnessKeyStatus=pthread_key_create(&PCEORecordWriteWitnessKey,NULL);
}
static PCEORecordWriteWitness *PCEOCurrentRecordWriteWitness(void)
{
    if (pthread_once(&PCEORecordWriteWitnessOnce,PCEORecordWriteWitnessKeyInit)!=0 || PCEORecordWriteWitnessKeyStatus!=0) return NULL;
    return (PCEORecordWriteWitness *)pthread_getspecific(PCEORecordWriteWitnessKey);
}
static BOOL PCEOSetCurrentRecordWriteWitness(PCEORecordWriteWitness *witness)
{
    if (pthread_once(&PCEORecordWriteWitnessOnce,PCEORecordWriteWitnessKeyInit)!=0 || PCEORecordWriteWitnessKeyStatus!=0) return NO;
    return pthread_setspecific(PCEORecordWriteWitnessKey,witness)==0;
}

static NSString *PCEOReconciliationFileFingerprint(NSString *path, NSData *expectedBytes)
{
    NSData *data=PCEOReadBoundRegularFile(path);
    return (expectedBytes!=nil && [expectedBytes isEqualToData:data] ? PCEODataSHA256(data) : nil);
}


/* IR1 D-04: see PCERecordDirectoryListing (PCEpistemicLedger.m); same rule for the Orchestrator's record families. */
static NSArray *PCEORecordDirectoryListing(NSString *root)
{
    struct stat st;
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U) return nil;
    if (lstat([root fileSystemRepresentation], &st) != 0) return (errno == ENOENT ? [NSArray array] : nil);
    if (!S_ISDIR(st.st_mode)) return nil;
    return [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL];
}

static BOOL PCEOIsAuthorityRecordName(NSString *file)
{
    return [file isKindOfClass:[NSString class]] && ![file hasPrefix:@"."] && [[file pathExtension] isEqualToString:@"plist"];
}

static NSDictionary *PCEOResult(NSString *action, NSDictionary *payload)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        (action != nil ? action : @"epistemic_orchestration"), @"action",
        (payload != nil ? payload : [NSDictionary dictionary]), @"result", nil];
}

/* G5C16 R3 / RD-6 (provenance A.2 as amended by amend-provenance §3.2): the Epistemic Orchestrator's refusal family.  Thin
 * wrappers over PCRefusalDeclaration.h that supply the emitter (guards.tsv authority vocabulary EPISTEMIC_ORCHESTRATOR).
 * Provenance and disposition are enum literals at every call site (G1); there is no other way to build a refusal here. */
static NSString *const PCEOEmitter = @"EPISTEMIC_ORCHESTRATOR";

static NSDictionary *PCEOModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(PCEOEmitter, code, provenance, disposition,
        (message != nil ? message : @"Epistemic orchestration error"));
}

static NSDictionary *PCEOHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(PCEOEmitter, code, invariant, facts, (message != nil ? message : @"Epistemic orchestration host fault"));
}

/* A host fault after this call wrote durable state (provenance A.3): DECLARED with record ids, ROLLED_BACK only with
 * host_facts.rollback_proof, otherwise UNKNOWN; NONE when nothing durable was written. */
static NSDictionary *PCEOHostFaultWithMutation(NSString *code, NSString *invariant, NSDictionary *facts, int mutation,
                                               NSArray *records, NSString *message)
{
    return PCRefusalHostWithMutation(PCEOEmitter, code, invariant, facts, mutation, records,
        (message != nil ? message : @"Epistemic orchestration host fault"));
}

/* A model refusal returned after this call intentionally committed the listed records (provenance A.3). */
static NSDictionary *PCEODeclaredRefusal(NSString *code, int provenance, int disposition, NSArray *records, NSString *message)
{
    return PCRefusalDeclared(PCEOEmitter, code, provenance, disposition, records,
        (message != nil ? message : @"Epistemic orchestration error"));
}

/* The message of a declared refusal without its "CODE: " prefix (to re-declare an inner refusal with its own text). */
static NSString *PCEOMessageOf(NSDictionary *refusal)
{
    NSString *code=[refusal objectForKey:@"code"];
    NSString *error=[refusal objectForKey:@"error"];
    NSString *prefix;
    if (![error isKindOfClass:[NSString class]]) return nil;
    if (![code isKindOfClass:[NSString class]]) return error;
    prefix=[NSString stringWithFormat:@"%@: ", code];
    return ([error hasPrefix:prefix] ? [error substringFromIndex:[prefix length]] : error);
}

/* host_facts for an orchestrator site: a stage plus the identifier/path it names (never model prose). */
static NSDictionary *PCEOFacts(NSString *stage, NSString *key, id value)
{
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
    if ([key isKindOfClass:[NSString class]] && value != nil) [facts setObject:value forKey:key];
    return facts;
}

/* G5C16 row 29 (O-25): the same facts plus the offending `field` (as the O-23 site carries) */
static NSDictionary *PCEOFactsWithField(NSDictionary *facts, NSString *field)
{
    NSMutableDictionary *out=[NSMutableDictionary dictionaryWithDictionary:facts];
    [out setObject:(field != nil ? field : @"") forKey:@"field"];
    return out;
}

/* G5C16 G1: the hypothesis-lifecycle refusal of each core decision, as literal codes (the core's code strings are the
 * same names; PCEpistemicConsequenceCore.c PCECHypothesisCheckCode).  MODEL_CHOICE except the creation maturity (input). */
static NSDictionary *PCEOHypothesisLifecycleRefusal(pcec_hyp_check check)
{
    NSString *message=PCEOHypothesisLifecycleMessage(check);
    switch (check) {
    case PCEC_HYP_CREATE_MATURITY_INVALID:
        return PCEOModelRefusal(@"HYPOTHESIS_CREATION_MATURITY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, message);
    case PCEC_HYP_SUPERSESSION_SUCCESSOR_REQUIRED:
        return PCEOModelRefusal(@"HYPOTHESIS_SUPERSESSION_SUCCESSOR_REQUIRED", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, message);
    case PCEC_HYP_OK: break;
    }
    /* an undefined core decision is Pantheon's defect, never the model's (A3 R3: was the retired "hypothesis retired requires reopen" refusal) */
    return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_LIFECYCLE_DECISION_DEFINED", PCEOFacts(@"HYPOTHESIS_LIFECYCLE", @"check", [NSNumber numberWithInt:(int)check]), message);
}

/* V3.5.3 STRUCTURED_GAP_ASSERTION_REMEDIATION.
 * A gap-resolution validator knows exactly which host-minted assertion is
 * required for the attempted disposition.  Expose that as machine-owned
 * recovery state instead of leaving the model to infer it from prose. */
/* A3 R3 (G2): the canonical record of a RESOLVED gap the model gave no basis for.  The disposition settles no proposition verdict
 * (PCEIResolvedVerdictForDisposition maps it to NONE), it cites no evidence (PCEpistemicGapResolutionUncited) and says so. */
static NSDictionary *PCEOUncitedResolutionBasis(void)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:@"RESOLVED_WITHOUT_CITED_BASIS",@"disposition",[NSArray array],@"evidence_refs",
        @"Resolved by the model without a cited basis; recorded by Pantheon as information.",@"rationale",[NSNumber numberWithBool:YES],@"host_recorded",nil];
}

static NSString *PCEORequiredResolutionAssertionForDisposition(NSString *disposition)
{
    NSString *normal=([disposition isKindOfClass:[NSString class]]
        ? [disposition uppercaseString] : @"");
    if ([normal isEqualToString:@"QUESTION_ANSWERED"]) return @"AFFIRM_PROPOSITION";
    if ([normal isEqualToString:@"QUESTION_FALSIFIED"]) return @"FALSIFY_PROPOSITION";
    if ([normal isEqualToString:@"DISPOSITIVE_EVIDENCE"]) return @"AFFIRM_OR_FALSIFY_PROPOSITION";
    if ([normal isEqualToString:@"SUPERSEDED_BY_PROVED_BOUNDARY"] ||
        [normal isEqualToString:@"SUPERSEDED_BY_EVIDENCE"] ||
        [normal isEqualToString:@"INAPPLICABLE_WITH_EVIDENCE"] ||
        [normal isEqualToString:@"EXTERNAL_INPUT_REQUIRED"] ||
        [normal isEqualToString:@"NONDISCRIMINATING_EVIDENCE"])
        return @"NO_PROPOSITION_VERDICT";
    return @"";
}

static NSDictionary *PCEOResolutionAssertionQualificationRequired(void)
{
    return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_AUTHORITY_ASSERTION_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
        @"The cited authority’s resolution assertion does not match the supplied disposition. Correct the disposition or omit the incompatible authority citation; a resolution may be recorded without a qualification record.");
}

/* A post-commit stage failure (authority committed, a later persistence stage failed): HOST, 2, DECLARED with the committed
 * record (provenance A.1 / amend-provenance §8 finding 25; PD-3(b) EPISTEMIC_PARTIAL_COMMIT).  The invariant names the
 * stage; the existing truth keys are kept. */
static NSDictionary *PCEOAuthorityCommittedError(NSString *message, NSString *stage, NSString *identifier)
{
    NSString *stageName=(stage != nil ? stage : @"UNKNOWN");
    NSArray *records=(([identifier isKindOfClass:[NSString class]] && [identifier length] > 0U)
        ? [NSArray arrayWithObject:identifier] : [NSArray array]);
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObject:stageName forKey:@"partial_commit_stage"];
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"authority_committed",
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        stageName, @"partial_commit_stage", nil];
    if ([records count] > 0U) {
        [facts setObject:identifier forKey:@"committed_identifier"];
        [extras setObject:identifier forKey:@"committed_identifier"];
    }
    return PCRefusalWithExtras(PCRefusalPartialCommit(PCEOEmitter, @"EPISTEMIC_PARTIAL_COMMIT", stageName, records, facts,
        (message != nil ? message : @"Epistemic authority committed before a later persistence failure.")), extras);
}

static NSDictionary *PCEOProjectionFailureWithEffects(PCEpistemicLedger *ledger, NSDictionary *inner, NSString *revision, NSUInteger recordsBefore, NSUInteger pathsBefore)
{
    [ledger markIncompleteProjectionForSettlement];
    NSArray *ids=[ledger declaredScientificCommitsSnapshot], *paths=[ledger declaredDerivedPathsSnapshot];
    NSMutableArray *known=[NSMutableArray array]; NSDictionary *fault=inner;
    if ([revision isKindOfClass:[NSString class]] && [revision length]>0U) [known addObject:revision];
    if ([ids count]>recordsBefore) [known addObjectsFromArray:[ids subarrayWithRange:NSMakeRange(recordsBefore,[ids count]-recordsBefore)]];
    if ([paths count]>pathsBefore) [known addObjectsFromArray:[paths subarrayWithRange:NSMakeRange(pathsBefore,[paths count]-pathsBefore)]];
    if (PCRefusalProvenanceOf(inner)!=PC_PROV_HOST || !PCRefusalDeclarationIsComplete(inner,NULL))
        fault=PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_PROJECTION_COMPLETE",
            PCEOFacts(@"PROJECT_HYPOTHESIS",@"revision_id",revision),PC_MUT_UNKNOWN,nil,
            @"The hypothesis revision was retained, but its ledger projection could not be completed.");
    return PCRefusalAddingKnownEffects(fault,known,YES);
}

/* An unpublished pointer replacement permits cleanup only after the
 * prior control and record removal are proven. Unknown removal is not retry-safe. */
static NSDictionary *PCEOPointerNotCommittedError(NSString *message, NSString *stage, NSString *uncommittedIdentifier,
                                                  NSString *rollbackProof)
{
    NSString *stageName=(stage != nil ? stage : @"UNKNOWN");
    BOOL proven=([rollbackProof isKindOfClass:[NSString class]] && [rollbackProof length] > 0U);
    BOOL named=([uncommittedIdentifier isKindOfClass:[NSString class]] && [uncommittedIdentifier length] > 0U);
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObject:stageName forKey:@"commit_failure_stage"];
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO], @"authority_committed",
        [NSNumber numberWithBool:NO], @"partial_commit",
        [NSNumber numberWithBool:(proven && named)], @"retry_safe",
        stageName, @"commit_failure_stage", nil];
    if (named) {
        [facts setObject:uncommittedIdentifier forKey:@"uncommitted_identifier"];
        [extras setObject:uncommittedIdentifier forKey:@"uncommitted_identifier"];
    }
    if (proven) [facts setObject:rollbackProof forKey:@"rollback_proof"];
    return PCRefusalWithExtras(PCEOHostFaultWithMutation(@"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED", @"CURRENT_AUTHORITY_POINTER_DURABLE",
        facts, (proven && named ? PC_MUT_ROLLED_BACK : PC_MUT_UNKNOWN), (proven && named ? [NSArray arrayWithObject:uncommittedIdentifier] : nil),
        (message != nil ? message : @"The new record was not committed because current authority could not be persisted.")), extras);
}

static BOOL PCEONonEmptyString(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    return ([[value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] > 0U);
}

static BOOL PCEOTestRevalidationDisposition(id value)
{
    if (!PCEONonEmptyString(value)) return NO;
    return [[NSSet setWithObjects:@"REVALIDATED",@"DOWNGRADED",@"REDUNDANT",@"INVALIDATED",nil] containsObject:[value uppercaseString]];
}

/* Retained ordinals are canonical positive uint32 integers. Do not
 * coerce floats, booleans, negative values or oversized retained numbers. */
static BOOL PCEOPositiveOrdinal(id value, unsigned int *ordinal)
{
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFNumberGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)value)) return NO;
    long long number=[value longLongValue];
    if (number<=0 || (unsigned long long)number>(unsigned long long)UINT_MAX) return NO;
    if (ordinal!=NULL) *ordinal=(unsigned int)number;
    return YES;
}

/* R2R sibling hardening: retained identifiers are authority-bearing path
 * components.  A plist string is not sufficient authority to reconstruct a
 * path; require one safe last component and re-prove containment when reading. */
static BOOL PCEOValidRetainedIdentifier(id value)
{
    if (!PCEONonEmptyString(value)) return NO;
    NSString *identifier=(NSString *)value;
    if ([identifier hasPrefix:@"."] || ![[identifier lastPathComponent] isEqualToString:identifier]) return NO;
    if ([identifier isEqualToString:@"."] || [identifier isEqualToString:@".."]) return NO;
    return YES;
}

static NSString *PCEOExistingContainedPath(NSString *root, NSString *relativeComponent)
{
    if (!PCEONonEmptyString(root) || !PCEONonEmptyString(relativeComponent) || [relativeComponent hasPrefix:@"/"]) return nil;
    NSString *resolvedRoot=[[root stringByStandardizingPath] stringByResolvingSymlinksInPath];
    NSString *candidate=[[root stringByAppendingPathComponent:relativeComponent] stringByStandardizingPath];
    if (![[NSFileManager defaultManager] fileExistsAtPath:candidate]) return nil;
    NSString *resolvedCandidate=[candidate stringByResolvingSymlinksInPath];
    NSString *prefix=[resolvedRoot hasSuffix:@"/"] ? resolvedRoot : [resolvedRoot stringByAppendingString:@"/"];
    if (![resolvedCandidate hasPrefix:prefix]) return nil;
    return resolvedCandidate;
}

static NSString *PCEOExistingRetainedPlistPath(NSString *root, id identifier)
{
    if (!PCEOValidRetainedIdentifier(identifier)) return nil;
    return PCEOExistingContainedPath(root,[NSString stringWithFormat:@"%@.plist",(NSString *)identifier]);
}

static NSString *PCEOChangedNamedWitness(NSArray *witnesses)
{
    for (NSDictionary *witness in witnesses) {
        NSString *path=[witness objectForKey:@"path"], *resolved=PCEOExistingRetainedPlistPath([witness objectForKey:@"root"],[witness objectForKey:@"identifier"]);
        NSData *data=[witness objectForKey:@"stat"], *parentData=[witness objectForKey:@"parentStat"]; struct stat old, now, parentOld, parentNow;
        if (![data isKindOfClass:[NSData class]] || [data length]!=sizeof(old) || ![parentData isKindOfClass:[NSData class]] || [parentData length]!=sizeof(parentOld) || ![resolved isEqual:path]) return path;
        memcpy(&old,[data bytes],sizeof(old));
        memcpy(&parentOld,[parentData bytes],sizeof(parentOld));
        if (lstat([[path stringByDeletingLastPathComponent] fileSystemRepresentation],&parentNow)!=0 || !S_ISDIR(parentNow.st_mode) || parentNow.st_dev!=parentOld.st_dev || parentNow.st_ino!=parentOld.st_ino) return path;
        if (lstat([path fileSystemRepresentation],&now)!=0 || !S_ISREG(now.st_mode) || now.st_dev!=old.st_dev || now.st_ino!=old.st_ino || now.st_mode!=old.st_mode || now.st_size!=old.st_size ||
            now.st_mtimespec.tv_sec!=old.st_mtimespec.tv_sec || now.st_mtimespec.tv_nsec!=old.st_mtimespec.tv_nsec || now.st_ctimespec.tv_sec!=old.st_ctimespec.tv_sec || now.st_ctimespec.tv_nsec!=old.st_ctimespec.tv_nsec) return path;
    }
    return nil;
}

static NSArray *PCEONormalisedStringArray(id value)
{
    if (value == nil) return [NSArray array];
    if (![value isKindOfClass:[NSArray class]]) return nil;
    NSMutableArray *out = [NSMutableArray array];
    NSEnumerator *e = [value objectEnumerator];
    id item = nil;
    while ((item = [e nextObject]) != nil) {
        if (!PCEONonEmptyString(item)) return nil;
        if (![out containsObject:item]) [out addObject:item];
    }
    return out;
}

NSArray *PCEpistemicRevisionEvidenceProjection(id evidenceReferences, id dispositions)
{
    if (![evidenceReferences isKindOfClass:[NSArray class]] || ![dispositions isKindOfClass:[NSArray class]]) return nil;
    NSArray *refs=PCEONormalisedStringArray(evidenceReferences);
    if (refs==nil) return nil;
    NSMutableArray *result=[NSMutableArray arrayWithArray:refs];
    for (id disposition in dispositions) {
        if (![disposition isKindOfClass:[NSDictionary class]]) return nil;
        id kind=[disposition objectForKey:@"disposition"];
        if (![kind isKindOfClass:[NSString class]]) return nil;
        if (![[kind uppercaseString] isEqualToString:@"RESOLVED_BY_THIS_EVIDENCE"]) continue;
        NSArray *cited=PCEONormalisedStringArray([disposition objectForKey:@"evidence_refs"]);
        if (cited==nil) return nil;
        for (NSString *ref in cited) if (![result containsObject:ref]) [result addObject:ref];
    }
    return result;
}

NSArray *PCEpistemicRevisionQuestionProjection(id questions, id dispositions, id previousEntries)
{
    if (![questions isKindOfClass:[NSArray class]] || ![dispositions isKindOfClass:[NSArray class]]) return nil;
    NSArray *normal=PCEONormalisedStringArray(questions);
    if (normal==nil) return nil;
    NSMutableArray *result=[NSMutableArray arrayWithArray:normal];
    for (id disposition in dispositions) {
        if (![disposition isKindOfClass:[NSDictionary class]]) return nil;
        id order=[disposition objectForKey:@"statement_order"];
        if (order==nil) continue;
        if (![order isKindOfClass:[NSString class]] || (![[order uppercaseString] isEqualToString:@"OPEN_THEN_DISPOSITION"] && ![[order uppercaseString] isEqualToString:@"DISPOSITION_THEN_OPEN"])) return nil;
        if (![[order uppercaseString] isEqualToString:@"OPEN_THEN_DISPOSITION"]) continue;
        if (![previousEntries isKindOfClass:[NSArray class]]) return nil;
        id qid=[disposition objectForKey:@"open_question_id"];NSDictionary *found=nil;
        for (id entry in previousEntries) {
            if (![entry isKindOfClass:[NSDictionary class]]) return nil;
            if ([[entry objectForKey:@"openQuestionIdentifier"] isEqual:qid]) { if (found!=nil) return nil; found=entry; }
        }
        id question=[found objectForKey:@"question"];
        if (!PCEONonEmptyString(qid) || !PCEONonEmptyString(question)) return nil;
        [result removeObject:question];
    }
    return result;
}

/* MATERIAL_AVENUE_GAP_BINDING: an avenue id is an opaque task-contract
 * identifier (for example "target-native"), never prose. Allocation-free. */
static BOOL PCEOMaterialAvenueIdentifierValid(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *string=(NSString *)value;
    unsigned int length=(unsigned int)[string length];
    unsigned int i;
    if (length==0U || length>64U) return NO;
    for (i=0U; i<length; i++) {
        unichar c=[string characterAtIndex:i];
        if (!((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') || c=='.' || c=='_' || c=='-')) return NO;
    }
    return YES;
}

/* Canonical binding projection: GAP id -> sorted avenue ids, for material gaps
 * only.  Used solely so that a binding-only delta is not absorbed by the
 * scientific no-change shortcut; it is not scientific or progress authority. */
static NSString *PCEOMaterialAvenueBindingFingerprintForRecord(NSDictionary *record)
{
    NSArray *gaps=([[record objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]] ? [record objectForKey:@"evidenceGaps"] : [NSArray array]);
    NSMutableArray *rows=[NSMutableArray array];
    NSEnumerator *enumerator=[gaps objectEnumerator];
    NSDictionary *gap=nil;
    while ((gap=[enumerator nextObject])!=nil) {
        if (![gap isKindOfClass:[NSDictionary class]] || ![[gap objectForKey:@"material"] boolValue]) continue;
        NSArray *ids=[gap objectForKey:@"material_avenue_ids"];
        if (![ids isKindOfClass:[NSArray class]] || [ids count]==0U || ![[gap objectForKey:@"id"] isKindOfClass:[NSString class]]) continue;
        [rows addObject:[NSString stringWithFormat:@"%@=%@",[gap objectForKey:@"id"],[[ids sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","]]];
    }
    [rows sortUsingSelector:@selector(compare:)];
    return [rows componentsJoinedByString:@";"];
}

/* retained-state delta helpers.  Persisted control-plane state is the
 * authoritative base.  A model successor object is a delta: omission preserves
 * the retained value; explicit supplied values remain subject to the transition
 * validators.  This prevents nil/false/string-default serializer drift from
 * becoming either new authority or a liveness failure. */
static id PCEORetainedValueOrSubmittedValue(NSDictionary *submitted, NSDictionary *retained, NSString *key)
{
    id value = [submitted objectForKey:key];
    if (value != nil) return value;
    return (retained != nil ? [retained objectForKey:key] : nil);
}

static BOOL PCEOValidatedBoolValue(id value, BOOL defaultValue, BOOL *valid)
{
    if (valid != NULL) *valid = YES;
    if (value == nil) return defaultValue;
    if (![value isKindOfClass:[NSNumber class]]) {
        if (valid != NULL) *valid = NO;
        return defaultValue;
    }
    return [(NSNumber *)value boolValue];
}

static BOOL PCEORetainedBoolOrSubmittedBool(NSDictionary *submitted, NSDictionary *retained, NSString *key, BOOL *valid)
{
    id value = [submitted objectForKey:key];
    if (value == nil && retained != nil) value = [retained objectForKey:key];
    return PCEOValidatedBoolValue(value, NO, valid);
}

static BOOL PCEOValidFrameworkAdequacy(id value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSString *state = [(NSString *)value uppercaseString];
    return ([state isEqualToString:@"ADEQUATE"] ||
            [state isEqualToString:@"INADEQUATE"] ||
            [state isEqualToString:@"RECONCEPTUALIZING"]);
}

/* Rev6 V6 (W4EPI-06): framework adequacy is the model's assessment.  The control record carries NOT_ASSESSED until a reconciliation
 * states one; the host never writes ADEQUATE or RECONCEPTUALIZING on the model's behalf (initial control, a new framework, recovery). */
static BOOL PCEOValidControlFrameworkAdequacy(id value)
{
    return PCEOValidFrameworkAdequacy(value) ||
        ([value isKindOfClass:[NSString class]] && [[(NSString *)value uppercaseString] isEqualToString:@"NOT_ASSESSED"]);
}

static BOOL PCEOEmptyOrValidRetainedIdentifier(id value)
{
    return ([value isKindOfClass:[NSString class]] &&
        ([(NSString *)value length]==0U || PCEOValidRetainedIdentifier(value)));
}

/* One status vocabulary for both authoritative writes and durable reads.  An
 * accepted status must always survive the next current-record load. */
static NSArray *PCEOEvidenceGapStatusVocabulary(void)
{
    return [NSArray arrayWithObjects:@"OPEN",@"ACQUISITION_PLANNED",@"EXTERNAL_REQUIRED",@"RESOLVED",@"ABANDONED",nil];
}

static BOOL PCEOValidReconciliationImpact(NSDictionary *record)
{
    id impact=[record objectForKey:@"impact"];
    if (![impact isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *keys=[NSArray arrayWithObjects:@"hypotheses_strengthened",@"hypotheses_weakened",@"hypotheses_unchanged",
        @"hypotheses_reopened",@"hypotheses_superseded",@"hypotheses_disproved",nil];
    for (NSString *key in keys) if (PCEONormalisedStringArray([impact objectForKey:key])==nil) return NO;
    id frontier=[record objectForKey:@"nextFrontier"], entries=[record objectForKey:@"nextFrontierEntries"];
    if (frontier!=nil && PCEONormalisedStringArray(frontier)==nil) return NO;
    if (entries!=nil) {
        if (![entries isKindOfClass:[NSArray class]]) return NO;
        NSMutableSet *seen=[NSMutableSet set];
        NSArray *classes=[NSArray arrayWithObjects:@"MATERIAL_CANDIDATE",@"OPTIONAL_FUTURE",@"ACCOUNTED_BY_RETAINED_WORK",@"SUPERSEDED_BY_EVIDENCE",nil];
        for (id entry in entries) {
            if (![entry isKindOfClass:[NSDictionary class]]) return NO;
            id identifier=[entry objectForKey:@"frontierEntryIdentifier"], classification=[entry objectForKey:@"classification"];
            if (!PCEOValidRetainedIdentifier(identifier) || ![identifier hasPrefix:@"NF-"] || [seen containsObject:identifier] || !PCEONonEmptyString([entry objectForKey:@"description"]) ||
                ![classification isKindOfClass:[NSString class]] || ![classes containsObject:[classification uppercaseString]] || PCEONormalisedStringArray([entry objectForKey:@"accountedByIdentifiers"])==nil) return NO;
            [seen addObject:identifier];
        }
    }
    return YES;
}

static BOOL PCEOValidBreadthRecord(NSDictionary *record, NSString *expectedIdentifier)
{
    if (![record isKindOfClass:[NSDictionary class]] || !PCEOValidRetainedIdentifier(expectedIdentifier) ||
        ![[record objectForKey:@"breadthReconciliationIdentifier"] isEqualToString:expectedIdentifier]) return NO;
    NSArray *coverage=[record objectForKey:@"sourceCoverage"];
    NSArray *gaps=[record objectForKey:@"evidenceGaps"];
    if (![coverage isKindOfClass:[NSArray class]] || ![gaps isKindOfClass:[NSArray class]]) return NO;
    NSArray *coverageStates=[NSArray arrayWithObjects:@"UNASSESSED",@"PLANNED",@"SEARCHED",@"RETAINED",@"EXHAUSTED",@"NOT_AVAILABLE",@"NOT_RELEVANT",nil];
    NSEnumerator *ce=[coverage objectEnumerator]; NSDictionary *item=nil;
    while ((item=[ce nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"source_class"]) ||
            ![[item objectForKey:@"status"] isKindOfClass:[NSString class]] ||
            ![coverageStates containsObject:[[(NSString *)[item objectForKey:@"status"] uppercaseString] description]] ||
            ![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ||
            PCEONormalisedStringArray([item objectForKey:@"evidence_refs"])==nil ||
            ([item objectForKey:@"framework_dimension_ids"]!=nil && PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"])==nil)) return NO;
    }
    NSArray *gapStates=PCEOEvidenceGapStatusVocabulary();
    NSEnumerator *ge=[gaps objectEnumerator];
    while ((item=[ge nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"id"]) ||
            !PCEONonEmptyString([item objectForKey:@"question"]) ||
            ![[item objectForKey:@"status"] isKindOfClass:[NSString class]] ||
            ![gapStates containsObject:[(NSString *)[item objectForKey:@"status"] uppercaseString]] ||
            ![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ||
            ![[item objectForKey:@"locally_resolvable"] isKindOfClass:[NSNumber class]] ||
            PCEONormalisedStringArray([item objectForKey:@"evidence_refs"])==nil ||
            ([item objectForKey:@"framework_dimension_ids"]!=nil && PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"])==nil) ||
            ([item objectForKey:@"hypothesis_ids"]!=nil && PCEONormalisedStringArray([item objectForKey:@"hypothesis_ids"])==nil)) return NO;
        NSArray *optionalStrings=[NSArray arrayWithObjects:@"environment",@"acquisition_objective",@"rationale",@"disposition",
            @"linked_successor_gap_id",@"origin_gap_id",@"related_parent_gap_id",@"local_capability_state",@"capability_request_id",nil];
        NSEnumerator *se=[optionalStrings objectEnumerator]; NSString *key=nil;
        while ((key=[se nextObject])!=nil) { id v=[item objectForKey:key]; if (v!=nil && ![v isKindOfClass:[NSString class]]) return NO; }
        id rawBasis=[item objectForKey:@"resolution_basis"];
        if (rawBasis!=nil) {
            if (![rawBasis isKindOfClass:[NSDictionary class]] || PCEONormalisedStringArray([rawBasis objectForKey:@"evidence_refs"])==nil) return NO;
            id basisGap=[rawBasis objectForKey:@"gap_id"];
            if (basisGap!=nil && (![basisGap isKindOfClass:[NSString class]] || ![[item objectForKey:@"id"] isEqual:basisGap])) return NO;
        }
    }
    id basis=[record objectForKey:@"strategicFrontierIdentifierAtReconciliation"];
    return (basis==nil || [basis isKindOfClass:[NSString class]]);
}

/* G5C16 amend-contract §8.2 row 29 (INTEGRATOR, HARNESS2 request 3): the host facts of a current breadth record that exists
 * but fails PCEOValidBreadthRecord -- the first offending gap (or coverage item) and field, mirroring the validator's own
 * checks.  Diagnostic only: validity is still decided by PCEOValidBreadthRecord alone. */
static NSDictionary *PCEOBreadthRecordDefectFacts(NSDictionary *record, NSString *breadthIdentifier)
{
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"CURRENT_BREADTH_RECORD",@"stage",
        (breadthIdentifier!=nil?breadthIdentifier:@""),@"breadth_id",nil];
    NSArray *gaps, *coverage, *gapStrings, *gapArrays, *covArrays;
    NSEnumerator *e; NSDictionary *item; NSString *key;
    if (![record isKindOfClass:[NSDictionary class]]) { [facts setObject:@"record" forKey:@"field"]; return facts; }
    if (![[record objectForKey:@"breadthReconciliationIdentifier"] isEqual:breadthIdentifier]) {
        [facts setObject:@"breadthReconciliationIdentifier" forKey:@"field"]; return facts;
    }
    coverage=[record objectForKey:@"sourceCoverage"]; gaps=[record objectForKey:@"evidenceGaps"];
    if (![coverage isKindOfClass:[NSArray class]]) { [facts setObject:@"sourceCoverage" forKey:@"field"]; return facts; }
    if (![gaps isKindOfClass:[NSArray class]]) { [facts setObject:@"evidenceGaps" forKey:@"field"]; return facts; }
    gapStrings=[NSArray arrayWithObjects:@"id",@"question",@"status",nil];
    gapArrays=[NSArray arrayWithObjects:@"evidence_refs",@"framework_dimension_ids",@"hypothesis_ids",nil];
    e=[gaps objectEnumerator];
    while ((item=[e nextObject])!=nil) {
        NSEnumerator *ke;
        if (![item isKindOfClass:[NSDictionary class]]) { [facts setObject:@"evidenceGaps[]" forKey:@"field"]; return facts; }
        ke=[gapStrings objectEnumerator];
        while ((key=[ke nextObject])!=nil)
            if (!PCEONonEmptyString([item objectForKey:key])) {
                if (PCEONonEmptyString([item objectForKey:@"id"])) [facts setObject:[item objectForKey:@"id"] forKey:@"gap_id"];
                [facts setObject:key forKey:@"field"]; return facts;
            }
        ke=[gapArrays objectEnumerator];
        while ((key=[ke nextObject])!=nil)
            if (([key isEqualToString:@"evidence_refs"] || [item objectForKey:key]!=nil) && PCEONormalisedStringArray([item objectForKey:key])==nil) {
                [facts setObject:[item objectForKey:@"id"] forKey:@"gap_id"]; [facts setObject:key forKey:@"field"]; return facts;
            }
        if (![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]]) {
            [facts setObject:[item objectForKey:@"id"] forKey:@"gap_id"]; [facts setObject:@"material" forKey:@"field"]; return facts;
        }
        if (![[item objectForKey:@"locally_resolvable"] isKindOfClass:[NSNumber class]]) {
            [facts setObject:[item objectForKey:@"id"] forKey:@"gap_id"]; [facts setObject:@"locally_resolvable" forKey:@"field"]; return facts;
        }
        id rawBasis=[item objectForKey:@"resolution_basis"];
        if (rawBasis!=nil) {
            id basisGap=([rawBasis isKindOfClass:[NSDictionary class]] ? [rawBasis objectForKey:@"gap_id"] : nil);
            if (![rawBasis isKindOfClass:[NSDictionary class]] || PCEONormalisedStringArray([rawBasis objectForKey:@"evidence_refs"])==nil ||
                (basisGap!=nil && (![basisGap isKindOfClass:[NSString class]] || ![[item objectForKey:@"id"] isEqual:basisGap]))) {
                [facts setObject:[item objectForKey:@"id"] forKey:@"gap_id"]; [facts setObject:@"resolution_basis" forKey:@"field"]; return facts;
            }
        }
    }
    covArrays=[NSArray arrayWithObjects:@"evidence_refs",@"framework_dimension_ids",nil];
    e=[coverage objectEnumerator];
    while ((item=[e nextObject])!=nil) {
        NSEnumerator *ke;
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"source_class"])) {
            [facts setObject:@"sourceCoverage[].source_class" forKey:@"field"]; return facts;
        }
        if (![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]]) {
            [facts setObject:[item objectForKey:@"source_class"] forKey:@"source_class"];
            [facts setObject:@"sourceCoverage[].material" forKey:@"field"]; return facts;
        }
        ke=[covArrays objectEnumerator];
        while ((key=[ke nextObject])!=nil)
            if (([key isEqualToString:@"evidence_refs"] || [item objectForKey:key]!=nil) && PCEONormalisedStringArray([item objectForKey:key])==nil) {
                [facts setObject:[item objectForKey:@"source_class"] forKey:@"source_class"];
                [facts setObject:[@"sourceCoverage[]." stringByAppendingString:key] forKey:@"field"]; return facts;
            }
    }
    [facts setObject:@"record" forKey:@"field"];   /* another validator clause (state names, optional strings, basis) */
    return facts;
}

static NSArray *PCEOUnionStringArrays(NSArray *left, NSArray *right)
{
    if (![left isKindOfClass:[NSArray class]] || ![right isKindOfClass:[NSArray class]]) return nil;
    NSMutableArray *out=[NSMutableArray arrayWithArray:left];
    NSEnumerator *e=[right objectEnumerator];
    NSString *value=nil;
    while ((value=[e nextObject])!=nil)
        if (![out containsObject:value]) [out addObject:value];
    return out;
}

static NSArray *PCEOFrameworkDimensionIdentifiers(NSDictionary *framework)
{
    if (![framework isKindOfClass:[NSDictionary class]]) return nil;
    id raw=[framework objectForKey:@"dimensionRecords"];
    if (![raw isKindOfClass:[NSArray class]]) return nil;
    NSMutableArray *out=[NSMutableArray array];
    NSEnumerator *e=[(NSArray *)raw objectEnumerator]; NSDictionary *item=nil;
    while ((item=[e nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]] ||
            !PCEONonEmptyString([item objectForKey:@"dimensionIdentifier"]) ||
            !PCEONonEmptyString([item objectForKey:@"description"])) return nil;
        NSString *identifier=[item objectForKey:@"dimensionIdentifier"];
        if (![identifier hasPrefix:@"DIM-"]) return nil;
        if ([out containsObject:identifier]) return nil;
        [out addObject:identifier];
    }
    return out;
}

static BOOL PCEOStringArraysEqualAsSets(NSArray *left, NSArray *right)
{
    if (![left isKindOfClass:[NSArray class]] || ![right isKindOfClass:[NSArray class]]) return NO;
    return [[NSSet setWithArray:left] isEqualToSet:[NSSet setWithArray:right]];
}

static NSString *PCEOIdentifier(NSString *prefix, NSString *ownerRoot)
{
    return PCIdentityMintAtRoot(prefix,ownerRoot);
}

static NSString *PCEOIdentityClaimPath(NSString *root, NSString *kind, NSString *identifier)
{
    return [[[root stringByAppendingPathComponent:@".PantheonIdentityClaims"] stringByAppendingPathComponent:kind] stringByAppendingPathComponent:identifier];
}

/* scientific identity helpers.
 * These fingerprints deliberately exclude explanatory prose and generated
 * record UUIDs, but include the material fields that can change the frontier.
 * They are deterministic application code, not model-authored equivalence. */
static NSString *PCEOAcquisitionExhaustionAuthorityFingerprint(NSDictionary *details)
{
    if (![details isKindOfClass:[NSDictionary class]]) return @"";
    NSString *originGapID=[details objectForKey:@"origin_gap_id"];
    NSString *contractID=[details objectForKey:@"contract_id"];
    NSString *contractSetFingerprint=[details objectForKey:@"contract_set_semantic_fingerprint"];
    NSString *targetPath=[details objectForKey:@"target_path"];
    NSString *osFamily=[details objectForKey:@"os_family"];
    NSString *architecture=[details objectForKey:@"architecture"];
    NSString *hardwareModel=[details objectForKey:@"hardware_model"];
    NSString *blockedCode=[details objectForKey:@"blockedCode"];
    NSString *evidenceRequestID=[details objectForKey:@"evidence_request_id"];
    if (!PCEONonEmptyString(originGapID) || !PCEONonEmptyString(contractID) ||
        !PCEONonEmptyString(contractSetFingerprint) || !PCEONonEmptyString(osFamily) ||
        !PCEONonEmptyString(architecture) || !PCEONonEmptyString(blockedCode) ||
        !PCEONonEmptyString(evidenceRequestID)) return @"";
    return [NSString stringWithFormat:
        @"ACQ_EXHAUST_V1|G=%@|C=%@|S=%@|T=%@|OS=%@|A=%@|H=%@|B=%@|R=%@",
        originGapID,contractID,contractSetFingerprint,(targetPath?:@""),osFamily,architecture,
        (hardwareModel?:@""),blockedCode,evidenceRequestID];
}

static NSString *PCEOAcquisitionExhaustionSemanticIdentity(NSDictionary *details)
{
    if (![details isKindOfClass:[NSDictionary class]]) return @"";
    NSString *originGapID=[details objectForKey:@"origin_gap_id"];
    NSString *evidenceType=[details objectForKey:@"evidence_type"];
    NSString *targetPath=[details objectForKey:@"target_path"];
    NSString *blockedCode=[details objectForKey:@"blockedCode"];
    NSString *contractSetFingerprint=[details objectForKey:@"contract_set_semantic_fingerprint"];
    NSString *osFamily=[details objectForKey:@"os_family"];
    NSString *architecture=[details objectForKey:@"architecture"];
    NSString *hardwareModel=[details objectForKey:@"hardware_model"];
    NSString *softwareBaselinePolicy=[details objectForKey:@"software_baseline_policy"];
    NSString *primitiveQualificationPolicy=[details objectForKey:@"primitive_qualification_policy"];
    NSString *backendRegistryFingerprint=[details objectForKey:@"backend_registry_fingerprint"];
    if (!PCEONonEmptyString(originGapID) || !PCEONonEmptyString(evidenceType) ||
        !PCEONonEmptyString(blockedCode) || !PCEONonEmptyString(contractSetFingerprint) ||
        !PCEONonEmptyString(osFamily) || !PCEONonEmptyString(architecture) ||
        !PCEONonEmptyString(softwareBaselinePolicy) || !PCEONonEmptyString(primitiveQualificationPolicy) ||
        !PCEONonEmptyString(backendRegistryFingerprint)) return @"";
    return [NSString stringWithFormat:@"ACQ_EXHAUST_SEMANTIC_V1|G=%@|E=%@|T=%@|B=%@|S=%@|OS=%@|A=%@|H=%@|SB=%@|PQ=%@|R=%@",
        originGapID,evidenceType,(targetPath?:@""),blockedCode,contractSetFingerprint,osFamily,architecture,
        (hardwareModel?:@""),softwareBaselinePolicy,primitiveQualificationPolicy,backendRegistryFingerprint];
}

static NSString *PCEONormalisedSemanticText(id value)
{
    if (![value isKindOfClass:[NSString class]]) return @"";
    NSArray *parts=[(NSString *)value componentsSeparatedByCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSMutableArray *words=[NSMutableArray array];
    NSEnumerator *e=[parts objectEnumerator]; NSString *part=nil;
    while((part=[e nextObject])!=nil)
        if ([part length] > 0U) [words addObject:[part lowercaseString]];
    return [words componentsJoinedByString:@" "];
}

static NSArray *PCEOSortedUniqueSemanticStrings(id value)
{
    NSArray *normal=PCEONormalisedStringArray(value);
    if (normal==nil) return nil;
    NSMutableArray *out=[NSMutableArray arrayWithArray:normal];
    [out sortUsingSelector:@selector(compare:)];
    return out;
}

/* I-144 authored-content projection. Host record identity and commit metadata
 * are removed; writer-normalised set arrays use the existing semantic
 * canonicalisation, while property-list notes retain structural equality and
 * exact free-text content. */
static BOOL PCEOAuthoredHostField(NSString *key, NSString *parent)
{
    NSArray *hostFields=[NSArray arrayWithObjects:@"createdAt",@"updatedAt",@"creator",@"scientificFingerprint",
        @"authorityFingerprint",@"breadthReconciliationIdentifier",@"priorBreadthReconciliationIdentifier",
        @"strategicFrontierIdentifierAtReconciliation",@"source_coverage_negative_claim_evidence_ref",
        @"source_coverage_not_relevant_evidence_ref",@"resolution_evidence_baseline_refs",@"prediction_revisions",
        @"acquisition_capability_exhaustion_evidence_ref",@"withdrawn_resolution_bases",@"bound_gap_ids_at_statement",
        @"environment_authority",nil];
    if (([parent isEqualToString:@"record"] || [parent isEqualToString:@"sourceCoverage"] ||
         [parent isEqualToString:@"evidenceGaps"] || [parent isEqualToString:@"nextFrontierEntries"] ||
         [parent isEqualToString:@"dispositionStatements"]) && [hostFields containsObject:key]) return YES;
    if ([key isEqualToString:@"id"] && ([parent isEqualToString:@"sourceCoverage"] || [parent isEqualToString:@"evidenceGaps"] ||
        [parent isEqualToString:@"nextFrontierEntries"] || [parent isEqualToString:@"dispositionStatements"])) return YES;
    return ([parent isEqualToString:@"nextFrontierEntries"] && [key isEqualToString:@"frontierEntryIdentifier"]);
}

static NSString *PCEOCanonicalAuthoredContentSortKey(id value)
{
    if ([value isKindOfClass:[NSString class]]) return [NSString stringWithFormat:@"S%lu:%@",(unsigned long)[value length],value];
    if ([value isKindOfClass:[NSNumber class]]) return [NSString stringWithFormat:@"N:%@",[(NSNumber *)value stringValue]];
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableString *out=[NSMutableString stringWithString:@"A["]; NSEnumerator *e=[value objectEnumerator]; id child=nil;
        while((child=[e nextObject])!=nil) { NSString *part=PCEOCanonicalAuthoredContentSortKey(child); [out appendFormat:@"%lu:%@",(unsigned long)[part length],part]; }
        [out appendString:@"]"]; return out;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableString *out=[NSMutableString stringWithString:@"D{"]; NSArray *keys=[[value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSEnumerator *e=[keys objectEnumerator]; NSString *key=nil;
        while((key=[e nextObject])!=nil) { NSString *part=PCEOCanonicalAuthoredContentSortKey([value objectForKey:key]);
            [out appendFormat:@"%lu:%@%lu:%@",(unsigned long)[key length],key,(unsigned long)[part length],part]; }
        [out appendString:@"}"]; return out;
    }
    return [NSString stringWithFormat:@"O%@",[value description]?:@""];
}

static id PCEOCanonicalAuthoredContentValue(id value, NSString *field)
{
    /* A raw submitted basis can be retained as an optional property-list
     * note. Before the owner decides whether it is adopted or noted, names
     * which match host metadata and arrays which resemble semantic sets are
     * still authored content. Its dictionary keys compare structurally in
     * PCEOCanonicalAuthoredContentSortKey; arrays retain submitted order. */
    if ([field isEqualToString:@"submitted_demotion_basis_note"] || [field isEqualToString:@"submittedDemotionBasisNote"]) return value;
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out=[NSMutableDictionary dictionary]; NSEnumerator *e=[[value allKeys] objectEnumerator]; id key=nil;
        while((key=[e nextObject])!=nil) {
            if (![key isKindOfClass:[NSString class]] || PCEOAuthoredHostField(key,field)) continue;
            id canonical=PCEOCanonicalAuthoredContentValue([value objectForKey:key],key);
            if (canonical!=nil) [out setObject:canonical forKey:key];
        }
        return [NSDictionary dictionaryWithDictionary:out];
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSArray *setFields=[NSArray arrayWithObjects:@"evidence_refs",@"evidenceReferences",@"framework_dimension_ids",
            @"hypothesis_ids",@"suggested_tools",@"accounted_by_ids",@"accountedByIdentifiers",@"triggerIdentifiers",nil];
        if ([setFields containsObject:field]) { NSArray *normal=PCEOSortedUniqueSemanticStrings(value); if (normal!=nil) return normal; }
        NSMutableArray *out=[NSMutableArray array]; NSEnumerator *e=[value objectEnumerator]; id child=nil;
        while((child=[e nextObject])!=nil) { id canonical=PCEOCanonicalAuthoredContentValue(child,field); if (canonical!=nil) [out addObject:canonical]; }
        NSArray *recordSets=[NSArray arrayWithObjects:@"sourceCoverage",@"evidenceGaps",@"nextFrontierEntries",nil];
        if ([recordSets containsObject:field]) {
            NSMutableArray *keyed=[NSMutableArray array]; NSEnumerator *ne=[out objectEnumerator]; id item=nil;
            NSUInteger recordIndex=0U;
            while((item=[ne nextObject])!=nil) {
                id original=[value objectAtIndex:recordIndex++];
                NSString *identity=([original isKindOfClass:[NSDictionary class]] &&
                    [[original objectForKey:@"id"] isKindOfClass:[NSString class]] ? [original objectForKey:@"id"] : @"");
                /* Sort each record family by its host identity before comparing
                 * authored values. The identity is only an association anchor:
                 * it is deliberately absent from the projected value, so a
                 * newly minted ID still cannot defeat an otherwise exact retry. */
                NSString *sortKey=[NSString stringWithFormat:@"%lu:%@%@",(unsigned long)[identity length],identity,
                    PCEOCanonicalAuthoredContentSortKey(item)];
                [keyed addObject:[NSDictionary dictionaryWithObjectsAndKeys:sortKey,@"key",item,@"value",nil]];
            }
            [keyed sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"key" ascending:YES] autorelease]]];
            [out removeAllObjects]; ne=[keyed objectEnumerator]; NSDictionary *row=nil;
            while((row=[ne nextObject])!=nil) [out addObject:[row objectForKey:@"value"]];
        }
        return [NSArray arrayWithArray:out];
    }
    return value;
}

static NSDictionary *PCEOCanonicalAuthoredContent(NSDictionary *record)
{
    id value=PCEOCanonicalAuthoredContentValue(record,@"record");
    return ([value isKindOfClass:[NSDictionary class]] ? value : [NSDictionary dictionary]);
}

/* RC582 SCIENTIFIC_POSITION (PCEpistemicConsequenceCore.h): the owner's verdict on whether a committed record changed the
 * investigation's scientific position, declared on the RESULT it returns and never stored in the record (records keep their
 * schema; a replay or no-change re-read carries no verdict, and liveness then counts the commit as before). */
/* RC583 P4: an UNCHANGED reconciliation or interpretation says so, on the result only (presentation; the verdict is R10's). */
static NSDictionary *PCEOWithUnchangedNote(NSDictionary *payload, NSString *capability)
{
    NSString *note=nil; NSMutableDictionary *noted;
    if (![[payload objectForKey:[NSString stringWithUTF8String:PCEC_POSITION_CHANGE_KEY]]
            isEqual:[NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_UNCHANGED)]]) return payload;
    if ([capability isEqualToString:@"reconcile_epistemic_impact"])
        note=@"Recorded, but this reconciliation leaves the scientific position as it was: the same framework adequacy, next steps, critical blockers, anomalies and hypothesis claims. Re-submitting the same next steps does not move them. Reconciliation is optional and does not restrict subsequent authorized work.";
    else if ([capability isEqualToString:@"record_evidence_interpretation"])
        note=@"The repeated interpretation is recorded. The scientific position is unchanged. Recording an interpretation is optional and does not restrict subsequent authorized work.";
    if (note==nil) return payload;
    noted=[NSMutableDictionary dictionaryWithDictionary:payload];
    [noted setObject:note forKey:@"scientificPositionNote"];
    return noted;
}
/* Rev6 V9 (AQ-07): a demotion_basis argument as the model supplied it; JSON null is "not supplied". */
static id PCEOSuppliedDemotionBasis(id raw)
{
    return (raw==nil || raw==(id)[NSNull null]) ? nil : raw;
}
/* Rev6 V9 (AQ-07): the form a supplied demotion_basis is recorded in when it is noted rather than adopted.  A property-list-valid
 * value is kept as given; anything else (a stray JSON null inside, say) is kept as its text, so the record can always be written. */
static id PCEODemotionBasisNoteValue(id raw)
{
    if (raw!=nil && [NSPropertyListSerialization propertyList:raw isValidForFormat:NSPropertyListXMLFormat_v1_0]) return raw;
    return [raw description]!=nil ? [raw description] : @"";
}

static NSDictionary *PCEOWithPositionChange(NSDictionary *payload, pcec_position_change change)
{
    NSMutableDictionary *declared=[NSMutableDictionary dictionaryWithDictionary:(payload!=nil ? payload : [NSDictionary dictionary])];
    [declared setObject:[NSString stringWithUTF8String:PCECPositionChangeName(change)]
                 forKey:[NSString stringWithUTF8String:PCEC_POSITION_CHANGE_KEY]];
    return declared;
}

static NSDictionary *PCEOInterpretationAnnotations(NSDictionary *record, NSDictionary *prior)
{
    NSString *effect=[record objectForKey:@"effect"], *relevance=[record objectForKey:@"relevance"], *rationale=[record objectForKey:@"rationale"];
    if (!PCEONonEmptyString(effect) || !PCEONonEmptyString(relevance) || !PCEONonEmptyString(rationale)) return nil;
    NSString *priorEffect=(prior!=nil?[[[prior objectForKey:@"effect"] description] uppercaseString]:nil);
    NSString *priorRelevance=(prior!=nil?[[[prior objectForKey:@"relevance"] description] uppercaseString]:nil);
    NSArray *targets=PCEOSortedUniqueSemanticStrings([record objectForKey:@"affectedHypothesisIdentifiers"]);
    NSArray *priorTargets=(prior!=nil?PCEOSortedUniqueSemanticStrings([prior objectForKey:@"affectedHypothesisIdentifiers"]):nil);
    if (targets==nil || (prior!=nil && priorTargets==nil)) return nil;
    pcec_position_change change=PCECInterpretationPositionChange([effect UTF8String],[relevance UTF8String],[priorEffect UTF8String],[priorRelevance UTF8String]);
    if (priorTargets!=nil && ![priorTargets isEqual:targets]) {
        BOOL added=NO; for (NSString *target in targets) if (![priorTargets containsObject:target]) { added=YES; break; }
        if (added) change=PCEC_POSITION_ADVANCED; else if (change==PCEC_POSITION_UNCHANGED) change=PCEC_POSITION_CHANGED;
    }
    NSDictionary *annotations=PCEOWithPositionChange([NSDictionary dictionary],change);
    NSString *priorRationale=([prior objectForKey:@"rationale"]!=nil?[prior objectForKey:@"rationale"]:nil);
    if (change==PCEC_POSITION_UNCHANGED && (priorEffect==nil || ![rationale isEqual:priorRationale])) {
        NSMutableDictionary *noted=[NSMutableDictionary dictionaryWithDictionary:annotations];
        [noted setObject:@"The interpretation is recorded; the scientific position is unchanged." forKey:@"scientificPositionNote"];
        return noted;
    }
    return PCEOWithUnchangedNote(annotations,@"record_evidence_interpretation");
}

/* The decision itself is PCECRecordPositionChange; this only lends it the owner's canonical parts as C strings (alive for the
 * duration of the call: the arrays retain them). */
static BOOL PCEOPositionPartsValid(id parts)
{
    if (![parts isKindOfClass:[NSArray class]]) return NO;
    for (id item in parts) if (![item isKindOfClass:[NSString class]] || [item UTF8String]==NULL || strlen([item UTF8String])!=[item lengthOfBytesUsingEncoding:NSUTF8StringEncoding]) return NO;
    return YES;
}

static pcec_position_change PCEOPositionChangeForParts(BOOL priorExists, BOOL impactChangesHypotheses, NSArray *priorParts, NSArray *parts)
{
    unsigned int priorCount, count, i; const char **a, **b;
    pcec_position_change change=PCEC_POSITION_UNKNOWN;
    if (!PCEOPositionPartsValid(parts) || (priorExists && !PCEOPositionPartsValid(priorParts)) ||
        [parts count]>UINT_MAX || (priorExists && [priorParts count]>UINT_MAX)) return change;
    priorCount=(priorExists ? (unsigned int)[priorParts count] : 0U); count=(unsigned int)[parts count];
    if ((size_t)count>((size_t)-1)/sizeof(const char *) || (size_t)priorCount>((size_t)-1)/sizeof(const char *)) return change;
    if (!priorExists || impactChangesHypotheses || priorCount!=count) return PCEC_POSITION_ADVANCED;
    a=(const char **)malloc((priorCount>0U?priorCount:1U)*sizeof(const char *));
    b=(const char **)malloc((count>0U?count:1U)*sizeof(const char *));
    if (a!=NULL && b!=NULL) {
        for (i=0U;i<priorCount;i++) a[i]=[[priorParts objectAtIndex:i] UTF8String];
        for (i=0U;i<count;i++) b[i]=[[parts objectAtIndex:i] UTF8String];
        change=PCECRecordPositionChange(priorExists?1:0, impactChangesHypotheses?1:0, a, priorCount, b, count);
    }
    free(a); free(b);
    return change;
}

static NSDictionary *PCEOPositionComparisonUnavailable(NSString *stage, NSArray *claimPaths)
{
    BOOL hasClaims=([claimPaths count]>0U);
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:stage,@"stage",claimPaths,@"known_identity_claim_paths",nil];
    NSDictionary *refusal=PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED",@"EPISTEMIC_POSITION_COMPARISON_AVAILABLE",
        facts,(hasClaims ? PC_MUT_UNKNOWN : PC_MUT_NONE),nil,@"The scientific position comparison is unavailable; no reconciliation was published.");
    return (hasClaims ? PCRefusalAddingKnownEffects(refusal,claimPaths,YES) : refusal);
}

/* RC582 SCIENTIFIC_POSITION: a reconciliation's position is the framework adequacy, each next-frontier entry with its
 * classification, and the critical blockers and unresolved anomalies in force.  Not the triggers, reason, entry descriptions
 * or accounting references: those change on every reconciliation without moving the investigation. */
static NSArray *PCEOReconciliationPositionParts(id adequacy, id frontierEntries, id criticalBlockers, id unresolvedAnomalies)
{
    if (!PCEOValidFrameworkAdequacy(adequacy) ||
        (frontierEntries!=nil && ![frontierEntries isKindOfClass:[NSArray class]]) ||
        (criticalBlockers!=nil && ![criticalBlockers isKindOfClass:[NSArray class]]) ||
        (unresolvedAnomalies!=nil && ![unresolvedAnomalies isKindOfClass:[NSArray class]])) return nil;
    for (id item in criticalBlockers) if (![item isKindOfClass:[NSString class]]) return nil;
    for (id item in unresolvedAnomalies) if (![item isKindOfClass:[NSString class]]) return nil;
    NSMutableArray *parts=[NSMutableArray array];
    NSEnumerator *e=nil; id item=nil;
    [parts addObject:[NSString stringWithFormat:@"ADQ|%@",([adequacy isKindOfClass:[NSString class]] ? [(NSString *)adequacy uppercaseString] : @"")]];
    e=([frontierEntries isKindOfClass:[NSArray class]] ? [(NSArray *)frontierEntries objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]]) return nil;
        id entryID=[(NSDictionary *)item objectForKey:@"frontierEntryIdentifier"];
        id classification=[(NSDictionary *)item objectForKey:@"classification"];
        if (!PCEONonEmptyString(entryID) || !PCEONonEmptyString(classification)) return nil;
        [parts addObject:[NSString stringWithFormat:@"NF|%@|%@",entryID,
            ([classification isKindOfClass:[NSString class]] ? [(NSString *)classification uppercaseString] : @"")]];
    }
    e=([criticalBlockers isKindOfClass:[NSArray class]] ? [(NSArray *)criticalBlockers objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) [parts addObject:[NSString stringWithFormat:@"CB|%@",PCEONormalisedSemanticText([item description])]];
    e=([unresolvedAnomalies isKindOfClass:[NSArray class]] ? [(NSArray *)unresolvedAnomalies objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) [parts addObject:[NSString stringWithFormat:@"UA|%@",PCEONormalisedSemanticText([item description])]];
    return parts;
}

/* Additions can advance the account; removals alone are a change without an
 * automatic progress claim. Ordering and duplicate entries do not matter. */
static int PCEOImpactHypothesisClaimChange(id impact, id priorImpact)
{
    NSArray *keys=[NSArray arrayWithObjects:@"hypotheses_strengthened",@"hypotheses_weakened",@"hypotheses_reopened",
        @"hypotheses_superseded",@"hypotheses_disproved",nil];
    NSEnumerator *ke=[keys objectEnumerator]; NSString *key=nil;
    BOOL removed=NO;
    if (![impact isKindOfClass:[NSDictionary class]]) return 1;
    while ((key=[ke nextObject])!=nil) {
        NSArray *ids=PCEOSortedUniqueSemanticStrings([(NSDictionary *)impact objectForKey:key]);
        NSArray *priorIDs=PCEOSortedUniqueSemanticStrings([priorImpact isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)priorImpact objectForKey:key] : nil);
        if (ids==nil || priorIDs==nil) return 1;
        for (id hypothesis in ids) if (![priorIDs containsObject:hypothesis]) return 1;
        for (id hypothesis in priorIDs) if (![ids containsObject:hypothesis]) removed=YES;
    }
    return removed ? 2 : 0;
}

/* RC582 SCIENTIFIC_POSITION: a breadth record's position is the standing of each open question (gap) and source class: status,
 * materiality, local resolvability, disposition, claim class, successor/capability links, the resolution basis verdict, the
 * frozen predictions and bound hypotheses; plus disposition statements and demotions.  NOT the evidence references attached
 * to a gap or source (they grow on every reconciliation while the question stays exactly where it was), nor prose. */
static NSString *PCEOPositionValue(id value)
{
    if ([value isKindOfClass:[NSNumber class]]) return ([(NSNumber *)value boolValue] ? @"1" : @"0");
    if ([value isKindOfClass:[NSString class]]) return [(NSString *)value uppercaseString];
    return @"";
}
static BOOL PCEOComparisonOptionalKind(id value, Class expected)
{ return value==nil || [value isKindOfClass:expected]; }

static NSArray *PCEOBreadthPositionParts(NSDictionary *record)
{
    NSMutableArray *parts=[NSMutableArray array];
    NSEnumerator *e=nil; id item=nil;
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    for (NSString *key in [NSArray arrayWithObjects:@"sourceCoverage",@"evidenceGaps",@"dispositionStatements",nil])
        if (!PCEOComparisonOptionalKind([record objectForKey:key],[NSArray class])) return nil;
    e=([[record objectForKey:@"sourceCoverage"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"sourceCoverage"] objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"source_class"]) ||
            ![[item objectForKey:@"status"] isKindOfClass:[NSString class]] || ![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ||
            !PCEOComparisonOptionalKind([item objectForKey:@"demotion_basis"],[NSDictionary class])) return nil;
        [parts addObject:[NSString stringWithFormat:@"SRC|%@|S=%@|M=%@|DEM=%d",PCEONormalisedSemanticText([item objectForKey:@"source_class"]),
            PCEOPositionValue([item objectForKey:@"status"]),PCEOPositionValue([item objectForKey:@"material"]),
            ([[item objectForKey:@"demotion_basis"] isKindOfClass:[NSDictionary class]] ? 1 : 0)]];
    }
    e=([[record objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"evidenceGaps"] objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) {
        NSMutableArray *predictions=[NSMutableArray array];
        NSString *basis=@"";
        NSArray *hypotheses=nil;
        NSEnumerator *pe=nil; id prediction=nil;
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"id"]) ||
            ![[item objectForKey:@"status"] isKindOfClass:[NSString class]] || ![[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ||
            ![[item objectForKey:@"locally_resolvable"] isKindOfClass:[NSNumber class]] ||
            !PCEOComparisonOptionalKind([item objectForKey:@"resolution_basis"],[NSDictionary class]) ||
            !PCEOComparisonOptionalKind([item objectForKey:@"hypothesis_predictions"],[NSArray class]) ||
            !PCEOComparisonOptionalKind([item objectForKey:@"hypothesis_ids"],[NSArray class])) return nil;
        for (NSString *key in [NSArray arrayWithObjects:@"disposition",@"claim_class",@"linked_successor_gap_id",@"local_capability_state",@"capability_request_id",nil])
            if (!PCEOComparisonOptionalKind([item objectForKey:key],[NSString class])) return nil;
        id resolution=[item objectForKey:@"resolution_basis"];
        if (resolution!=nil && (!PCEOComparisonOptionalKind([resolution objectForKey:@"gap_id"],[NSString class]) ||
            !PCEOComparisonOptionalKind([resolution objectForKey:@"disposition"],[NSString class]))) return nil;
        if ([item objectForKey:@"hypothesis_ids"]!=nil && PCEOSortedUniqueSemanticStrings([item objectForKey:@"hypothesis_ids"])==nil) return nil;
        if ([[item objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]])
            basis=[NSString stringWithFormat:@"%@:%@",PCEONormalisedSemanticText([[item objectForKey:@"resolution_basis"] objectForKey:@"gap_id"]),
                PCEOPositionValue([[item objectForKey:@"resolution_basis"] objectForKey:@"disposition"])];
        pe=([[item objectForKey:@"hypothesis_predictions"] isKindOfClass:[NSArray class]] ? [[item objectForKey:@"hypothesis_predictions"] objectEnumerator] : nil);
        while ((prediction=[pe nextObject])!=nil) {
            if (![prediction isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([prediction objectForKey:@"hypothesis_id"]) ||
                !PCEONonEmptyString([prediction objectForKey:@"predicted_verdict"]) ||
                PCEIVerdictFromString([[[prediction objectForKey:@"predicted_verdict"] uppercaseString] UTF8String])==PCEI_VERDICT_NONE) return nil;
            [predictions addObject:[NSString stringWithFormat:@"%@=%@",[[prediction objectForKey:@"hypothesis_id"] description],
                    PCEOPositionValue([prediction objectForKey:@"predicted_verdict"])]];
        }
        [predictions sortUsingSelector:@selector(compare:)];
        hypotheses=PCEOSortedUniqueSemanticStrings([item objectForKey:@"hypothesis_ids"]);
        [parts addObject:[NSString stringWithFormat:@"GAP|%@|S=%@|M=%@|L=%@|D=%@|CC=%@|LS=%@|LC=%@|CR=%@|RB=%@|HP=%@|H=%@",
            PCEONormalisedSemanticText([item objectForKey:@"id"]),PCEOPositionValue([item objectForKey:@"status"]),
            PCEOPositionValue([item objectForKey:@"material"]),PCEOPositionValue([item objectForKey:@"locally_resolvable"]),
            PCEOPositionValue([item objectForKey:@"disposition"]),PCEOPositionValue([item objectForKey:@"claim_class"]),
            PCEONormalisedSemanticText([item objectForKey:@"linked_successor_gap_id"]),PCEOPositionValue([item objectForKey:@"local_capability_state"]),
            PCEONormalisedSemanticText([item objectForKey:@"capability_request_id"]),basis,[predictions componentsJoinedByString:@","],
            (hypotheses!=nil ? [hypotheses componentsJoinedByString:@","] : @"")]];
    }
    e=([[record objectForKey:@"dispositionStatements"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"dispositionStatements"] objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([item objectForKey:@"id"])) return nil;
        [parts addObject:[NSString stringWithFormat:@"DST|%@",[item objectForKey:@"id"]]];
    }
    return parts;
}

/* Reconciliation authority identity.  Trigger identifiers and impact
 * categories are set-like; nextFrontier is intentionally ordered because the
 * model-authored priority order is itself part of the retained scientific
 * disposition. */
static NSString *PCEOCanonicalSemanticSet(id value)
{
    NSArray *normal=PCEONormalisedStringArray(value);
    if (normal==nil) return @"";
    NSMutableArray *canon=[NSMutableArray array];
    NSEnumerator *e=[normal objectEnumerator]; NSString *item=nil;
    while((item=[e nextObject])!=nil) {
        NSString *v=PCEONormalisedSemanticText(item);
        if (![canon containsObject:v]) [canon addObject:v];
    }
    [canon sortUsingSelector:@selector(compare:)];
    NSMutableString *out=[NSMutableString string];
    e=[canon objectEnumerator];
    while((item=[e nextObject])!=nil)
        [out appendFormat:@"%u:%@;",(unsigned int)[item length],item];
    return out;
}

static NSString *PCEOCanonicalOrderedSemanticStrings(id value)
{
    NSArray *normal=PCEONormalisedStringArray(value);
    if (normal==nil) return @"";
    NSMutableString *out=[NSMutableString string];
    NSEnumerator *e=[normal objectEnumerator]; NSString *item=nil;
    while((item=[e nextObject])!=nil) {
        NSString *v=PCEONormalisedSemanticText(item);
        [out appendFormat:@"%u:%@;",(unsigned int)[v length],v];
    }
    return out;
}

static NSString *PCEOCanonicalFrontierClassifications(id value, NSArray *mergedEntries, NSDictionary *priorByID)
{
    if (![value isKindOfClass:[NSArray class]] || ![mergedEntries isKindOfClass:[NSArray class]]) return @"";
    NSMutableDictionary *mergedByID=[NSMutableDictionary dictionary]; NSMutableArray *newEntries=[NSMutableArray array];
    NSEnumerator *me=[mergedEntries objectEnumerator]; NSDictionary *merged=nil;
    while((merged=[me nextObject])!=nil) {
        NSString *identifier=[merged objectForKey:@"frontierEntryIdentifier"];
        if (!PCEONonEmptyString(identifier)) return @"";
        [mergedByID setObject:merged forKey:identifier];
        if (![priorByID objectForKey:identifier]) [newEntries addObject:merged];
    }
    NSMutableArray *projection=[NSMutableArray array]; NSUInteger newIndex=0U; NSEnumerator *e=[value objectEnumerator]; NSDictionary *submitted=nil;
    while((submitted=[e nextObject])!=nil) {
        if (![submitted isKindOfClass:[NSDictionary class]]) return @"";
        NSString *submittedID=([[submitted objectForKey:@"frontier_entry_id"] isKindOfClass:[NSString class]] ? [submitted objectForKey:@"frontier_entry_id"] : @"");
        NSDictionary *ownerEntry=nil; NSString *identity=nil;
        if (PCEONonEmptyString(submittedID)) {
            ownerEntry=[mergedByID objectForKey:submittedID]; identity=submittedID;
        } else {
            if (newIndex<[newEntries count]) ownerEntry=[newEntries objectAtIndex:newIndex];
            identity=[NSString stringWithFormat:@"NEW-%lu",(unsigned long)newIndex++];
        }
        if (ownerEntry!=nil && ![ownerEntry isKindOfClass:[NSDictionary class]]) return @"";
        NSMutableDictionary *row=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            identity,@"frontier_entry_id",
            ([ownerEntry objectForKey:@"description"]?:[submitted objectForKey:@"description"]?:@""),@"description",
            ([ownerEntry objectForKey:@"classification"]?:[submitted objectForKey:@"classification"]?:@""),@"classification",
            ([ownerEntry objectForKey:@"accountedByIdentifiers"]?:[submitted objectForKey:@"accounted_by_ids"]?:[NSArray array]),@"accounted_by_ids",nil];
        if ([ownerEntry objectForKey:@"demotionBasis"]!=nil)
            [row setObject:[ownerEntry objectForKey:@"demotionBasis"] forKey:@"demotion_basis"];
        if ([ownerEntry objectForKey:@"submittedDemotionBasisNote"]!=nil)
            [row setObject:[ownerEntry objectForKey:@"submittedDemotionBasisNote"] forKey:@"submitted_demotion_basis_note"];
        [projection addObject:PCEOCanonicalAuthoredContentValue(row,@"frontierFingerprintEntry")];
    }
    return PCEOCanonicalAuthoredContentSortKey(projection);
}

static NSString *PCEOReconciliationAuthorityFingerprintForInputs(NSArray *triggerIdentifiers,
    NSDictionary *impact, NSString *frameworkAdequacy, NSArray *nextFrontier, NSArray *nextFrontierClassifications,
    NSArray *mergedFrontierEntries, NSDictionary *priorFrontierByID,
    NSString *criticalBlockersBreadthReconciliationIdentifier, NSString *reason)
{
    if (![impact isKindOfClass:[NSDictionary class]]) return @"";
    NSArray *keys=[NSArray arrayWithObjects:
        @"hypotheses_strengthened",@"hypotheses_weakened",@"hypotheses_unchanged",
        @"hypotheses_reopened",@"hypotheses_superseded",@"hypotheses_disproved",
        @"critical_blockers",@"unresolved_anomalies",nil];
    NSMutableString *impactPart=[NSMutableString string];
    NSEnumerator *ke=[keys objectEnumerator]; NSString *key=nil;
    while((key=[ke nextObject])!=nil) {
        id raw=[impact objectForKey:key];
        NSArray *normal=PCEONormalisedStringArray(raw);
        /* Reconciliation impact is free-form.  Presence is authority-relevant for the two
         * optional keys: in particular, omitting critical_blockers means
         * preserve prior blocker control, whereas supplying [] means clear it. */
        if (normal==nil) return @"";
        NSString *part=PCEOCanonicalSemanticSet(normal);
        BOOL optionalPresenceRelevant=([key isEqualToString:@"critical_blockers"] ||
            [key isEqualToString:@"unresolved_anomalies"]);
        [impactPart appendFormat:@"%u:%@:%d=%@;",(unsigned int)[key length],key,
            (optionalPresenceRelevant && raw==nil ? 0 : 1),part];
    }
    NSString *framework=([frameworkAdequacy isKindOfClass:[NSString class]]
        ? [frameworkAdequacy uppercaseString] : @"");
    NSString *base=[NSString stringWithFormat:@"RECONCILE_AUTHORITY_BASE|T=%@|I=%@|F=%u:%@|N=%@|R=%u:%@",
        PCEOCanonicalSemanticSet(triggerIdentifiers),impactPart,
        (unsigned int)[framework length],framework,
        PCEOCanonicalOrderedSemanticStrings(nextFrontier),(unsigned int)[reason length],(reason?:@"")];
    NSString *typed=PCEOCanonicalFrontierClassifications(nextFrontierClassifications,mergedFrontierEntries,priorFrontierByID);
    if ([nextFrontierClassifications isKindOfClass:[NSArray class]] && [typed length]==0U && [nextFrontierClassifications count]>0U) return @"";
    base=[NSString stringWithFormat:@"RECONCILE_AUTHORITY_WITH_FRONTIER|BASE=%u:%@|NF_TYPED=%u:%@",
        (unsigned int)[base length],base,(unsigned int)[typed length],typed];
    if ([impact objectForKey:@"critical_blockers"]==nil) return base;
    NSString *basis=(PCEONonEmptyString(criticalBlockersBreadthReconciliationIdentifier)
        ? criticalBlockersBreadthReconciliationIdentifier : @"NO_BREADTH_RECONCILIATION");
    return [NSString stringWithFormat:@"RECONCILE_AUTHORITY_WITH_BREADTH|BASE=%u:%@|CB_BREADTH=%u:%@",
        (unsigned int)[base length],base,(unsigned int)[basis length],basis];
}

static PCEHypothesisMaturity PCEOMaturityValue(NSString *maturity, BOOL *known)
{
    NSString *u = ([maturity isKindOfClass:[NSString class]] ? [maturity uppercaseString] : @"");
    if ([u isEqualToString:@"PROVISIONAL"]) { if (known) *known = YES; return PCE_HYPOTHESIS_PROVISIONAL; }
    if ([u isEqualToString:@"TESTABLE"]) { if (known) *known = YES; return PCE_HYPOTHESIS_TESTABLE; }
    if ([u isEqualToString:@"ACTIVE"]) { if (known) *known = YES; return PCE_HYPOTHESIS_ACTIVE; }
    if ([u isEqualToString:@"DISFAVOURED"]) { if (known) *known = YES; return PCE_HYPOTHESIS_DISFAVOURED; }
    if ([u isEqualToString:@"SUPERSEDED"]) { if (known) *known = YES; return PCE_HYPOTHESIS_SUPERSEDED; }
    if ([u isEqualToString:@"DISPROVED"]) { if (known) *known = YES; return PCE_HYPOTHESIS_DISPROVED; }
    if ([u isEqualToString:@"REOPENED"]) { if (known) *known = YES; return PCE_HYPOTHESIS_REOPENED; }
    if (known) *known = NO;
    return PCE_HYPOTHESIS_PROVISIONAL;
}

@interface PCEpistemicRecordStore (Private)
- (NSString *)controlPath;
- (NSString *)rootNamed:(NSString *)name;
- (NSMutableDictionary *)loadControl;
- (NSMutableDictionary *)loadControlWithRecords:(NSMutableDictionary *)records witnesses:(NSMutableArray *)witnesses reconciliationBytes:(NSData **)reconciliationBytes controlBytes:(NSData **)controlBytes;
- (unsigned int)highestOrdinal:(NSString *)ordinalKey inRootNamed:(NSString *)rootName perKey:(NSString *)groupKey duplicate:(BOOL *)duplicate;
- (BOOL)hypothesisMarkHolds:(BOOL)rollForward present:(unsigned int *)presentOut;
- (BOOL)advanceHypothesisMark;
- (void)bearHypothesisMarkWithEmptyStore;
- (BOOL)writeControl:(NSDictionary *)control;
- (int)writeControlStatus:(NSDictionary *)control;
- (NSDictionary *)commitPointerControl:(NSDictionary *)control identifier:(NSString *)identifier root:(NSString *)root stage:(NSString *)stage;
- (BOOL)controlHasCurrentAuthorityShape:(NSDictionary *)control;
- (NSMutableDictionary *)pointerControlFromPriorControl:(NSDictionary *)prior;
- (BOOL)closureAccountedWorkIdentifierExists:(NSString *)identifier;
- (BOOL)closureAccountedWorkIdentifierExists:(NSString *)identifier breadth:(NSDictionary *)breadth;

   /* RC583 P3 */
- (NSArray *)plistRecordsAtRoot:(NSString *)root;
- (void)noteAuthorityReadFailureAtPath:(NSString *)path what:(NSString *)what;
- (NSDictionary *)authorityReadFailureResult;
/* AUTHORITY_READ_SCOPE bodies (public wrappers open/close the scope). */
- (NSDictionary *)causalClosureStatusWithinAuthorityReadScope;
- (NSDictionary *)investigationFrontierWithinAuthorityReadScope;
- (NSDictionary *)epistemicStatusWithinAuthorityReadScope;
- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier root:(NSString *)root;
- (NSDictionary *)questionDictionariesForLatest:(NSDictionary *)latest preserveMalformed:(BOOL)preserveMalformed;
- (void)invalidateQuestionView;
- (BOOL)evidenceReferencesExist:(NSArray *)identifiers;
- (NSDictionary *)frameworkRecord:(NSString *)identifier;
- (NSDictionary *)latestHypothesisRecord:(NSString *)identifier;
- (NSDictionary *)testRecord:(NSString *)identifier;
- (BOOL)hypothesisIdentifiersExist:(NSArray *)identifiers;
- (BOOL)recordIdentifierExists:(NSString *)identifier;
- (BOOL)recordIdentifierExists:(NSString *)identifier named:(NSDictionary *)named;
- (NSDictionary *)receiptTestRevalidationRecord:(NSString *)identifier;
- (NSArray *)derivedStaleTestIdentifiersForFramework:(NSString *)frameworkIdentifier issues:(NSMutableArray *)issues;
- (NSString *)currentTestRevalidationDispositionForTestIdentifier:(NSString *)testIdentifier frameworkIdentifier:(NSString *)frameworkIdentifier issues:(NSMutableArray *)issues;
- (NSArray *)currentLiveHypothesisIdentifiers;
- (unsigned int)currentLiveHypothesisCount;
- (unsigned int)currentCentralUnexplainedCountForFramework:(NSString *)frameworkIdentifier complete:(BOOL *)complete;
- (NSDictionary *)currentBreadthReconciliationRecord;
- (NSDictionary *)currentEpistemicReconciliationRecord;
- (NSDictionary *)derivedGapOriginRecordForIdentifier:(NSString *)identifier;
- (int)derivedGapOriginPresenceForIdentifier:(NSString *)identifier;
- (int)gapIdentityIssuanceState:(NSString *)identifier currentBreadth:(NSDictionary *)current known:(BOOL)known;
- (NSArray *)committedBreadthHistoryRecords;
- (NSArray *)committedBreadthHistoryRecordsFromCurrent:(NSDictionary *)current;
- (NSDictionary *)retainedEvidenceGapWithIdentifier:(NSString *)identifier currentBreadth:(NSDictionary *)current;
- (NSString *)discardUncommittedRecordWithIdentifier:(NSString *)identifier root:(NSString *)root;
- (int)mutationAfterFailedRecord:(NSString *)identifier root:(NSString *)root prior:(NSArray *)prior records:(NSArray **)records;
- (NSDictionary *)evidenceIntegrityFaultForReferences:(NSArray *)identifiers;
- (BOOL)contractGapIdentifier:(NSString *)contractGapIdentifier acquiresForGap:(NSDictionary *)gap;
- (BOOL)acquisitionCapabilityExhaustionDetails:(NSDictionary *)details attributableToGap:(NSDictionary *)gap;
- (NSString *)boundAcquisitionCapabilityExhaustionEvidenceAmong:(NSArray *)candidates forGap:(NSDictionary *)gap;
/* G5C14b RC-2 (ledger R-B1..R-B4) */
- (BOOL)evidenceReferencesAllCurrent:(NSArray *)identifiers;
- (unsigned int)uninterpretedRetainedObservationCount;
/* G5C14b RC-2 (ledger R-C1..R-C6) */
- (NSDictionary *)validatedDemotionBasis:(id)raw;
- (NSArray *)materialityDemotionsInBreadth:(NSDictionary *)breadth;
- (NSArray *)withdrawnBasisListingForBreadth:(NSDictionary *)breadth;
- (void)advanceInterpretationViewWithRecord:(NSDictionary *)record identifier:(NSString *)identifier root:(NSString *)root;
- (NSString *)hypothesisMarkPath;
- (void)invalidateInterpretationView;
@end

@implementation PCEpistemicRecordStore

/* Private pre-bind view. It deliberately omits directory creation, mark birth
 * and all recovery; callers use only the existing strict read methods. */
- (id)initForPrebindVerificationAtInvestigation:(NSString *)investigation ledger:(PCEpistemicLedger *)ledger
{
    self=[super init];
    if (self!=nil) {
        struct stat st;
        if (![investigation isKindOfClass:[NSString class]] || ledger==nil || lstat([investigation fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) { [self release]; return nil; }
        _investigationPath=[[investigation stringByStandardizingPath] copy]; _ledger=[ledger retain];
    }
    return self;
}

/* GAP_RESOLUTION_AUTHORITY_CURRENTNESS: the canonical predicates (PCEpistemicGapHasResolutionRecord, ...HasNoncanonicalTerminalRecord,
 * ...ResolutionUncited, ...ResolutionAuthorityCurrent) now live with the evidence owner, PCEpistemicLedger.h (moved unchanged). */
- (BOOL)gapResolutionAuthorityCurrent:(NSDictionary *)gap
{
    return PCEpistemicGapResolutionAuthorityCurrent(gap,_ledger);
}

/* A retained resolution record that is no longer current: the resolution has
 * been withdrawn and must be requalified or (lineage-free local gaps) reopened. */
- (BOOL)gapResolutionAuthorityWithdrawn:(NSDictionary *)gap
{
    return (PCEpistemicGapHasResolutionRecord(gap) && !PCEpistemicGapResolutionUncited(gap) && ![self gapResolutionAuthorityCurrent:gap]);
}

/* UNIFIED_MATERIAL_RESOLUTION_RECORD (DESIGN-01 S5: the sufficiency gates were removed).
 * This helper performs cited-evidence validation (A2) ONLY: each basis ref must exist, be current (its own authority and its
 * premise closure not invalidated/withdrawn) and not be a typed exact-bound verification authority for a different gap/environment; the disposition must be
 * valid and must agree with the current claim_class/assertion of any cited claim-specific VERIFICATION_BASIS. It does NOT gate
 * sufficiency — there is no new-substantive, mechanically-scoped-complete-observation or mandatory-VB requirement; whether the
 * cited evidence answers the question is the model's scientific judgement. The resolution it records is model-authored; Pantheon validates
 * references, it does not manufacture scientific verification. Route-specific structure/identity remains checked by the caller.
 * (Rev5 closure, Haiku W1-21-002/W1-21-003: the unread requireNewSubstantiveEvidence parameter and the "substantive" kind set that
 * fed only those flags are deleted too.)
 * (Rev5, Haiku F4-001: the inert hasNewSubstantive/hasMechanicallyScopedEvidence/hasUnboundPositiveVerificationBasis flags the removed
 * sufficiency gates left behind are deleted, not enforced: enforcing them would re-create the scientific permission gate DESIGN-01 S5
 * and the Charter removed.  Their reading as a missed check was the defect; the validation above is the whole contract.) */
- (NSDictionary *)qualifyUnifiedResolutionBasis:(NSDictionary *)basis
                              gapIdentifier:(NSString *)gapID
                                    question:(NSString *)question
                              gapClaimClass:(NSString *)gapClaimClass
                                 environment:(NSString *)environment
                          evidenceReferences:(NSArray *)evidenceReferences
                        allowedDispositions:(NSArray *)allowedDispositions
{
    /* A3 R3 (G2): a missing basis is not refused -- the caller records the resolution as uncited (PCEOUncitedResolutionBasis) */
    if (![basis isKindOfClass:[NSDictionary class]]) return nil;
    NSString *basisDisposition=([[basis objectForKey:@"disposition"] isKindOfClass:[NSString class]] ? [[basis objectForKey:@"disposition"] uppercaseString] : @"");
    NSArray *basisRefs=PCEONormalisedStringArray([basis objectForKey:@"evidence_refs"]);
    id basisGap=[basis objectForKey:@"gap_id"];
    if (basisRefs==nil || (basisGap!=nil && (![basisGap isKindOfClass:[NSString class]] || ![gapID isEqual:basisGap])))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"resolution_basis evidence_refs must be an array of exact evidence identifiers, and a supplied gap_id must name this gap.");
    if (![allowedDispositions containsObject:basisDisposition])
        return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_BASIS_DISPOSITION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis disposition is not valid for this material-gap transition.");

    /* GAP_CLAIM_CLASS_TERMINAL_SEMANTICS.
     * The terminal disposition and the host-minted verification assertion are
     * independent inputs which must agree.  This closes route-shopping where a
     * legitimately minted basis could otherwise be reused under an opposite or
     * scientifically neutral terminal disposition. */
    /* A3 R3 (G2): no claim_class precondition on resolving; claim-class agreement is checked only against a cited claim-specific
     * VERIFICATION_BASIS (AUTHORITY_CLAIM_CLASS_MISMATCH below). */
    NSString *normalGapClaimClass=([gapClaimClass isKindOfClass:[NSString class]]
        ? [gapClaimClass uppercaseString] : @"");

    NSString *expectedResolutionAssertion=@"NO_PROPOSITION_VERDICT";
    BOOL dispositionAcceptsEitherScientificVerdict=NO;
    if ([basisDisposition isEqualToString:@"QUESTION_ANSWERED"])
        expectedResolutionAssertion=@"AFFIRM_PROPOSITION";
    else if ([basisDisposition isEqualToString:@"QUESTION_FALSIFIED"])
        expectedResolutionAssertion=@"FALSIFY_PROPOSITION";
    else if ([basisDisposition isEqualToString:@"DISPOSITIVE_EVIDENCE"])
        dispositionAcceptsEitherScientificVerdict=YES;

    /* HOST_HYDRATED_RESOLUTION_AUTHORITY.
     * GAP identity selects Pantheon's retained immutable question/environment. */
    /* A3 R3 (G2): a basis citing no evidence is recorded as uncited (PCEpistemicGapResolutionUncited), not refused */
    if (![[basis objectForKey:@"rationale"] isKindOfClass:[NSString class]])
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis rationale is required when resolution_basis is supplied and must be a string; an empty string is allowed.");

    NSString *expectedEnvironment=(environment != nil ? environment : @"");
    NSEnumerator *be=[basisRefs objectEnumerator]; NSString *ref=nil;
    while((ref=[be nextObject])!=nil) {
        NSDictionary *evidence=[_ledger evidenceForIdentifier:ref];
        if (![evidence isKindOfClass:[NSDictionary class]])
            return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis references evidence absent from the active ledger.");
        if (![_ledger evidenceIdentifierHasCurrentDerivedAuthority:ref])
            return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_INVALIDATED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis references evidence that is retained historically but no longer has current authority.");
        NSString *kind=([[evidence objectForKey:@"kind"] isKindOfClass:[NSString class]] ? [[evidence objectForKey:@"kind"] uppercaseString] : @"");
        NSDictionary *details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [evidence objectForKey:@"details"] : [NSDictionary dictionary]);
        NSString *boundGap=([[details objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]] ? [details objectForKey:@"origin_gap_id"] : @"");
        NSArray *boundGaps=PCEONormalisedStringArray([details objectForKey:@"evidence_gap_ids"]);
        /* A3 R3 (G2, A6 role type): only a claim-specific VERIFICATION_BASIS -- host-minted standalone typed authority for one
         * GAP-* proposition -- is inadmissible for another gap.  The gap an ordinary piece of evidence was acquired for is its
         * provenance, not its admissibility: it may be cited for any gap. */
        BOOL claimSpecificAuthority=([kind isEqualToString:@"VERIFICATION_BASIS"] &&
            [[details objectForKey:@"authority_qualification_mode"] isEqualToString:@"STANDALONE_TYPED_AUTHORITY_V1"]);
        if (claimSpecificAuthority && PCEONonEmptyString(boundGap) && ![boundGap isEqualToString:gapID])
            return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_GAP_BINDING_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"cited claim-specific verification authority was minted for a different GAP-* proposition.");
        if (claimSpecificAuthority && boundGaps!=nil && [boundGaps count]>0U && ![boundGaps containsObject:gapID])
            return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_GAP_SET_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"cited claim-specific verification authority declares gap bindings that do not include this GAP-* identity.");
        BOOL directGapBinding=(PCEONonEmptyString(boundGap) && [boundGap isEqualToString:gapID]);
        if (!directGapBinding && boundGaps!=nil && [boundGaps containsObject:gapID]) directGapBinding=YES;
        NSString *declaredEnvironment=([[details objectForKey:@"target_observational_environment"] isKindOfClass:[NSString class]] ? [details objectForKey:@"target_observational_environment"] : @"");
        if (claimSpecificAuthority && directGapBinding && PCEONonEmptyString(declaredEnvironment) && PCEONonEmptyString(expectedEnvironment) && ![declaredEnvironment isEqualToString:expectedEnvironment])
            return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_ENVIRONMENT_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"cited exact-gap verification authority is bound to a different target environment.");

        /* _TYPED_GAP_AUTHORITY_CONSUMER_FENCE_V2.
         * The presence of GAP/environment/completeness-looking keys is not authority by itself. Other evidence kinds may
         * retain such descriptive fields, but only a host-minted typed
         * VERIFICATION_BASIS whose frozen claim class and scientific assertion
         * agree with this exact terminal disposition may satisfy the unified
         * resolution gate. */
        if ([kind isEqualToString:@"VERIFICATION_BASIS"]) {

            BOOL standaloneTypedAuthority=[[details objectForKey:@"authority_qualification_mode"] isEqualToString:@"STANDALONE_TYPED_AUTHORITY_V1"];
            NSString *authorityGapClaimClass=([[details objectForKey:@"gap_claim_class"] isKindOfClass:[NSString class]]
                ? [[details objectForKey:@"gap_claim_class"] uppercaseString] : @"");
            NSString *authorityResolutionAssertion=([[details objectForKey:@"authority_resolution_assertion"] isKindOfClass:[NSString class]]
                ? [[details objectForKey:@"authority_resolution_assertion"] uppercaseString] : @"");

            BOOL assertionMatchesDisposition=NO;
            if (dispositionAcceptsEitherScientificVerdict) {
                assertionMatchesDisposition=([authorityResolutionAssertion isEqualToString:@"AFFIRM_PROPOSITION"] ||
                    [authorityResolutionAssertion isEqualToString:@"FALSIFY_PROPOSITION"]);
            } else {
                assertionMatchesDisposition=[authorityResolutionAssertion isEqualToString:expectedResolutionAssertion];
            }

            if (standaloneTypedAuthority && directGapBinding) {
                if (![authorityGapClaimClass isEqualToString:normalGapClaimClass])
                    return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_AUTHORITY_CLAIM_CLASS_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"host-minted exact-GAP verification authority was created for a different current claim_class.");
                if (!assertionMatchesDisposition)
                    return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_AUTHORITY_ASSERTION_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"host-minted exact-GAP verification authority does not match resolution_basis.disposition. Mint authority with AFFIRM_PROPOSITION for QUESTION_ANSWERED, FALSIFY_PROPOSITION for QUESTION_FALSIFIED, a scientific verdict for DISPOSITIVE_EVIDENCE, or NO_PROPOSITION_VERDICT for supersession/external-transfer/inapplicability/non-discriminating dispositions.");
            }

            /* F-01 (CHALLENGED, Charter "Supports is not exists"): no type check on a bounded-negative proposition affirmed by a
             * non-negative citation.  The Charter sentence bounds what a negative authority may support (only a bounded negative
             * statement); it does not make a negative authority mandatory for a bounded-negative gap, and a mandatory verification
             * basis is a removed gate.  A resolution citing nothing is recorded as uncited (above), so refusing a cited TOOL_RESULT
             * would penalise citing; whether the observation establishes the absence is the model's judgement (A6 narrow contract).
             * A cited claim-specific VERIFICATION_BASIS is still checked for claim class and assertion above.  The flags that
             * once computed this (boundedNegativeAffirmation and friends) were never read and are deleted. */
        }

    }
    return nil;
}

- (id)initWithInvestigationPath:(NSString *)investigationPath ledger:(PCEpistemicLedger *)ledger
{
    self = [super init];
    if (self) {
        _investigationPath = [[investigationPath stringByStandardizingPath] copy];
        _ledger = [ledger retain];
        NSArray *dirs = [NSArray arrayWithObjects:@"Frameworks", @"EpistemicHypotheses",
            @"HypothesisRelations", @"EvidenceInterpretations", @"TestContracts",
            @"TestRevalidations", @"Reconciliations", @"StrategicFrontiers",
            @"BreadthReconciliations", @"DerivedGapOrigins", @"AcquisitionPackets", @"TrustedFrontierCheckpoints", nil];
        NSEnumerator *e = [dirs objectEnumerator]; NSString *name = nil;
        while ((name = [e nextObject]) != nil) {
            NSString *path=[self rootNamed:name];
            if (PCEONonEmptyString(path))
                [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:NULL];
        }
        {
        struct stat controlStat, markStat;
        int controlStatus=lstat([[self controlPath] fileSystemRepresentation],&controlStat);
        int controlErr=(controlStatus==0 ? 0 : errno);
        BOOL missing=(controlStatus!=0 && controlErr==ENOENT);
        BOOL priorStore=(lstat([[self hypothesisMarkPath] fileSystemRepresentation],&markStat)==0 || errno!=ENOENT);
        if (controlStatus!=0 && controlErr!=ENOENT)
            [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"control presence could not be determined"];
        if (missing && !priorStore) {
            e=[dirs objectEnumerator];
            while ((name=[e nextObject])!=nil) {
                NSArray *entries=PCEORecordDirectoryListing([self rootNamed:name]);
                if (entries==nil) { priorStore=YES; break; }
                for (NSString *entry in entries) if (PCEOIsAuthorityRecordName(entry)) { priorStore=YES; break; }
                if (priorStore) break;
            }
        }
        if (missing && priorStore)
            [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"control is missing from an existing store"];
        if (controlStatus==0 || (missing && !priorStore)) [self bearHypothesisMarkWithEmptyStore];   /* born only with a new empty store */
        if (missing && !priorStore && [self authorityReadFailure]==nil) {
            NSDictionary *initial = [NSDictionary dictionaryWithObjectsAndKeys:
                @"EPISTEMIC_CONTROL", @"schemaId",
                @"", @"currentFrameworkIdentifier",
                [NSNumber numberWithUnsignedInt:0U], @"frameworkGeneration",
                @"NOT_ASSESSED", @"frameworkAdequacy",
                [NSArray array], @"criticalBlockers",
                @"", @"criticalBlockersBreadthReconciliationIdentifier",
                [NSArray array], @"unresolvedAnomalies",
                @"", @"currentStrategicFrontierIdentifier",
                @"", @"currentBreadthReconciliationIdentifier",
                [NSDate date], @"updatedAt", nil];
            /* G5C16 F37-11 (CHECKED): no in-memory control is used without its durable copy; init fails, so
             * prepareEpistemicRecordStore fails (EPISTEMIC_HOST_OPERATION_FAILED, EPISTEMIC_ORCHESTRATOR_OPENABLE). */
            if (![self writeControl:initial]) {
                [self release];
                return nil;
            }
        }
        }
    }
    return self;
}

- (NSString *)rootNamed:(NSString *)name
{
    return [_investigationPath stringByAppendingPathComponent:name];
}

- (NSString *)controlPath
{
    return [_investigationPath stringByAppendingPathComponent:@"EpistemicControl.plist"];
}

- (BOOL)controlHasCurrentAuthorityShape:(NSDictionary *)control
{
    /* Gate 1 (Stage 2d): the control file is the record-pointer index (which framework, strategic frontier, breadth record and
     * reconciliation are current) plus the model's own declarations (framework adequacy, critical blockers, unresolved anomalies).
     * The pointer swing is the commit marker of the record it names (an uncommitted record is not current), so it stays.  The
     * required-flags, arm/resolve epochs, pending trigger set and growth counters of the retired management loop are neither
     * written nor validated; an old control that still carries them is read as history (extra keys ignored).  The shape check
     * refuses nothing scientific: a damaged pointer index is unavailable authority, not an empty index. */
    if (![control isKindOfClass:[NSDictionary class]]) return NO;
    if (![@"EPISTEMIC_CONTROL" isEqual:[control objectForKey:@"schemaId"]]) return NO;
    if (!PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"currentFrameworkIdentifier"])) return NO;
    if (![[control objectForKey:@"frameworkGeneration"] isKindOfClass:[NSNumber class]]) return NO;
    if (!PCEOValidControlFrameworkAdequacy([control objectForKey:@"frameworkAdequacy"])) return NO;
    if (![[control objectForKey:@"criticalBlockers"] isKindOfClass:[NSArray class]]) return NO;
    if (![[control objectForKey:@"unresolvedAnomalies"] isKindOfClass:[NSArray class]]) return NO;
    if (!PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"currentStrategicFrontierIdentifier"])) return NO;
    id currentBreadth=[control objectForKey:@"currentBreadthReconciliationIdentifier"];
    if (currentBreadth!=nil && !PCEOEmptyOrValidRetainedIdentifier(currentBreadth)) return NO;
    id lastReconciliation=[control objectForKey:@"lastReconciliationIdentifier"];
    if (lastReconciliation!=nil && !PCEOEmptyOrValidRetainedIdentifier(lastReconciliation)) return NO;
    return YES;
}

- (NSMutableDictionary *)pointerControlFromPriorControl:(NSDictionary *)prior
{
    /* Missing or non-canonical control state is rebuilt from whatever pointers are still readable (never from a default that
     * would name a record that was not current).  Nothing is armed, required or held: no flag exists to set. */
    NSMutableDictionary *control=[NSMutableDictionary dictionary];
    if ([prior isKindOfClass:[NSDictionary class]]) [control addEntriesFromDictionary:prior];
    [control setObject:@"EPISTEMIC_CONTROL" forKey:@"schemaId"];
    if (!PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"currentFrameworkIdentifier"])) [control setObject:@"" forKey:@"currentFrameworkIdentifier"];
    if (![[control objectForKey:@"frameworkGeneration"] isKindOfClass:[NSNumber class]]) [control setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"frameworkGeneration"];
    if (!PCEOValidControlFrameworkAdequacy([control objectForKey:@"frameworkAdequacy"])) [control setObject:@"NOT_ASSESSED" forKey:@"frameworkAdequacy"];
    if (![[control objectForKey:@"criticalBlockers"] isKindOfClass:[NSArray class]]) [control setObject:[NSArray array] forKey:@"criticalBlockers"];
    if (![[control objectForKey:@"criticalBlockersBreadthReconciliationIdentifier"] isKindOfClass:[NSString class]]) [control setObject:@"" forKey:@"criticalBlockersBreadthReconciliationIdentifier"];
    if (![[control objectForKey:@"unresolvedAnomalies"] isKindOfClass:[NSArray class]]) [control setObject:[NSArray array] forKey:@"unresolvedAnomalies"];
    if (!PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"currentStrategicFrontierIdentifier"])) [control setObject:@"" forKey:@"currentStrategicFrontierIdentifier"];
    if (!PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"currentBreadthReconciliationIdentifier"])) [control setObject:@"" forKey:@"currentBreadthReconciliationIdentifier"];
    if ([control objectForKey:@"lastReconciliationIdentifier"]!=nil && !PCEOEmptyOrValidRetainedIdentifier([control objectForKey:@"lastReconciliationIdentifier"])) [control setObject:@"" forKey:@"lastReconciliationIdentifier"];
    return control;
}

- (NSMutableDictionary *)loadControl
{
    return [self loadControlWithRecords:nil witnesses:nil reconciliationBytes:NULL controlBytes:NULL];
}

- (NSMutableDictionary *)loadControlWithRecords:(NSMutableDictionary *)records witnesses:(NSMutableArray *)witnesses reconciliationBytes:(NSData **)reconciliationBytes controlBytes:(NSData **)controlBytes
{
    NSMutableDictionary *control;
    NSData *before = PCEOReadBoundRegularFile([self controlPath]);
    NSData *after;
    if (before == nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation]) != 0 ||
        ![before isEqualToData:(after = PCEOReadBoundRegularFile([self controlPath]))]) {
        [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"control bytes or directory durability could not be confirmed"];
        return nil;
    }
    control = [NSPropertyListSerialization propertyListFromData:after mutabilityOption:NSPropertyListMutableContainersAndLeaves format:NULL errorDescription:NULL];
    if (control == nil || ![self controlHasCurrentAuthorityShape:control]) {
        [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"control is missing, unreadable or malformed"];
        return nil;
    }
    if (PCEONonEmptyString([control objectForKey:@"currentStrategicFrontierIdentifier"])) {
        [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"retired strategic frontier pointer is not a current record"]; return nil;
    }
    {
        /* A nonempty pointer names a specific retained authority, not an optional hint.
         * A missing, malformed or mismatched named record must not become an empty projection. */
        NSArray *specs=[NSArray arrayWithObjects:
            [NSArray arrayWithObjects:@"currentFrameworkIdentifier",@"Frameworks",@"frameworkIdentifier",nil],
            [NSArray arrayWithObjects:@"currentBreadthReconciliationIdentifier",@"BreadthReconciliations",@"breadthReconciliationIdentifier",nil],
            [NSArray arrayWithObjects:@"lastReconciliationIdentifier",@"Reconciliations",@"reconciliationIdentifier",nil],nil];
        for (NSArray *spec in specs) {
            NSString *identifier=[control objectForKey:[spec objectAtIndex:0]];
            if (!PCEONonEmptyString(identifier)) continue;
            if (([[spec objectAtIndex:1] isEqual:@"BreadthReconciliations"] && ![identifier hasPrefix:@"BREADTH-"]) ||
                ([[spec objectAtIndex:1] isEqual:@"Reconciliations"] && ![identifier hasPrefix:@"RECON-"])) {
                [self noteAuthorityReadFailureAtPath:[[self rootNamed:[spec objectAtIndex:1]] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]] what:@"control names an authority of the wrong kind"];
                return nil;
            }
            NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:[spec objectAtIndex:1]],identifier);
            struct stat bound, parentBefore, parentAfter;
            BOOL parentValid=(witnesses==nil || (path!=nil && lstat([[path stringByDeletingLastPathComponent] fileSystemRepresentation],&parentBefore)==0 && S_ISDIR(parentBefore.st_mode)));
            NSData *recordData=(path!=nil && parentValid ? PCEOReadBoundRegularFileWithStat(path,(witnesses!=nil ? &bound : NULL)) : nil);
            if (witnesses!=nil && recordData!=nil && (lstat([[path stringByDeletingLastPathComponent] fileSystemRepresentation],&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) || parentBefore.st_dev!=parentAfter.st_dev || parentBefore.st_ino!=parentAfter.st_ino)) recordData=nil;
            id record=(recordData!=nil ? [NSPropertyListSerialization propertyListFromData:recordData mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
            BOOL valid=([record isKindOfClass:[NSDictionary class]] && [identifier isEqual:[record objectForKey:[spec objectAtIndex:2]]]);
            if (valid && [[spec objectAtIndex:1] isEqual:@"BreadthReconciliations"]) valid=PCEOValidBreadthRecord(record,identifier);
            if (valid && [[spec objectAtIndex:1] isEqual:@"Reconciliations"]) valid=PCEOValidReconciliationImpact(record);
            if (!valid) {
                if (_authorityReadFailure==nil && [[spec objectAtIndex:1] isEqual:@"BreadthReconciliations"])
                    _authorityReadFailureFacts=[PCEOBreadthRecordDefectFacts(record,identifier) copy];
                NSString *namedPath=(path!=nil ? path : [[self rootNamed:[spec objectAtIndex:1]] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]]);
                [self noteAuthorityReadFailureAtPath:namedPath what:@"control names an unavailable or invalid authority record"];
                return nil;
            }
            if (records!=nil) [records setObject:record forKey:[spec objectAtIndex:0]];
            if (witnesses!=nil) [witnesses addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",[self rootNamed:[spec objectAtIndex:1]],@"root",identifier,@"identifier",[NSData dataWithBytes:&bound length:sizeof(bound)],@"stat",[NSData dataWithBytes:&parentAfter length:sizeof(parentAfter)],@"parentStat",nil]];
            if (reconciliationBytes!=NULL && [[spec objectAtIndex:1] isEqual:@"Reconciliations"]) *reconciliationBytes=recordData;
        }
    }
    if (controlBytes!=NULL) *controlBytes=after;
    return control;
}

/* G5C9 CD-18/CD-19: the highest ordinal retained in a science-record root (per `groupKey` value when given); *duplicate = YES
 * when two records carry the same ordinal (for the same group). */
- (unsigned int)highestOrdinal:(NSString *)ordinalKey inRootNamed:(NSString *)rootName perKey:(NSString *)groupKey duplicate:(BOOL *)duplicate
{
    NSArray *records = [self plistRecordsAtRoot:[self rootNamed:rootName]];
    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *e = [records objectEnumerator];
    NSDictionary *record = nil;
    unsigned int best = 0U;
    if (duplicate != NULL) *duplicate = NO;
    while ((record = [e nextObject]) != nil) {
        id ordinal = [record objectForKey:ordinalKey];
        NSString *key;
        if (![ordinal isKindOfClass:[NSNumber class]]) continue;
        key = [NSString stringWithFormat:@"%@#%u", (groupKey != nil ? [[record objectForKey:groupKey] description] : @""), [ordinal unsignedIntValue]];
        if ([seen containsObject:key]) { if (duplicate != NULL) *duplicate = YES; }
        [seen addObject:key];
        if ([ordinal unsignedIntValue] > best) best = [ordinal unsignedIntValue];
    }
    return best;
}

/* G5C9 CD-19: hypothesis revisions are immutable and never removed, so the number ever committed is a durable high-water
 * mark.  Fewer records than the mark = a revision was lost (its maturity would silently roll back, e.g. a lost REOPENED
 * revision retiring an avenue by omission).  One above = an interrupted mark advance (rolled forward by the next write).
 * G5C12-G5R2: the mark is born with the empty store (committed 0) when the Orchestrator opens it, exactly as the Ledger's
 * AuthorityHWM and the acquisition mark are.  The first revision is therefore an ordinary committed+1 publication: durable
 * record (present 1, committed 0 = Case A), then the advance to 1.  A missing mark is damage in every state, including an
 * empty store; a store holding revisions without a mark is refused and never re-based (no migration). */
- (NSString *)hypothesisMarkPath { return [_investigationPath stringByAppendingPathComponent:@"EpistemicHypotheses.hwm.plist"]; }

- (void)bearHypothesisMarkWithEmptyStore
{
    NSArray *files = PCEORecordDirectoryListing([self rootNamed:@"EpistemicHypotheses"]);
    NSEnumerator *e = [files objectEnumerator];
    NSString *file = nil;
    struct stat st;
    BOOL empty = YES;
    if (lstat([[self hypothesisMarkPath] fileSystemRepresentation], &st) == 0 || errno != ENOENT) return;   /* the reader judges it */
    if (files == nil) {
        [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"] what:@"record directory is present but unreadable"];
        return;
    }
    while (empty && (file = [e nextObject]) != nil) if (PCEOIsAuthorityRecordName(file)) empty = NO;
    if (!empty) {
        [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath]
                                        what:@"hypothesis revisions exist without their high-water mark (pre-G5C9 or lost); not re-based"];
        return;
    }
    if (!PCDurableWriteObject([NSDictionary dictionaryWithObjectsAndKeys:@"pantheon.epistemic.hypothesis-hwm.v1", @"schema_id",
            [NSNumber numberWithUnsignedInt:0U], @"committed", nil], [self hypothesisMarkPath]))
        [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath] what:@"hypothesis high-water mark could not be born"];
}

- (BOOL)hypothesisMarkHolds:(BOOL)rollForward present:(unsigned int *)presentOut
{
    NSArray *files = PCEORecordDirectoryListing([self rootNamed:@"EpistemicHypotheses"]);
    NSDictionary *mark = PCEOReadBoundDictionaryPropertyList([self hypothesisMarkPath]);
    NSEnumerator *e = [files objectEnumerator];
    NSString *file = nil;
    unsigned int present = 0U, committed;
    if (files == nil) { [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"] what:@"record directory is present but unreadable"]; return NO; }
    while ((file = [e nextObject]) != nil) if (PCEOIsAuthorityRecordName(file)) present++;
    if (presentOut != NULL) *presentOut = present;
    if (mark == nil) {   /* G5C12-G5R2: born with the store, so absence is damage whatever the record count */
        [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath]
                                        what:(present == 0U ? @"hypothesis high-water mark is missing or malformed"
                                                            : @"hypothesis revisions exist without their high-water mark (pre-G5C9 or lost)")];
        return NO;
    }
    committed = [[mark objectForKey:@"committed"] unsignedIntValue];
    if (![[mark objectForKey:@"schema_id"] isEqual:@"pantheon.epistemic.hypothesis-hwm.v1"] || ![[mark objectForKey:@"committed"] isKindOfClass:[NSNumber class]]) {
        [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath] what:@"hypothesis high-water mark is malformed"];
        return NO;
    }
    if (present == committed) return YES;
    if (present == committed + 1U) {
        if (!rollForward) return YES;
        if (PCDurableWriteObject([NSDictionary dictionaryWithObjectsAndKeys:@"pantheon.epistemic.hypothesis-hwm.v1", @"schema_id",
                [NSNumber numberWithUnsignedInt:present], @"committed", nil], [self hypothesisMarkPath])) return YES;
        [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath] what:@"hypothesis high-water mark could not be rolled forward"];
        return NO;
    }
    [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"]
                                    what:[NSString stringWithFormat:@"%u hypothesis revision(s) present but %u committed (a revision was lost)", present, committed]];
    return NO;
}

- (BOOL)advanceHypothesisMark
{
    unsigned int present = 0U;
    if (![self hypothesisMarkHolds:NO present:&present]) return NO;
    if (PCDurableWriteObject([NSDictionary dictionaryWithObjectsAndKeys:@"pantheon.epistemic.hypothesis-hwm.v1", @"schema_id",
            [NSNumber numberWithUnsignedInt:present], @"committed", nil], [self hypothesisMarkPath])) return YES;
    [self noteAuthorityReadFailureAtPath:[self hypothesisMarkPath] what:@"hypothesis high-water mark could not be advanced"];
    return NO;
}

- (int)writeControlStatus:(NSDictionary *)control
{
    NSData *bytes; int status;
    if (![control isKindOfClass:[NSDictionary class]]) return -1;
    NSMutableDictionary *copy = [NSMutableDictionary dictionaryWithDictionary:control];
    [copy setObject:@"EPISTEMIC_CONTROL" forKey:@"schemaId"];
    if (![self controlHasCurrentAuthorityShape:copy] || [self authorityReadFailure] != nil) return -1;
    [copy setObject:[NSDate date] forKey:@"updatedAt"];
    bytes = [NSPropertyListSerialization dataFromPropertyList:copy format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (bytes == nil) return -1;
    PC_FAULT_POINT("M09.Q2.BEFORE_CONTROL_WRITE");
    status = PCDurableWriteObjectStatus(bytes, [self controlPath]);
    if (status == -2 && [PCEOReadBoundRegularFile([self controlPath]) isEqualToData:bytes] &&
        pc_df_sync_parent_directory([[self controlPath] fileSystemRepresentation]) == 0 &&
        [PCEOReadBoundRegularFile([self controlPath]) isEqualToData:bytes]) return 0;
    return status;
}

- (BOOL)writeControl:(NSDictionary *)control { return [self writeControlStatus:control] == 0; }

- (NSDictionary *)commitPointerControl:(NSDictionary *)control identifier:(NSString *)identifier root:(NSString *)root stage:(NSString *)stage
{
    int status = [self writeControlStatus:control];
    if (status == 0) return nil;
    if (status == -1) {
        NSDictionary *current = [self loadControl];
        if (current != nil && ![[current objectForKey:@"currentFrameworkIdentifier"] isEqual:identifier] &&
            ![[current objectForKey:@"lastReconciliationIdentifier"] isEqual:identifier] &&
            ![[current objectForKey:@"currentBreadthReconciliationIdentifier"] isEqual:identifier]) {
            NSString *proof = [self discardUncommittedRecordWithIdentifier:identifier root:root];
            return PCEOPointerNotCommittedError(@"Current authority was not replaced; the attempted record could not be committed.", stage, identifier, proof);
        }
    }
    return PCRefusalWithExtras(PCEOHostFaultWithMutation(@"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED", @"CURRENT_AUTHORITY_POINTER_DURABLE",
        [NSDictionary dictionaryWithObjectsAndKeys:stage, @"commit_failure_stage", identifier, @"retained_identifier", nil],
        PC_MUT_UNKNOWN, nil, @"The current authority replacement may be visible but its durability is unconfirmed; the named record is retained for reconciliation."),
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"retry_safe", identifier, @"retained_identifier", nil]);
}

- (NSArray *)plistRecordsAtRoot:(NSString *)root
{
    /* IR1 D-04: absent/empty is valid empty history; a present-but-unreadable directory or record latches the read failure
     * (the record is not silently dropped, so an older readable revision can never become current authority unnoticed). */
    NSArray *files = PCEORecordDirectoryListing(root);
    if (files == nil) {
        [self noteAuthorityReadFailureAtPath:root what:@"record directory is present but unreadable"];
        return [NSArray array];
    }
    if ([[[root stringByStandardizingPath] lastPathComponent] isEqualToString:@"EpistemicHypotheses"] &&
        ![self hypothesisMarkHolds:NO present:NULL])
        return [NSArray array];                            /* G5C9 CD-19: latched; never a partial hypothesis history */
    NSArray *sorted = [files sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray *records = [NSMutableArray array];
    BOOL hypothesisHistory=[[[root stringByStandardizingPath] lastPathComponent] isEqualToString:@"EpistemicHypotheses"];
    NSMutableDictionary *hypothesisOrdinals=(hypothesisHistory ? [NSMutableDictionary dictionary] : nil);
    NSEnumerator *e = [sorted objectEnumerator]; NSString *file = nil;
    while ((file = [e nextObject]) != nil) {
        if (!PCEOIsAuthorityRecordName(file)) continue;
        NSDictionary *record = PCEOReadBoundDictionaryPropertyList([root stringByAppendingPathComponent:file]);
        if (record != nil && hypothesisHistory &&
            !PCEOPositiveOrdinal([record objectForKey:@"revisionOrdinal"],NULL)) {
            [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:file] what:@"hypothesis revision ordinal is malformed"];
        } else if (record != nil) {
            NSString *hypothesis=[record objectForKey:@"hypothesisIdentifier"];
            if (hypothesisHistory && PCEONonEmptyString(hypothesis)) {
                NSMutableSet *ordinals=[hypothesisOrdinals objectForKey:hypothesis];
                if (ordinals==nil) { ordinals=[NSMutableSet set]; [hypothesisOrdinals setObject:ordinals forKey:hypothesis]; }
                NSNumber *ordinal=[record objectForKey:@"revisionOrdinal"];
                if ([ordinals containsObject:ordinal])
                    [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:file] what:@"hypothesis has duplicate revision ordinals"];
                [ordinals addObject:ordinal];
            }
            [records addObject:record];
        }
        else [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:file] what:@"authority record is present but unreadable or malformed"];
    }
    return records;
}

- (void)noteAuthorityReadFailureAtPath:(NSString *)path what:(NSString *)what
{
    [self invalidateInterpretationView];
    [self invalidateQuestionView];
    if (_authorityReadFailure != nil) return;   /* the first failure is the reported one */
    _authorityReadFailure = [[NSString alloc] initWithFormat:@"Epistemic Orchestrator %@: %@", what, (path != nil ? path : @"")];
}

- (void)resetAuthorityReadFailure
{
    if ([self authorityReadFailure]!=nil) [self invalidateInterpretationView];
    [_authorityReadFailure release];
    _authorityReadFailure = nil;
    [_authorityReadFailureFacts release];
    _authorityReadFailureFacts = nil;
}

- (NSString *)authorityReadFailure
{
    if (_authorityReadFailure != nil) return [[_authorityReadFailure retain] autorelease];
    return [_ledger authorityReadFailure];
}

- (BOOL)authorityReadFailureIsTemporaryEvidenceRead
{
    return _authorityReadFailure==nil && [_ledger authorityReadFailureIsTemporaryEvidenceRead];
}

/* IR1 D-04: an authority derivation that read a present-but-unreadable record is not authority: it is a host incident. */
- (NSDictionary *)authorityReadFailureResult
{
    /* G5C16 provenance A.2: a declared host fault naming its invariant.  Never nil: a caller reaches this only after an
     * authority read failed (a mark that does not hold latches first), so an unlatched call still reports the fault. */
    NSString *reason = [self authorityReadFailure];
    if (_authorityReadFailureFacts!=nil) {
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithDictionary:_authorityReadFailureFacts];
        if (reason!=nil) [facts setObject:reason forKey:@"authority_read_failure"];
        return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"CURRENT_BREADTH_RECORD_VALID", facts,
            @"The current retained breadth reconciliation record is missing or malformed; Pantheon Code refused to treat it as absent.");
    }
    return PCEOHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE",
        [NSDictionary dictionaryWithObjectsAndKeys:
            (reason != nil ? reason : @"authority read failure not latched"), @"authority_read_failure",
            (_investigationPath != nil ? _investigationPath : @""), @"investigation_path", nil],
        [NSString stringWithFormat:@"Retained epistemic authority could not be read; no authority was derived or minted. %@",
            (reason != nil ? reason : @"")]);
}

- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier root:(NSString *)root
{
    BOOL interpretationRoot=([root isKindOfClass:[NSString class]] && [[[root stringByStandardizingPath] lastPathComponent] isEqual:@"EvidenceInterpretations"]);
    BOOL interpretationSucceeded=NO;
    BOOL questionRoot=([root isKindOfClass:[NSString class]] && [[[root stringByStandardizingPath] lastPathComponent] isEqual:@"EpistemicHypotheses"]), questionSucceeded=NO;
    @try {
    if (record == nil || !PCEOValidRetainedIdentifier(identifier) || !PCEONonEmptyString(root)) return NO;
    NSString *path = [root stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist", identifier]];
    NSString *standardRoot=[root stringByStandardizingPath];
    NSString *standardPath=[path stringByStandardizingPath];
    NSString *prefix=[standardRoot hasSuffix:@"/"] ? standardRoot : [standardRoot stringByAppendingString:@"/"];
    if (![standardPath hasPrefix:prefix]) return NO;
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) return NO;
    if ([self authorityReadFailure] != nil) return NO;   /* IR1 D-04: nothing is minted from a partial history */
    if ([[standardRoot lastPathComponent] isEqualToString:@"EpistemicHypotheses"] &&
        !PCEOPositiveOrdinal([record objectForKey:@"revisionOrdinal"],NULL)) return NO;
    if ([[standardRoot lastPathComponent] isEqualToString:@"EpistemicHypotheses"] && ![self hypothesisMarkHolds:YES present:NULL])
        return NO;                                         /* G5C9 CD-19 */
    PC_FAULT_POINT("M09.Q2.BEFORE_SCIENCE_RECORD_WRITE");
    PCEORecordWriteWitness *witness=PCEOCurrentRecordWriteWitness();
    if (witness!=NULL && witness->record==record) {
        NSData *bytes=[NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
        if (bytes==nil) return NO;
        witness->bytes=[bytes retain];
        if (!PCDurableWriteObject(bytes, path)) return NO;
    } else if (!PCDurableWriteObject(record, path)) return NO;
    if ([[standardRoot lastPathComponent] isEqualToString:@"EpistemicHypotheses"] && ![self advanceHypothesisMark])
        return NO;                                         /* G5C9 CD-19: the record is durable; the next write rolls the mark */
    PC_FAULT_POINT("M09.Q2.AFTER_SCIENCE_RECORD_WRITE");
    if (interpretationRoot) { interpretationSucceeded=YES; [self advanceInterpretationViewWithRecord:record identifier:identifier root:root]; }
    if (questionRoot) {
        questionSucceeded=YES;
        if (_questionLatestByHypothesis!=nil) {
            unsigned int present=0U, previousCount=_questionViewRecordCount; NSString *hypothesis=[record objectForKey:@"hypothesisIdentifier"];
            NSDictionary *actual=PCEOReadBoundDictionaryPropertyList(path), *prior=(PCEONonEmptyString(hypothesis) ? [_questionLatestByHypothesis objectForKey:hypothesis] : nil);
            BOOL current=([self hypothesisMarkHolds:NO present:&present] && _questionLatestByHypothesis!=nil && present==previousCount+1U && PCEONonEmptyString(hypothesis) && [[actual objectForKey:@"hypothesisIdentifier"] isEqual:hypothesis] && [[actual objectForKey:@"revisionIdentifier"] isEqual:identifier] && PCEOPositiveOrdinal([actual objectForKey:@"revisionOrdinal"],NULL) && (prior==nil || [[actual objectForKey:@"revisionOrdinal"] unsignedIntValue]>[[prior objectForKey:@"revisionOrdinal"] unsignedIntValue]));
            if (!current) [self invalidateQuestionView];
            else {
                NSMutableDictionary *next=[NSMutableDictionary dictionaryWithDictionary:_questionLatestByHypothesis], *projection=[NSMutableDictionary dictionary];
                for (NSString *key in [NSArray arrayWithObjects:@"revisionIdentifier",@"revisionOrdinal",@"openQuestionEntries",nil]) { id value=[actual objectForKey:key]; if(value!=nil) [projection setObject:value forKey:key]; }
                [next setObject:[NSDictionary dictionaryWithDictionary:projection] forKey:hypothesis];
                [_questionLatestByHypothesis release]; _questionLatestByHypothesis=[next copy]; _questionViewRecordCount=present;
            }
        }
    }
    /* Acquisition packets are acquisition machinery, not scientific state. */
    if (![[standardRoot lastPathComponent] isEqualToString:@"AcquisitionPackets"]) {
        if (_declaredScientificCommits==nil) _declaredScientificCommits=[[NSMutableArray alloc] init];
        [_declaredScientificCommits addObject:identifier];
    }
    return YES;
    } @finally { if(questionRoot && !questionSucceeded) [self invalidateQuestionView]; if(interpretationRoot && !interpretationSucceeded) [self invalidateInterpretationView]; }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return NO;
}

/* G5C16 RD-14 (amend-final M3.3 item 2a): for -[PCBinaryLabManager abandonScientificCommitScope].  Drains the declared
 * commits (no receipt, no revalidation, no write) and resets this object's authority-read-failure latch. */
- (NSArray *)abandonDeclaredScientificCommits
{
    NSArray *drained=[self drainDeclaredScientificCommits];
    [self resetAuthorityReadFailure];
    return drained;
}

/* amend-provenance §5.2 rule 1 at the orchestrator: a cited id that does not resolve but whose ledger record is PRESENT or
 * UNREADABLE -> VERIFIED_EVIDENCE_INTEGRITY_FAILED (HOST, 2).  nil when every unresolved id is ABSENT. */
- (NSDictionary *)evidenceIntegrityFaultForReferences:(NSArray *)identifiers
{
    NSEnumerator *e=[identifiers objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject])!=nil) {
        NSString *path=nil; int lstatErrno=0; PCEEvidencePresence presence;
        if ([_ledger evidenceForIdentifier:identifier]!=nil) continue;
        presence=[_ledger evidenceRecordPresenceForIdentifier:identifier path:&path lstatErrno:&lstatErrno];
        if (presence==PCEEvidencePresenceAbsent) continue;
        return PCEOHostFault(@"VERIFIED_EVIDENCE_INTEGRITY_FAILED", @"EVIDENCE_INTEGRITY",
            [NSDictionary dictionaryWithObjectsAndKeys:identifier, @"evidence_identifier",
                (presence==PCEEvidencePresencePresent ? @"EVIDENCE_RECORD_INVALID" : @"EVIDENCE_RECORD_UNREADABLE"), @"ledger_failure_code",
                (path != nil ? path : @""), @"path", [NSNumber numberWithInt:lstatErrno], @"lstat_errno", nil],
            [NSString stringWithFormat:@"Retained evidence record %@ is present but does not validate; it cannot be cited.", identifier]);
    }
    return nil;
}

/* A missing record is not proof of an unissued identity if the ledger state or reservation says otherwise, or cannot be read. */
- (NSDictionary *)evidenceIdentityAvailabilityFaultForReferences:(NSArray *)identifiers unknown:(NSMutableArray *)unknown
{
    NSEnumerator *e=[identifiers objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject])!=nil) {
        if ([_ledger evidenceForIdentifier:identifier]!=nil) continue;
        PCEEvidencePresence presence=[_ledger evidenceRecordPresenceForIdentifier:identifier];
        int issuance=(presence==PCEEvidencePresenceAbsent ? [_ledger evidenceIdentifierIssuanceState:identifier] : -1);
        if (presence!=PCEEvidencePresenceAbsent || issuance!=0)
            return PCEOHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"HYPOTHESIS_REVISION_EVIDENCE_AUTHORITY_READABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:identifier,@"evidence_identifier",[NSNumber numberWithInt:issuance],@"issuance_state",nil],
                @"The retained evidence or its issuance authority cannot be read. Pantheon cannot determine its contents or blame the citation.");
        [unknown addObject:identifier];
    }
    return nil;
}

/* Absence of the GAP claim directory is not evidence of an unissued ID when retained breadth history already contains GAP identities. */
- (int)gapIdentityIssuanceState:(NSString *)identifier
{
    return [self gapIdentityIssuanceState:identifier currentBreadth:nil known:NO];
}

- (int)gapIdentityIssuanceState:(NSString *)identifier currentBreadth:(NSDictionary *)current known:(BOOL)known
{
    NSString *claims=[_investigationPath stringByAppendingPathComponent:@".PantheonIdentityClaims"];
    NSString *namespace=[claims stringByAppendingPathComponent:@"GAP"];
    struct stat st;
    BOOL missing=NO;
    if (!PCEONonEmptyString(_investigationPath) || lstat([_investigationPath fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) return -1;
    if (lstat([claims fileSystemRepresentation],&st)!=0) { if (errno!=ENOENT) return -1; missing=YES; }
    else if (!S_ISDIR(st.st_mode)) return -1;
    if (!missing) {
        if (lstat([namespace fileSystemRepresentation],&st)!=0) { if (errno!=ENOENT) return -1; missing=YES; }
        else if (!S_ISDIR(st.st_mode)) return -1;
    }
    if (missing) {
        NSArray *history=(known ? [self committedBreadthHistoryRecordsFromCurrent:current] : [self committedBreadthHistoryRecords]);
        if ([self authorityReadFailure]!=nil || ![history isKindOfClass:[NSArray class]]) return -1;
        for (NSDictionary *breadth in history) {
            if (![breadth isKindOfClass:[NSDictionary class]]) return -1;
            id gaps=[breadth objectForKey:@"evidenceGaps"];
            if (![gaps isKindOfClass:[NSArray class]]) return -1;
            if ([gaps count]>0U) return -1;
        }
        return 0;
    }
    return PCIdentityIssuedAtRoot(@"GAP",_investigationPath,identifier);
}

- (NSArray *)drainDeclaredScientificCommits
{
    NSArray *drained=(_declaredScientificCommits!=nil ? [NSArray arrayWithArray:_declaredScientificCommits] : [NSArray array]);
    [_declaredScientificCommits removeAllObjects];
    return drained;
}

- (BOOL)evidenceReferencesExist:(NSArray *)identifiers
{
    NSEnumerator *e = [identifiers objectEnumerator]; NSString *identifier = nil;
    while ((identifier = [e nextObject]) != nil)
        if ([_ledger evidenceForIdentifier:identifier] == nil) return NO;
    return YES;
}

- (NSDictionary *)namedAuthorityRecord:(NSString *)identifier prefix:(NSString *)prefix root:(NSString *)root key:(NSString *)key requireGeneration:(BOOL)requireGeneration
{
    const char *identifierBytes=([identifier isKindOfClass:[NSString class]] ? [identifier UTF8String] : NULL);
    if (!PCEOValidRetainedIdentifier(identifier) || ![identifier hasPrefix:[prefix stringByAppendingString:@"-"]] || identifierBytes==NULL ||
        strlen(identifierBytes)!=[identifier lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || !pc_id_valid(identifierBytes)) return nil;
    NSString *path=[root stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",identifier]];
    struct stat st, rootStat;
    if (root==nil || lstat([root fileSystemRepresentation],&rootStat)!=0) {
        if (root!=nil && errno==ENOENT && PCIdentityIssuedAtRoot(prefix,_investigationPath,identifier)==0) return nil;
        [self noteAuthorityReadFailureAtPath:root what:@"named authority directory is unavailable"];
        return nil;
    }
    if (!S_ISDIR(rootStat.st_mode)) {
        [self noteAuthorityReadFailureAtPath:root what:@"named authority directory is unavailable"];
        return nil;
    }
    if (path==nil || lstat([path fileSystemRepresentation],&st)!=0) {
        int saved=errno;
        if (path!=nil && saved==ENOENT && PCIdentityIssuedAtRoot(prefix,_investigationPath,identifier)==0) return nil;
        [self noteAuthorityReadFailureAtPath:path what:@"named authority presence could not be established"];
        return nil;
    }
    NSString *bound=(S_ISREG(st.st_mode) ? PCEOExistingRetainedPlistPath(root,identifier) : nil);
    NSString *canonicalPath=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByAppendingPathComponent:[path lastPathComponent]];
    if (bound!=nil && ![bound isEqual:canonicalPath]) bound=nil;
    NSDictionary *record=(bound!=nil ? PCEOReadBoundDictionaryPropertyList(bound) : nil);
    id generation=[record objectForKey:@"generationOrdinal"];
    BOOL validGeneration=(!requireGeneration || PCEOPositiveOrdinal(generation,NULL));
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:key] isEqual:identifier] || !validGeneration) {
        [self noteAuthorityReadFailureAtPath:path what:@"named authority is unreadable or malformed"];
        return nil;
    }
    return record;
}

- (NSDictionary *)frameworkRecord:(NSString *)identifier
{
    return [self namedAuthorityRecord:identifier prefix:@"FRAME" root:[self rootNamed:@"Frameworks"] key:@"frameworkIdentifier" requireGeneration:YES];
}

- (NSDictionary *)retainedHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier
{
    if ([_ledger hasIncompleteScientificMutation]) return nil;
    if (!PCEOValidRetainedIdentifier(revisionIdentifier) || ![revisionIdentifier hasPrefix:@"HREV-"] || !PCEONonEmptyString(hypothesisIdentifier)) return nil;
    NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"EpistemicHypotheses"],revisionIdentifier);
    NSDictionary *record=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
    if ([record isKindOfClass:[NSDictionary class]] && !PCEOPositiveOrdinal([record objectForKey:@"revisionOrdinal"],NULL)) {
        [self noteAuthorityReadFailureAtPath:path what:@"hypothesis revision ordinal is malformed"];
        return nil;
    }
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"revisionIdentifier"] isEqual:revisionIdentifier] ||
        ![[record objectForKey:@"hypothesisIdentifier"] isEqual:hypothesisIdentifier] || ![[record objectForKey:@"openQuestionEntries"] isKindOfClass:[NSArray class]]) return nil;
    return record;
}

- (NSDictionary *)hypothesisCreationForOwnerTransaction:(NSString *)transaction lineage:(NSString *)lineage
{
    NSDictionary *unknown=[NSDictionary dictionaryWithObject:@"UNKNOWN" forKey:@"status"];
    if (!PCEOValidRetainedIdentifier(transaction) || !PCEOValidRetainedIdentifier(lineage) || ![self hypothesisMarkHolds:NO present:NULL]) return unknown;
    NSArray *all=[self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
    if (all==nil || [self authorityReadFailure]!=nil) return unknown;
    NSDictionary *found=nil;
    for (NSDictionary *record in all) {
        unsigned int ordinal=0U;
        NSString *revision=[record objectForKey:@"revisionIdentifier"], *hypothesis=[record objectForKey:@"hypothesisIdentifier"];
        if (!PCEOPositiveOrdinal([record objectForKey:@"revisionOrdinal"],&ordinal) ||
            ![[self retainedHypothesisRevision:revision hypothesis:hypothesis] isEqual:record]) return unknown;
        id witness=[record objectForKey:@"ownerTransactionIdentifier"];
        if (ordinal==1U && !PCEOValidRetainedIdentifier(witness)) return unknown;
        if ([witness isEqual:transaction]) {
            if (ordinal!=1U || found!=nil) return unknown;
            found=record;
        }
    }
    NSDictionary *snapshot=[_ledger readOnlyTransitionAuthoritySnapshot];
    if (![snapshot isKindOfClass:[NSDictionary class]]) return unknown;
    NSMutableArray *transitions=[NSMutableArray array];
    for (NSDictionary *pair in [snapshot objectForKey:@"transitions"]) {
        NSDictionary *state=[pair objectForKey:@"state"], *transition=[pair objectForKey:@"transition"];
        if ([[transition objectForKey:@"ownerMutationTransaction"] isEqual:transaction]) [transitions addObject:transition];
        if ([[transition objectForKey:@"transitionOrdinal"] unsignedIntValue]!=1U) continue;
        if (![[[state objectForKey:@"claimMetadata"] objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"]) continue;
        if (!PCEOValidRetainedIdentifier([transition objectForKey:@"ownerMutationTransaction"]) ||
            !PCEOValidRetainedIdentifier([transition objectForKey:@"ownerMutationLineage"]) ||
            ![[transition objectForKey:@"ownerMutationWitnessVersion"] isEqual:[NSNumber numberWithInt:2]]) return unknown;
    }
    int count=(int)[transitions count];
    if (found==nil) return (count==0 ? [NSDictionary dictionaryWithObject:@"NONE" forKey:@"status"] : unknown);
    NSString *stateID=[found objectForKey:@"ledgerStateItemIdentifier"];
    NSDictionary *state=[_ledger stateItemForIdentifier:stateID], *metadata=[state objectForKey:@"claimMetadata"];
    if (![[metadata objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"] ||
        ![[metadata objectForKey:@"hypothesis_identifier"] isEqual:[found objectForKey:@"hypothesisIdentifier"]] ||
        ![[state objectForKey:@"claim"] isEqual:[found objectForKey:@"claim"]]) return unknown;
    NSString *first=nil;
    NSMutableArray *transitionIDs=[NSMutableArray array];
    NSArray *ordered=[transitions sortedArrayUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"transitionOrdinal" ascending:YES] autorelease]]];
    for (NSDictionary *transition in ordered) {
        if (![[transition objectForKey:@"stateItemIdentifier"] isEqual:stateID] ||
            ![[transition objectForKey:@"ownerMutationLineage"] isEqual:lineage] ||
            ![[transition objectForKey:@"ownerMutationWitnessVersion"] isEqual:[NSNumber numberWithInt:2]]) return unknown;
        unsigned int ordinal=[[transition objectForKey:@"transitionOrdinal"] unsignedIntValue];
        if (ordinal==1U) {
            if (first!=nil || !PCEOValidRetainedIdentifier([transition objectForKey:@"transitionIdentifier"]) ||
                ![[transition objectForKey:@"fromStatus"] isEqual:@""] || ![[transition objectForKey:@"toStatus"] isEqual:@"HYPOTHESIS"]) return unknown;
            first=[transition objectForKey:@"transitionIdentifier"];
        } else if (ordinal==2U) {
            BOOL supported=NO;
            for (NSDictionary *revision in all) {
                BOOL known=NO; PCEHypothesisMaturity maturity=PCEOMaturityValue([revision objectForKey:@"maturity"],&known);
                const char *target=(known ? PCECLedgerStatusForMaturity(maturity) : NULL);
                NSArray *revisionEvidence=PCEONormalisedStringArray([revision objectForKey:@"evidenceReferences"]);
                NSString *expectedSuccessor=@"";
                if (maturity==PCE_HYPOTHESIS_SUPERSEDED) {
                    NSDictionary *successor=[self latestHypothesisRecord:[revision objectForKey:@"successorHypothesisIdentifier"]];
                    expectedSuccessor=[successor objectForKey:@"ledgerStateItemIdentifier"];
                }
                if (target!=NULL && [[revision objectForKey:@"hypothesisIdentifier"] isEqual:[found objectForKey:@"hypothesisIdentifier"]] &&
                    [[revision objectForKey:@"ledgerStateItemIdentifier"] isEqual:stateID] &&
                    [[revision objectForKey:@"reason"] isEqual:[transition objectForKey:@"reason"]] &&
                    [[revision objectForKey:@"creator"] isEqual:[transition objectForKey:@"creator"]] &&
                    revisionEvidence!=nil && [revisionEvidence isEqual:[transition objectForKey:@"evidenceReferences"]] &&
                    expectedSuccessor!=nil && [expectedSuccessor isEqual:[transition objectForKey:@"successorStateItemIdentifier"]] &&
                    [[transition objectForKey:@"toStatus"] isEqual:[NSString stringWithUTF8String:target]]) supported=YES;
            }
            if (!supported || ![[transition objectForKey:@"fromStatus"] isEqual:@"HYPOTHESIS"] ||
                (![[transition objectForKey:@"toStatus"] isEqual:@"DISPROVED"] && ![[transition objectForKey:@"toStatus"] isEqual:@"SUPERSEDED"])) return unknown;
        } else {
            return unknown;
        }
        if (!PCEOValidRetainedIdentifier([transition objectForKey:@"transitionIdentifier"])) return unknown;
        [transitionIDs addObject:[transition objectForKey:@"transitionIdentifier"]];
    }
    BOOL published=([[snapshot objectForKey:@"current"] objectForKey:stateID]!=nil);
    if ((!published && count!=0) || (published && first==nil)) return unknown;
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"CREATED",@"status",found,@"record",nil];
    [result setObject:transitionIDs forKey:@"ledger_transitions"];
    if (first!=nil) [result setObject:[NSArray arrayWithObjects:first,[found objectForKey:@"revisionIdentifier"],nil] forKey:@"record_ids"];
    return result;
}

- (void)setRevisionOwnerTransaction:(NSString *)transactionIdentifier
{
    [_revisionOwnerTransaction release];
    _revisionOwnerTransaction=([transactionIdentifier isKindOfClass:[NSString class]] ? [transactionIdentifier copy] : nil);
}

- (void)setReconciliationOwnerTransaction:(NSString *)transactionIdentifier
{
    [_reconciliationOwnerTransaction release];
    _reconciliationOwnerTransaction=([transactionIdentifier isKindOfClass:[NSString class]] ? [transactionIdentifier copy] : nil);
}

static NSDictionary *PCEOReconciliationReceiptPayload(NSDictionary *result)
{
    NSMutableDictionary *payload=[NSMutableDictionary dictionary];
    NSArray *keys=[NSArray arrayWithObjects:@"reconciliationIdentifier",@"no_change",@"scientificPositionChange",@"scientificPositionNote",nil];
    for (NSString *key in keys) if ([result objectForKey:key]!=nil) [payload setObject:[result objectForKey:key] forKey:key];
    return payload;
}

- (BOOL)reconciliationIdentifierAbsent:(NSString *)identifier transaction:(NSString *)transactionIdentifier
{
    if (!PCEOValidRetainedIdentifier(identifier) || ![identifier hasPrefix:@"RECON-"] ||
        [self retainedReconciliationStateForTransaction:transactionIdentifier]!=0) return NO;
    NSString *path=[[self rootNamed:@"Reconciliations"] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    struct stat st;
    return pc_df_confirm_parent_directory([path fileSystemRepresentation])==0 &&
        lstat([path fileSystemRepresentation],&st)!=0 && errno==ENOENT;
}

- (int)retainedReconciliationStateForTransaction:(NSString *)transactionIdentifier
{
    if (!PCEOValidRetainedIdentifier(transactionIdentifier)) return -1;
    NSArray *records=[self plistRecordsAtRoot:[self rootNamed:@"Reconciliations"]];
    if ([self authorityReadFailure]!=nil) return -1;
    for (NSDictionary *record in records) {
        if (!PCEOValidReconciliationImpact(record)) return -1;
        id witness=[record objectForKey:@"ownerReconciliationWitness"];
        if (witness!=nil) {
            NSArray *positions=[NSArray arrayWithObjects:[NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_ADVANCED)],
                [NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_CHANGED)],
                [NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_UNCHANGED)],nil];
            if (![witness isKindOfClass:[NSDictionary class]] ||
                !PCEOValidRetainedIdentifier([witness objectForKey:@"transactionIdentifier"]) ||
                ![[witness objectForKey:@"scientificPositionChange"] isKindOfClass:[NSString class]] ||
                ![positions containsObject:[witness objectForKey:@"scientificPositionChange"]]) return -1;
        }
        if ([[witness objectForKey:@"transactionIdentifier"] isEqual:transactionIdentifier]) return 1;
    }
    return 0;
}

- (NSDictionary *)currentReconciliationReceiptForTransaction:(NSString *)transactionIdentifier
{
    if (!PCEOValidRetainedIdentifier(transactionIdentifier)) return nil;
    NSDictionary *control=[self loadControl], *receipt=[control objectForKey:@"lastReconciliationTransactionReceipt"];
    NSDictionary *payload=([receipt isKindOfClass:[NSDictionary class]] ? [receipt objectForKey:@"payload"] : nil);
    NSString *identifier=[control objectForKey:@"lastReconciliationIdentifier"];
    if (![control isKindOfClass:[NSDictionary class]] || ![payload isKindOfClass:[NSDictionary class]] ||
        ![[receipt objectForKey:@"transactionIdentifier"] isEqual:transactionIdentifier] ||
        !PCEOValidRetainedIdentifier(identifier) || ![[payload objectForKey:@"reconciliationIdentifier"] isEqual:identifier]) return nil;
    NSSet *allowed=[NSSet setWithObjects:@"reconciliationIdentifier",@"no_change",@"scientificPositionChange",@"scientificPositionNote",nil];
    for (id key in payload) if (![allowed containsObject:key]) return nil;
    NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"Reconciliations"],identifier);
    NSData *recordData=(path!=nil ? PCEOReadBoundRegularFile(path) : nil);
    NSString *fingerprint=PCEODataSHA256(recordData);
    if (![fingerprint isKindOfClass:[NSString class]] || ![fingerprint isEqual:[receipt objectForKey:@"recordSHA256"]]) return nil;
    id record=[NSPropertyListSerialization propertyListFromData:recordData mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (!PCEOValidReconciliationImpact(record) || ![[record objectForKey:@"reconciliationIdentifier"] isEqual:identifier]) return nil;
    NSDictionary *ownerWitness=[record objectForKey:@"ownerReconciliationWitness"];
    id noChange=[payload objectForKey:@"no_change"];
    id position=[payload objectForKey:@"scientificPositionChange"];
    NSArray *validPositions=[NSArray arrayWithObjects:[NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_ADVANCED)],
        [NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_CHANGED)],
        [NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_UNCHANGED)],nil];
    if (ownerWitness!=nil && (![ownerWitness isKindOfClass:[NSDictionary class]] ||
        !PCEOValidRetainedIdentifier([ownerWitness objectForKey:@"transactionIdentifier"]) ||
        ![[ownerWitness objectForKey:@"scientificPositionChange"] isKindOfClass:[NSString class]] ||
        ![validPositions containsObject:[ownerWitness objectForKey:@"scientificPositionChange"]])) return nil;
    if (noChange!=nil && (![noChange isKindOfClass:[NSNumber class]] || ![noChange boolValue])) return nil;
    if ([noChange boolValue]) {
        if (![position isEqual:[NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_UNCHANGED)]] ||
            ([ownerWitness isKindOfClass:[NSDictionary class]] && [[ownerWitness objectForKey:@"transactionIdentifier"] isEqual:transactionIdentifier])) return nil;
    } else if (![ownerWitness isKindOfClass:[NSDictionary class]] ||
        ![[ownerWitness objectForKey:@"transactionIdentifier"] isEqual:transactionIdentifier] ||
        ![[ownerWitness objectForKey:@"scientificPositionChange"] isEqual:position]) return nil;
    if (![position isKindOfClass:[NSString class]] || ![validPositions containsObject:position] ||
        ([payload objectForKey:@"scientificPositionNote"]!=nil && ![[payload objectForKey:@"scientificPositionNote"] isKindOfClass:[NSString class]]) ||
        ([payload objectForKey:@"no_change"]!=nil && ![[payload objectForKey:@"no_change"] isKindOfClass:[NSNumber class]])) return nil;
    NSString *expectedNote=nil;
    if ([noChange boolValue]) expectedNote=[PCEOWithUnchangedNote(PCEOWithPositionChange([NSDictionary dictionary],PCEC_POSITION_UNCHANGED),@"reconcile_epistemic_impact") objectForKey:@"scientificPositionNote"];
    else if ([position isEqual:[NSString stringWithUTF8String:PCECPositionChangeName(PCEC_POSITION_UNCHANGED)]])
        expectedNote=@"The reconciliation is recorded; the scientific position is unchanged.";
    id note=[payload objectForKey:@"scientificPositionNote"];
    if (!((note==nil && expectedNote==nil) || [note isEqual:expectedNote])) return nil;
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:record];
    [result removeObjectForKey:@"ownerReconciliationWitness"];
    for (NSString *key in allowed) if ([payload objectForKey:key]!=nil) [result setObject:[payload objectForKey:key] forKey:key];
    return result;
}

- (NSDictionary *)latestHypothesisRecord:(NSString *)identifier
{
    if (!PCEONonEmptyString(identifier)) return nil;
    NSArray *records = [self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
    if ([self authorityReadFailure]!=nil) return nil;
    NSDictionary *latest = nil;
    unsigned int best = 0U;
    NSEnumerator *e = [records objectEnumerator]; NSDictionary *record = nil;
    while ((record = [e nextObject]) != nil) {
        if (![[record objectForKey:@"hypothesisIdentifier"] isEqualToString:identifier] ||
            ![[record objectForKey:@"revisionOrdinal"] isKindOfClass:[NSNumber class]]) continue;
        unsigned int revision = [[record objectForKey:@"revisionOrdinal"] unsignedIntValue];
        if (latest != nil && revision == best) {   /* G5C9 CD-19: a duplicate revision is damage, never resolved by file order */
            [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"]
                                            what:[NSString stringWithFormat:@"hypothesis %@ has two revisions numbered %u", identifier, revision]];
            return nil;
        }
        if (latest == nil || revision > best) { latest = record; best = revision; }
    }
    return latest;
}

- (NSDictionary *)testRecord:(NSString *)identifier
{
    return [self namedAuthorityRecord:identifier prefix:@"TEST" root:[self rootNamed:@"TestContracts"] key:@"testIdentifier" requireGeneration:NO];
}

- (BOOL)hypothesisIdentifiersExist:(NSArray *)identifiers
{
    NSEnumerator *e = [identifiers objectEnumerator]; NSString *identifier = nil;
    while ((identifier = [e nextObject]) != nil)
        if ([self latestHypothesisRecord:identifier] == nil) return NO;
    return YES;
}

- (NSDictionary *)receiptTestRevalidationRecord:(NSString *)identifier
{
    NSString *root=[self rootNamed:@"TestRevalidations"];
    NSDictionary *review=[self namedAuthorityRecord:identifier prefix:@"TREV" root:root key:@"revalidationIdentifier" requireGeneration:NO];
    if (review!=nil && (!PCEOTestRevalidationDisposition([review objectForKey:@"disposition"]) || !PCEOPositiveOrdinal([review objectForKey:@"revalidationOrdinal"],NULL))) {
        [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]] what:@"named test revalidation is malformed"];
        return nil;
    }
    return review;
}

- (BOOL)recordIdentifierExists:(NSString *)identifier
{
    return [self recordIdentifierExists:identifier named:nil];
}

- (BOOL)recordIdentifierExists:(NSString *)identifier named:(NSDictionary *)named
{
    if (!PCEONonEmptyString(identifier)) return NO;
    /* A TEST is owned by its contract, not by a later revalidation that
     * happens to cite it.  Bind the requested contract before scanning
     * other representations of trigger identity. */
    if ([identifier hasPrefix:@"TEST-"]) return [self testRecord:identifier]!=nil;
    if ([identifier hasPrefix:@"FRAME-"]) {
        NSDictionary *framework=[named objectForKey:@"currentFrameworkIdentifier"];
        if ([[framework objectForKey:@"frameworkIdentifier"] isEqual:identifier]) {
            if (PCEOPositiveOrdinal([framework objectForKey:@"generationOrdinal"],NULL)) return YES;
            [self noteAuthorityReadFailureAtPath:[[self rootNamed:@"Frameworks"] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]] what:@"named framework generation is malformed"];
            return NO;
        }
        return [self frameworkRecord:identifier]!=nil;
    }
    if ([identifier hasPrefix:@"TREV-"]) return [self receiptTestRevalidationRecord:identifier]!=nil;
    if ([_ledger evidenceForIdentifier:identifier] != nil || [_ledger stateItemForIdentifier:identifier] != nil) return YES;
    /* breadth entities are first-class scientific provenance too.  A
     * reconciliation is often caused by the disposition/evidence change of an
     * exact retained GAP-* or source-coverage obligation.  Those identifiers
     * live inside the authoritative breadth record rather than in a standalone
     * plist root, so resolve them explicitly instead of forcing the model to
     * cite an unrelated EVD-* merely to satisfy identifier plumbing. */
    NSDictionary *breadth=(named!=nil ? [named objectForKey:@"currentBreadthReconciliationIdentifier"] : [self currentBreadthReconciliationRecord]);
    NSMutableArray *breadthCollections=[NSMutableArray array];
    id gapCollection=[breadth objectForKey:@"evidenceGaps"];
    id sourceCollection=[breadth objectForKey:@"sourceCoverage"];
    if ([gapCollection isKindOfClass:[NSArray class]]) [breadthCollections addObject:gapCollection];
    if ([sourceCollection isKindOfClass:[NSArray class]]) [breadthCollections addObject:sourceCollection];
    NSEnumerator *bce=[breadthCollections objectEnumerator]; NSArray *collection=nil;
    while ((collection=[bce nextObject])!=nil) {
        if (![collection isKindOfClass:[NSArray class]]) continue;
        NSEnumerator *bie=[collection objectEnumerator]; NSDictionary *item=nil;
        while ((item=[bie nextObject])!=nil)
            if ([[item objectForKey:@"id"] isEqualToString:identifier]) return YES;
    }
    /* 4.2.2.14.13 — reconciliation triggers are cross-subsystem provenance
     * identifiers, not only EpistemicOrchestrator-owned records.  Returned
     * acquisition READY state, checkpoint recovery and other durable lifecycle
     * events can legitimately name request/preflight/checkpoint identifiers.
     * Treat those first-class retained records as mechanically resolvable
     * rather than forcing the model to substitute unrelated EVD identifiers. */
    NSArray *roots = [NSArray arrayWithObjects:@"Frameworks", @"EpistemicHypotheses", @"HypothesisRelations",
        @"EvidenceInterpretations", @"TestContracts", @"TestRevalidations", @"Reconciliations",
        @"StrategicFrontiers", @"BreadthReconciliations", @"AcquisitionPackets", @"TrustedFrontierCheckpoints",
        @"BlockedPreflights", @"EvidenceRequests", @"ResultManifests", @"InterventionPlans", @"UserTestRequests", @"CapabilityRequests", @"DerivedGapOrigins", nil];
    NSEnumerator *re = [roots objectEnumerator]; NSString *name = nil;
    NSString *unreadablePath=nil;
    while ((name = [re nextObject]) != nil) {
        NSString *root=[self rootNamed:name];
        /* HYP identities are embedded in HREV files; their complete history is
         * needed to validate a named hypothesis, so retain its strict owner. */
        if ([name isEqualToString:@"EpistemicHypotheses"] && [identifier hasPrefix:@"HYP-"]) {
            NSArray *records=[self plistRecordsAtRoot:root];
            if ([self authorityReadFailure]!=nil) return NO;
            for (NSDictionary *record in records)
                if ([[record objectForKey:@"hypothesisIdentifier"] isEqualToString:identifier]) return YES;
            continue;
        }
        NSArray *files=PCEORecordDirectoryListing(root);
        if (files==nil) { [self noteAuthorityReadFailureAtPath:root what:@"record directory is present but unreadable"]; return NO; }
        NSEnumerator *e=[[files sortedArrayUsingSelector:@selector(compare:)] objectEnumerator]; NSString *file=nil;
        while ((file=[e nextObject])!=nil) {
            if (!PCEOIsAuthorityRecordName(file)) continue;
            NSString *path=[root stringByAppendingPathComponent:file];
            NSDictionary *record=nil;
            NSString *snapshotKey=([name isEqual:@"Frameworks"] ? @"currentFrameworkIdentifier" : ([name isEqual:@"BreadthReconciliations"] ? @"currentBreadthReconciliationIdentifier" : ([name isEqual:@"Reconciliations"] ? @"lastReconciliationIdentifier" : nil)));
            NSDictionary *known=(snapshotKey!=nil ? [named objectForKey:snapshotKey] : nil);
            NSString *knownID=([name isEqual:@"Frameworks"] ? [known objectForKey:@"frameworkIdentifier"] : ([name isEqual:@"BreadthReconciliations"] ? [known objectForKey:@"breadthReconciliationIdentifier"] : [known objectForKey:@"reconciliationIdentifier"]));
            if ([knownID isEqual:[file stringByDeletingPathExtension]]) record=known;
            if (record==nil) record=PCEOReadBoundDictionaryPropertyList(path);
            if (record==nil) {
                if ([[file stringByDeletingPathExtension] isEqualToString:identifier]) {
                    [self noteAuthorityReadFailureAtPath:path what:@"named authority record is unreadable or malformed"];
                    return NO;
                }
                if (unreadablePath==nil) unreadablePath=path;
                continue;
            }
            NSArray *keys = [NSArray arrayWithObjects:@"frameworkIdentifier",@"hypothesisIdentifier",@"revisionIdentifier",@"relationIdentifier",
                @"interpretationIdentifier",@"testIdentifier",@"revalidationIdentifier",@"reconciliationIdentifier",
                @"strategicFrontierIdentifier",@"breadthReconciliationIdentifier",@"acquisitionPacketIdentifier",
                @"checkpointIdentifier",@"blockedPreflightIdentifier",@"requestIdentifier",@"resultManifestID",@"interventionPlanIdentifier",@"gapIdentifier",nil];
            NSEnumerator *ke = [keys objectEnumerator]; NSString *key = nil;
            while ((key = [ke nextObject]) != nil)
                if ([[record objectForKey:key] isEqualToString:identifier]) return YES;
        }
    }
    if (unreadablePath!=nil)
        [self noteAuthorityReadFailureAtPath:unreadablePath what:@"trigger identity cannot be resolved through an unreadable record"];
    return NO;
}

- (BOOL)closureAccountedWorkIdentifierExists:(NSString *)identifier
{
    return [self closureAccountedWorkIdentifierExists:identifier breadth:[self currentBreadthReconciliationRecord]];
}

- (BOOL)closureAccountedWorkIdentifierExists:(NSString *)identifier breadth:(NSDictionary *)breadth
{
    /* Only identities whose lifecycle is consumed by terminal closure may
     * satisfy ACCOUNTED_BY_RETAINED_WORK / MATERIAL_RESIDUAL bookkeeping.
     * Evidence, state items and arbitrary retained records deliberately do
     * not qualify merely because they exist. */
    if (!PCEONonEmptyString(identifier)) return NO;
    NSArray *gaps=([[breadth objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]]?[breadth objectForKey:@"evidenceGaps"]:[NSArray array]);
    NSEnumerator *ge=[gaps objectEnumerator]; NSDictionary *gap=nil;
    while((gap=[ge nextObject])!=nil)
        if ([[gap objectForKey:@"id"] isEqualToString:identifier]) return YES;
    if ([identifier hasPrefix:@"GAP-"])
        return [self retainedEvidenceGapWithIdentifier:identifier currentBreadth:breadth]!=nil;

    NSArray *plans=[self plistRecordsAtRoot:[self rootNamed:@"InterventionPlans"]];
    NSEnumerator *pe=[plans objectEnumerator]; NSDictionary *plan=nil;
    while((plan=[pe nextObject])!=nil) {
        if ([[plan objectForKey:@"interventionPlanIdentifier"] isEqualToString:identifier] &&
            [[plan objectForKey:@"requestedPaths"] isKindOfClass:[NSArray class]]) return YES;
    }
    return NO;
}

- (NSDictionary *)createFrameworkWithQuestion:(NSString *)question
                                    dimensions:(NSArray *)dimensions
                            evidenceReferences:(NSArray *)evidenceReferences
                                         reason:(NSString *)reason
                                        creator:(NSString *)creator
{
    NSArray *dims = PCEONormalisedStringArray(dimensions);
    NSArray *refs = PCEONormalisedStringArray(evidenceReferences);
    if (!PCEONonEmptyString(question) || !PCEONonEmptyString(reason))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Framework question and reason are required.");
    if (dims == nil || [dims count]==0U || refs == nil || ![self evidenceReferencesExist:refs])
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Framework requires one or more dimensions and valid resolved evidence references.");
    NSMutableDictionary *control = [self loadControl];
    if (control==nil || [self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
    {
        /* G5C9 CD-18: control is checked against the append-only science records it points into.  The generation never
         * falls below the highest one retained (so no framework generation is minted twice).  Duplicate generations or
         * strategic revisions are damage (latched as an authority read failure).  Gate 1 (Stage 2d): an older pointer no longer
         * arms requalification flags; the pointer simply keeps naming the last committed record. */
        BOOL dupF = NO;
        unsigned int maxGen = [self highestOrdinal:@"generationOrdinal" inRootNamed:@"Frameworks" perKey:nil duplicate:&dupF];
        unsigned int gen = [[control objectForKey:@"frameworkGeneration"] unsignedIntValue];
        if (dupF)
            [self noteAuthorityReadFailureAtPath:[self controlPath] what:@"framework generations are duplicated"];
        if (gen < maxGen) {
            NSMutableDictionary *raised = [self pointerControlFromPriorControl:control];
            [raised setObject:[NSNumber numberWithUnsignedInt:maxGen] forKey:@"frameworkGeneration"];
            control=raised;
        }
    }
    if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
    unsigned int generation = [[control objectForKey:@"frameworkGeneration"] unsignedIntValue] + 1U;
    NSString *parent = [control objectForKey:@"currentFrameworkIdentifier"];
    NSString *identifier = PCEOIdentifier(@"FRAME",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_FRAME", @"kind", @"FRAME"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    NSMutableArray *dimensionRecords=[NSMutableArray array];
    NSEnumerator *dimensionEnumerator=[dims objectEnumerator]; NSString *dimensionDescription=nil;
    while ((dimensionDescription=[dimensionEnumerator nextObject])!=nil) {
        NSString *dimensionIdentifier=PCEOIdentifier(@"DIM",_investigationPath);
        if (dimensionIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_DIM", @"kind", @"DIM"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
        [dimensionRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            dimensionIdentifier,@"dimensionIdentifier",dimensionDescription,@"description",nil]];
    }
    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        identifier,@"frameworkIdentifier", [NSNumber numberWithUnsignedInt:generation],@"generationOrdinal",
        question,@"question", dims,@"dimensions", dimensionRecords,@"dimensionRecords",
        (PCEONonEmptyString(parent)?parent:@""),@"parentFrameworkIdentifier",
        refs,@"evidenceReferences", reason,@"reason", (creator!=nil?creator:@"unknown"),@"creator", [NSDate date],@"createdAt", nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"Frameworks"]]) {
        NSArray *failedRecords=nil;
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"Frameworks"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"FRAMEWORK_GENERATION_DURABLE", PCEOFacts(@"CREATE_FRAMEWORK", @"framework_id", identifier),
            failedMutation, failedRecords, @"Could not retain framework generation.");
    }
    [control setObject:identifier forKey:@"currentFrameworkIdentifier"];
    [control setObject:[NSNumber numberWithUnsignedInt:generation] forKey:@"frameworkGeneration"];
    [control setObject:@"NOT_ASSESSED" forKey:@"frameworkAdequacy"];
    { NSDictionary *failure = [self commitPointerControl:control identifier:identifier root:[self rootNamed:@"Frameworks"] stage:@"FRAMEWORK_CONTROL_PERSISTENCE_FAILED"];
      if (failure != nil) return failure; }
    return PCEOResult(@"create_framework",record);
}

- (NSDictionary *)recordHypothesisWithClaim:(NSString *)claim
                                    maturity:(NSString *)maturity
                                 predictions:(NSArray *)predictions
                                  falsifiers:(NSArray *)falsifiers
                               openQuestions:(NSArray *)openQuestions
                          evidenceReferences:(NSArray *)evidenceReferences
                    originEvidenceReferences:(NSArray *)originEvidenceReferences
                         frameworkIdentifier:(NSString *)frameworkIdentifier
                                  assessment:(NSString *)assessment
                                      reason:(NSString *)reason
                                     creator:(NSString *)creator
{
    NSArray *pred = PCEONormalisedStringArray(predictions);
    NSArray *fals = PCEONormalisedStringArray(falsifiers);
    NSArray *questions = PCEONormalisedStringArray(openQuestions);
    NSArray *refs = PCEONormalisedStringArray(evidenceReferences);
    NSArray *origins = PCEONormalisedStringArray(originEvidenceReferences);
    BOOL known = NO; PCEHypothesisMaturity m = PCEOMaturityValue(maturity,&known);
    /* SO-01 / F1: any known maturity may be recorded at creation (SUPERSEDED excepted: no successor to name; held). */
    if (!PCEONonEmptyString(claim) || !PCEONonEmptyString(reason) || !known)
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Hypothesis claim, known maturity and reason are required.");
    if (PCECHypothesisCreateCheck(m)!=PCEC_HYP_OK)
        return PCEOModelRefusal(@"HYPOTHESIS_CREATION_MATURITY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,PCEOHypothesisLifecycleMessage(PCEC_HYP_CREATE_MATURITY_INVALID));
    if (pred==nil || fals==nil || questions==nil || refs==nil || origins==nil)
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Hypothesis arrays must contain non-empty strings.");
    /* A3 R3 (G3): a TESTABLE/ACTIVE hypothesis without a prediction or falsifier is the model's record as it states it (was refused);
     * a hypothesis needs no framework to exist first.  Only an explicitly named framework must exist (A1). */
    if ((frameworkIdentifier != nil && ![frameworkIdentifier isKindOfClass:[NSString class]]) ||
        (assessment != nil && ![assessment isKindOfClass:[NSString class]]))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Optional framework_id and assessment must be strings when supplied.");
    if (PCEONonEmptyString(frameworkIdentifier) && [self frameworkRecord:frameworkIdentifier] == nil) {
        if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"framework_id does not name a retained framework generation.");
    }
    NSString *framework = (PCEONonEmptyString(frameworkIdentifier) ? frameworkIdentifier : @"");
    /* provenance A.3 (I7): the ledger's reference prechecks run here, BEFORE reconciliation is armed (this is
     * -[PCEpistemicLedger evidenceReferencesExist:] over the same identifiers).  amend-provenance §5.2: a cited record that is
     * present but does not validate is a host integrity fault, not the model's citation. */
    if (![self evidenceReferencesExist:refs] || ![self evidenceReferencesExist:origins]) {
        NSMutableArray *cited=[NSMutableArray arrayWithArray:refs]; [cited addObjectsFromArray:origins];
        NSDictionary *integrity=[self evidenceIntegrityFaultForReferences:cited];
        if (integrity != nil) return integrity;
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Hypothesis evidence/origin references must resolve to retained evidence.");
    }
    /* A settled count alone does not prove that retained revisions are
     * ordered. Validate the history before reserving identities or writing
     * the ledger for a new hypothesis. */
    (void)[self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
    if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
    NSString *hypothesisIdentifier = PCEOIdentifier(@"HYP",_investigationPath);
    if (hypothesisIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_HYP", @"kind", @"HYP"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    NSMutableArray *openQuestionEntries=[NSMutableArray array];
    NSEnumerator *questionEntryEnumerator=[questions objectEnumerator]; NSString *questionEntryText=nil;
    while((questionEntryText=[questionEntryEnumerator nextObject])!=nil) {
        NSString *openQuestionIdentifier=PCEOIdentifier(@"OQ",_investigationPath);
        if (openQuestionIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_OQ", @"kind", @"OQ"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
        [openQuestionEntries addObject:[NSDictionary dictionaryWithObjectsAndKeys:openQuestionIdentifier,@"openQuestionIdentifier",questionEntryText,@"question",@"OPEN",@"status",[NSArray array],@"evidenceReferences",@"",@"rationale",nil]];
    }
    NSMutableArray *allEvidence = [NSMutableArray arrayWithArray:refs];
    NSEnumerator *oe=[origins objectEnumerator]; NSString *oid=nil; while((oid=[oe nextObject])!=nil) if(![allEvidence containsObject:oid]) [allEvidence addObject:oid];
    NSDictionary *metadata = [NSDictionary dictionaryWithObjectsAndKeys:
        @"HYPOTHESIS_CONTRACT",@"epistemic_contract_kind", hypothesisIdentifier,@"hypothesis_identifier",
        framework,@"framework_identifier", [maturity uppercaseString],@"initial_maturity", nil];
    /* G5C12-G5R2: prove the settled hypothesis store BEFORE anything is minted for the new hypothesis.  Otherwise a damaged
     * store (missing/malformed mark, lost revision) is only discovered inside writeRecord, after reconciliation was armed and
     * the Ledger state item committed: authority minted from a partial history (IR1 D-04). */
    if (![self hypothesisMarkHolds:NO present:NULL]) return [self authorityReadFailureResult];
    /* Charter "Scientific records: information, not permission": recording this arms no reconciliation requirement. */
    NSDictionary *ledgerResult = [_ledger createUnpublishedStateItemWithClaim:claim category:@"ACTIVE_HYPOTHESIS" status:@"HYPOTHESIS"
        confidence:(PCEONonEmptyString(assessment)?assessment:@"unassessed") evidenceReferences:allEvidence
        dependencyStateItemIdentifiers:[NSArray array] claimMetadata:metadata creator:creator reason:reason error:NULL];
    if (![[ledgerResult objectForKey:@"ok"] boolValue])   /* provenance A.3 (I7) */
        return ledgerResult;
    NSString *stateIdentifier = [[ledgerResult objectForKey:@"result"] objectForKey:@"stateItemIdentifier"];
    NSString *revisionIdentifier = PCEOIdentifier(@"HREV",_investigationPath);
    if (revisionIdentifier==nil) return PCEOHostFaultWithMutation(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_HREV", @"kind", @"HREV"), PC_MUT_UNKNOWN, nil, @"The revision identifier could not be reserved after the state item was retained.");
    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        hypothesisIdentifier,@"hypothesisIdentifier", revisionIdentifier,@"revisionIdentifier",
        [NSNumber numberWithUnsignedInt:1U],@"revisionOrdinal", stateIdentifier,@"ledgerStateItemIdentifier",
        claim,@"claim", [maturity uppercaseString],@"maturity", pred,@"predictions", fals,@"falsifiers",
        questions,@"openQuestions", openQuestionEntries,@"openQuestionEntries", refs,@"evidenceReferences", origins,@"originEvidenceReferences",
        framework,@"frameworkIdentifier", (assessment!=nil?assessment:@""),@"assessment", reason,@"reason",
        (creator!=nil?creator:@"unknown"),@"creator", [NSDate date],@"createdAt", nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    if (PC_FAULT_FAILS("M09.Q2.HREV_WRITE_FAILURE") || ![self writeRecord:record identifier:revisionIdentifier root:[self rootNamed:@"EpistemicHypotheses"]]) {
        [self invalidateQuestionView];
        NSArray *failedRecords=nil;
        int mutation=[self mutationAfterFailedRecord:revisionIdentifier root:[self rootNamed:@"EpistemicHypotheses"] prior:nil records:&failedRecords];
        if (mutation==PC_MUT_NONE) mutation=PC_MUT_UNKNOWN; /* the inert STATE and identity reservations remain */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_CONTRACT_DURABLE", PCEOFacts(@"CREATE_HYPOTHESIS_RECORD", @"revision_id", revisionIdentifier), mutation, failedRecords, @"The hypothesis revision could not be retained; the earlier state is not published.");
    }
    {   /* SO-01 / F1: a hypothesis recorded at a retired maturity is projected into the ledger exactly as a revision to it would be */
        NSDictionary *projectionFailure=[self projectHypothesisRecordIntoLedger:record successorHypothesisIdentifier:nil creator:creator];
        if (projectionFailure!=nil) return PCRefusalAddingKnownEffects(projectionFailure,[NSArray arrayWithObject:stateIdentifier],YES);
    }
    return PCEOResult(@"record_hypothesis_contract",record);
}

- (NSDictionary *)reviseHypothesisContract:(NSString *)hypothesisIdentifier
                                   maturity:(NSString *)maturity
                                predictions:(NSArray *)predictions
                                 falsifiers:(NSArray *)falsifiers
                              openQuestions:(NSArray *)openQuestions
                    openQuestionDispositions:(NSArray *)openQuestionDispositions
                         evidenceReferences:(NSArray *)evidenceReferences
              successorHypothesisIdentifier:(NSString *)successorHypothesisIdentifier
                                 assessment:(NSString *)assessment
                                     reason:(NSString *)reason
                                    creator:(NSString *)creator
{
    NSDictionary *prior = [self latestHypothesisRecord:hypothesisIdentifier];
    if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
    if (prior == nil) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Unknown hypothesis identifier.");
    if ([[prior objectForKey:@"revisionOrdinal"] unsignedIntValue]==UINT_MAX)
        return PCEOHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"HYPOTHESIS_ORDINAL_AVAILABLE", PCEOFacts(@"REVISE_HYPOTHESIS", @"hypothesis_id", hypothesisIdentifier), @"The retained hypothesis revision ordinal cannot be advanced.");
    NSArray *pred=PCEONormalisedStringArray(predictions), *fals=PCEONormalisedStringArray(falsifiers), *questions=PCEONormalisedStringArray(openQuestions), *refs=PCEONormalisedStringArray(evidenceReferences);
    if (![openQuestionDispositions isKindOfClass:[NSArray class]]) return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"open_question_dispositions must be an array."), @"TYPE", @"open_question_dispositions", @"array", nil);
    BOOL known=NO; PCEHypothesisMaturity m=PCEOMaturityValue(maturity,&known);
    if (!known || !PCEONonEmptyString(reason) || pred==nil || fals==nil || questions==nil || refs==nil)
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Hypothesis revision fields are invalid.");
    if (![self evidenceReferencesExist:refs]) {
        NSMutableArray *unknown=[NSMutableArray array];
        NSDictionary *fault=[self evidenceIdentityAvailabilityFaultForReferences:refs unknown:unknown];
        if (fault!=nil) return fault;
        if ([unknown count]==0U) return PCEOHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"HYPOTHESIS_REVISION_EVIDENCE_AUTHORITY_READABLE", PCEOFacts(@"REVISE_HYPOTHESIS",@"reason",@"EVIDENCE_CHANGED"), @"Evidence authority changed while the revision was checked; no citation was judged.");
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Hypothesis revision evidence identifiers were not issued in this investigation: %@.",[unknown componentsJoinedByString:@", "]]);
    }
    /* A3 R3 (G3): no prediction/falsifier precondition on TESTABLE/ACTIVE (record completeness is the model's) */

    /* ENGINEERING_EXHAUSTION_DURABLE_OPEN_QUESTION_AUTHORITY.
     * OQ-* identities are minted once and survive hypothesis revisions.  A
     * live hypothesis cannot make an inconvenient question disappear by
     * reserializing a shorter array: every omitted OPEN/CARRIED question needs
     * an explicit typed disposition.  Whole-hypothesis SUPERSEDED/DISPROVED
     * retirement is the model's disposition (DESIGN-02 P2-4): the host checks only
     * that what it cites exists and is current. */
    NSArray *priorEntries=([[prior objectForKey:@"openQuestionEntries"] isKindOfClass:[NSArray class]]?[prior objectForKey:@"openQuestionEntries"]:nil);
    if (priorEntries==nil) {
        if (prior!=nil)
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_RECORD_HAS_TYPED_HOLDS", PCEOFacts(@"REVISE_HYPOTHESIS_OPEN_QUESTIONS", @"hypothesis_id", hypothesisIdentifier), @"The retained hypothesis record has no typed open-question entries (an unsupported record schema); it cannot be revised.");
        priorEntries=[NSArray array];
    }
    /* RETIREMENT_ADMISSION_CURRENTNESS_PARITY (DESIGN-02 P2-4): a disposition is never admitted already stale -- every cited
       ref of a DISPROVED/SUPERSEDED/REOPENED revision must currently hold derived authority (A2 currency, the same rule its
       standing uses).  There is no novelty or polarity requirement. */
    NSString *priorMaturity=([[prior objectForKey:@"maturity"] isKindOfClass:[NSString class]]?[[prior objectForKey:@"maturity"] uppercaseString]:@"");
    BOOL priorKnown=NO; PCEHypothesisMaturity priorValue=PCEOMaturityValue(priorMaturity,&priorKnown);
    BOOL priorRetired=(priorKnown && PCECMaturityRetired(priorValue));
    BOOL reopening=(priorRetired && m==PCE_HYPOTHESIS_REOPENED);
    /* A3 R3 (bookkeeping): a retired hypothesis revised to another maturity passes through an implicit REOPENED, which the host
     * records on the revision (implicitReopenFromMaturity) instead of refusing; it is a reopening for every downstream rule. */
    BOOL implicitReopen=(priorKnown && PCECHypothesisImplicitReopen(priorValue,m));
    if (implicitReopen) reopening=YES;
    BOOL retiring=PCECMaturityRetired(m);
    /* G5C7 HYPOTHESIS_LIFECYCLE (D2/D3): one canonical transition decision
     * (PCECHypothesisTransitionCheck).  Retired hypotheses change only by
     * REOPENED; SUPERSEDED needs an existing distinct successor (SO-01: REOPENED no longer requires a prior retirement).  No novelty or polarity requirement (DESIGN-02 P2-4). */
    NSString *successor=(PCEONonEmptyString(successorHypothesisIdentifier) ? successorHypothesisIdentifier : @"");
    {
        pcec_hyp_transition transition;
        pcec_hyp_check check;
        if (!priorKnown)
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_REVISION_CARRIES_UNKNOWN_HOLDS", PCEOFacts(@"REVISE_HYPOTHESIS_MATURITY", @"hypothesis_id", hypothesisIdentifier), @"The retained hypothesis revision carries an unknown maturity (an unsupported record schema); it cannot be revised.");
        memset(&transition,0,sizeof transition);
        transition.prior=priorValue;
        transition.next=m;
        /* A successor is a reference to an existing distinct record. Its
         * scientific maturity does not decide whether the model may cite it. */
        transition.successor_valid=((PCEONonEmptyString(successor) && ![successor isEqualToString:hypothesisIdentifier] &&
            [self latestHypothesisRecord:successor]!=nil) ? 1 : 0);
        if (retiring || reopening) {   /* A2 currency of what the disposition cites (see RETIREMENT_ADMISSION_CURRENTNESS_PARITY) */
            NSEnumerator *cre=[refs objectEnumerator]; NSString *cr=nil;
            while((cr=[cre nextObject])!=nil)
                if (![_ledger evidenceIdentifierHasCurrentDerivedAuthority:cr])
                    return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                        [NSString stringWithFormat:@"evidence %@ cited by this hypothesis disposition is no longer current (it was invalidated or rests on invalidated evidence); cite current evidence or omit it.",cr]),
                        @"CONFLICT", @"evidence_refs", @"current retained evidence identifiers", nil);
        }
        check=PCECHypothesisTransitionCheck(&transition);
        if (check!=PCEC_HYP_OK)
            return PCEOHypothesisLifecycleRefusal(check);   /* G5C16 G1: one literal code per core decision */
        if (PCEONonEmptyString(successor) && m!=PCE_HYPOTHESIS_SUPERSEDED)
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"successor_hypothesis_id applies only to a SUPERSEDED revision."), @"CONFLICT", @"successor_hypothesis_id", @"empty unless the revision status is SUPERSEDED", nil);
    }

    NSMutableDictionary *dispositionByID=[NSMutableDictionary dictionary];
    NSMutableDictionary *referencedDerivedOrigins=[NSMutableDictionary dictionary];
    NSEnumerator *ode=[openQuestionDispositions objectEnumerator]; NSDictionary *od=nil;
    while((od=[ode nextObject])!=nil) {
        if (![od isKindOfClass:[NSDictionary class]]) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each open_question_dispositions entry must be an object.");
        NSString *oqid=[od objectForKey:@"open_question_id"];
        NSString *disp=([[od objectForKey:@"disposition"] isKindOfClass:[NSString class]]?[[od objectForKey:@"disposition"] uppercaseString]:@"");
        NSArray *drefs=PCEONormalisedStringArray([od objectForKey:@"evidence_refs"]);
        NSString *drationale=[od objectForKey:@"rationale"];
        id rawResolutionGapID=[od objectForKey:@"resolution_gap_id"];
        if (rawResolutionGapID!=nil && ![rawResolutionGapID isKindOfClass:[NSString class]])
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"open_question_dispositions[].resolution_gap_id must be a string or omitted.");
        NSString *resolutionGapID=(rawResolutionGapID!=nil ? rawResolutionGapID : @"");
        id orderValue=[od objectForKey:@"statement_order"];
        if (orderValue!=nil && (![orderValue isKindOfClass:[NSString class]] ||
            (![[orderValue uppercaseString] isEqualToString:@"DISPOSITION_THEN_OPEN"] && ![[orderValue uppercaseString] isEqualToString:@"OPEN_THEN_DISPOSITION"])))
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"statement_order must be DISPOSITION_THEN_OPEN or OPEN_THEN_DISPOSITION when supplied.");
        if (!PCEONonEmptyString(oqid) || [dispositionByID objectForKey:oqid]!=nil || drefs==nil || !PCEONonEmptyString(drationale))
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Open-question disposition identity/evidence/rationale is malformed or duplicated.");
        /* Supplied references remain optional information for every
         * disposition, but an identity-typed reference must still have been
         * issued. Resolution currentness is a separate, stricter rule below. */
        if (![self evidenceReferencesExist:drefs]) {
            NSMutableArray *unknown=[NSMutableArray array];
            NSDictionary *fault=[self evidenceIdentityAvailabilityFaultForReferences:drefs unknown:unknown];
            if (fault!=nil) return fault;
            if ([unknown count]==0U) return PCEOHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"HYPOTHESIS_REVISION_EVIDENCE_AUTHORITY_READABLE", PCEOFacts(@"REVISE_HYPOTHESIS",@"reason",@"EVIDENCE_CHANGED"), @"Evidence authority changed while the disposition was checked; no citation was judged.");
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"open_question_dispositions[].evidence_refs contains identifiers not issued in this investigation: %@.",[unknown componentsJoinedByString:@", "]]);
        }
        NSDictionary *suppliedResolutionGap=nil;
        if (PCEONonEmptyString(resolutionGapID)) {
            if (!PCEOValidRetainedIdentifier(resolutionGapID) || ![resolutionGapID hasPrefix:@"GAP-"])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"open_question_dispositions[].resolution_gap_id must be a GAP identifier, or be omitted.");
            suppliedResolutionGap=[self retainedEvidenceGapWithIdentifier:resolutionGapID];
            if (suppliedResolutionGap==nil) {
                if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
                NSDictionary *origin=([resolutionGapID hasPrefix:@"GAP-AUTO-"] ? [self derivedGapOriginRecordForIdentifier:resolutionGapID] : nil);
                if (origin!=nil) {
                    /* Trace the registered historical suggestion only; this
                     * does not materialize a breadth gap or resolution. */
                    NSDictionary *earlier=[referencedDerivedOrigins objectForKey:resolutionGapID];
                    if (earlier!=nil && ![earlier isEqual:origin])
                        return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                            PCEOFacts(@"REVISE_OPEN_QUESTION",@"gap_id",resolutionGapID), @"The referenced derived-gap origin changed during revision.");
                    [referencedDerivedOrigins setObject:origin forKey:resolutionGapID];
                } else {
                    int issuance=([resolutionGapID hasPrefix:@"GAP-AUTO-"] ? [self derivedGapOriginPresenceForIdentifier:resolutionGapID] : [self gapIdentityIssuanceState:resolutionGapID]);
                    if (issuance!=0)
                        return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"GAP_IDENTITY_NAMESPACE_READABLE",
                            PCEOFacts(@"REVISE_OPEN_QUESTION",@"gap_id",resolutionGapID),
                            @"The supplied GAP identity or its retained authority is unavailable or invalid.");
                    return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                        [NSString stringWithFormat:@"open_question_dispositions[].resolution_gap_id %@ was never issued in this investigation.",resolutionGapID]);
                }
            }
        }
        if (![disp isEqualToString:@"RESOLVED_BY_THIS_EVIDENCE"] && ![disp isEqualToString:@"SUPERSEDED_NOT_MATERIAL"] && ![disp isEqualToString:@"CARRIED_AS_RESIDUAL"])
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Open-question disposition must be RESOLVED_BY_THIS_EVIDENCE, SUPERSEDED_NOT_MATERIAL or CARRIED_AS_RESIDUAL.");
        if ([disp isEqualToString:@"RESOLVED_BY_THIS_EVIDENCE"]) {
            /* A3 R3 (G3): resolving an open question needs no resolution gap and no gap basis covering it (was
             * the retired "hypothesis open question resolution gap basis required" refusal, and EPISTEMIC_ARGUMENT_INVALID for a missing resolution_gap_id or
             * refs outside the revision).  The evidence it cites must exist and be current (A2); the host adds those refs to the
             * revision's evidence_refs.  resolution_gap_id is optional traceability: when given it must be an issued GAP-* (A1),
             * and a gap whose resolution authority was withdrawn may not be cited as the answer (A2, kept). */
            if ([drefs count]>0U && ![self evidenceReferencesAllCurrent:drefs])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"RESOLVED_BY_THIS_EVIDENCE evidence_refs must be retained, current evidence.");
            if (suppliedResolutionGap!=nil) {
                /* OQ_RESOLUTION_ADMISSION_CURRENTNESS (A2): the same canonical GAP-currentness rule consumption applies */
                if ([self gapResolutionAuthorityWithdrawn:suppliedResolutionGap])
                    return PCEOModelRefusal(@"HYPOTHESIS_OPEN_QUESTION_RESOLUTION_GAP_AUTHORITY_WITHDRAWN", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"resolution_gap_id %@ is RESOLVED but its resolution authority is no longer current (a cited basis or one of its premises was invalidated); it cannot be cited as the answer to %@. Omit resolution_gap_id or cite current evidence.",resolutionGapID,oqid]);
            }
        } else if ([disp isEqualToString:@"SUPERSEDED_NOT_MATERIAL"]) {
            NSEnumerator *notMaterialRefEnumerator=[drefs objectEnumerator]; NSString *notMaterialRef=nil;
            while((notMaterialRef=[notMaterialRefEnumerator nextObject])!=nil) {
            }
        } /* CARRIED_AS_RESIDUAL may retain an optional issued resolution_gap_id as information; issuance was checked above. */
        [dispositionByID setObject:[NSDictionary dictionaryWithObjectsAndKeys:disp,@"disposition",drefs,@"evidenceReferences",drationale,@"rationale",resolutionGapID,@"resolutionGapIdentifier",(orderValue!=nil?[orderValue uppercaseString]:@"DISPOSITION_THEN_OPEN"),@"statementOrder",nil] forKey:oqid];
    }
    for (NSString *identifier in referencedDerivedOrigins) {
        NSDictionary *current=[self derivedGapOriginRecordForIdentifier:identifier];
        if (current==nil || ![current isEqual:[referencedDerivedOrigins objectForKey:identifier]])
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                PCEOFacts(@"REVISE_OPEN_QUESTION",@"gap_id",identifier), @"The referenced derived-gap origin changed or became unavailable during revision.");
    }
    refs=PCEpistemicRevisionEvidenceProjection(refs,openQuestionDispositions);
    if (refs==nil) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Open-question evidence references are invalid.");

    NSMutableArray *nextEntries=[NSMutableArray array];
    NSArray *currentQuestions=PCEpistemicRevisionQuestionProjection(questions,openQuestionDispositions,priorEntries);
    if (currentQuestions==nil) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Ordered open-question statements are invalid.");
    NSMutableSet *matchedCurrentQuestions=[NSMutableSet set];
    NSEnumerator *pee=[priorEntries objectEnumerator]; NSDictionary *priorEntry=nil;
    while((priorEntry=[pee nextObject])!=nil) {
        if (![priorEntry isKindOfClass:[NSDictionary class]]) continue;
        NSString *oqid=[priorEntry objectForKey:@"openQuestionIdentifier"];
        NSString *question=[priorEntry objectForKey:@"question"];
        NSString *priorStatus=([[priorEntry objectForKey:@"status"] isKindOfClass:[NSString class]]?[[priorEntry objectForKey:@"status"] uppercaseString]:@"OPEN");
        BOOL questionStillCurrent=(PCEONonEmptyString(question) && [questions containsObject:question]);
        NSDictionary *dispositionRecord=[dispositionByID objectForKey:oqid];
        if (questionStillCurrent) {
            [matchedCurrentQuestions addObject:question];
            if ([[dispositionRecord objectForKey:@"statementOrder"] isEqualToString:@"OPEN_THEN_DISPOSITION"]) {
                NSMutableDictionary *revised=[NSMutableDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",question,@"question",
                    [dispositionRecord objectForKey:@"disposition"],@"status",[dispositionRecord objectForKey:@"evidenceReferences"],@"evidenceReferences",
                    [dispositionRecord objectForKey:@"resolutionGapIdentifier"],@"resolutionGapIdentifier",[dispositionRecord objectForKey:@"rationale"],@"rationale",nil];
                [revised setObject:[NSDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",question,@"question",@"OPEN",@"status",[NSArray array],@"evidenceReferences",@"",@"rationale",nil] forKey:@"supersededOpenStatement"];
                if (![priorStatus isEqualToString:@"OPEN"] && ![priorStatus isEqualToString:@"CARRIED_AS_RESIDUAL"])
                    [revised setObject:[NSDictionary dictionaryWithObjectsAndKeys:priorStatus,@"disposition",([priorEntry objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",([priorEntry objectForKey:@"rationale"]?:@""),@"rationale",([priorEntry objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",nil] forKey:@"reopenedFromDispositionStatement"];
                [nextEntries addObject:revised];
                [dispositionByID removeObjectForKey:oqid];
                continue;
            }
            {   /* Rev5 closure (Haiku W1-21-006): listing a question again is the model's statement that it is open, so it is OPEN; a terminal
                 * disposition it had is kept on the entry as information (reopenedFromStatus), not silently erased from this revision. */
                NSMutableDictionary *reopened=[NSMutableDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",question,@"question",@"OPEN",@"status",[NSArray array],@"evidenceReferences",@"",@"rationale",nil];
                if (![priorStatus isEqualToString:@"OPEN"] && ![priorStatus isEqualToString:@"CARRIED_AS_RESIDUAL"]) {
                    [reopened setObject:priorStatus forKey:@"reopenedFromStatus"];
                    if ([priorEntry objectForKey:@"evidenceReferences"]!=nil) [reopened setObject:[priorEntry objectForKey:@"evidenceReferences"] forKey:@"reopenedFromEvidenceReferences"];
                    [reopened setObject:[NSDictionary dictionaryWithObjectsAndKeys:priorStatus,@"disposition",
                        ([priorEntry objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",
                        ([priorEntry objectForKey:@"rationale"]?:@""),@"rationale",
                        ([priorEntry objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",nil]
                        forKey:@"reopenedFromDispositionStatement"];
                }
                if (dispositionRecord!=nil) {   /* SO-01 / C21: relisted AND dispositioned in one revision: the relist is the current statement (OPEN);
                     * the disposition she also stated is retained on the entry as information, never refused and never erased. */
                    [reopened setObject:[NSDictionary dictionaryWithObjectsAndKeys:[dispositionRecord objectForKey:@"disposition"],@"disposition",
                        ([dispositionRecord objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",
                        ([dispositionRecord objectForKey:@"rationale"]?:@""),@"rationale",
                        ([dispositionRecord objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",nil] forKey:@"supersededDispositionStatement"];
                    [dispositionByID removeObjectForKey:oqid];
                }
                [nextEntries addObject:reopened];
            }
            continue;
        }
        if (![priorStatus isEqualToString:@"OPEN"] && ![priorStatus isEqualToString:@"CARRIED_AS_RESIDUAL"]) {
            if (dispositionRecord==nil) [nextEntries addObject:priorEntry];
            else {
                NSMutableDictionary *revised=[NSMutableDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",(question?:@""),@"question",
                    [dispositionRecord objectForKey:@"disposition"],@"status",
                    ([dispositionRecord objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",
                    ([dispositionRecord objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",
                    ([dispositionRecord objectForKey:@"rationale"]?:@""),@"rationale",nil];
                [revised setObject:[NSDictionary dictionaryWithObjectsAndKeys:priorStatus,@"disposition",
                    ([priorEntry objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",
                    ([priorEntry objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",
                    ([priorEntry objectForKey:@"rationale"]?:@""),@"rationale",nil] forKey:@"supersededDispositionStatement"];
                [nextEntries addObject:revised];
                [dispositionByID removeObjectForKey:oqid];
            }
            continue;
        }
        if (retiring && dispositionRecord==nil && [priorStatus isEqualToString:@"OPEN"]) {
            [nextEntries addObject:[NSDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",(question?:@""),@"question",@"HYPOTHESIS_RETIRED",@"status",refs,@"evidenceReferences",reason,@"rationale",nil]];
            continue;
        }
        if (dispositionRecord==nil) {
            /* Rev5 closure (Haiku F4-004 / W1-21-004; Charter "Scientific records: information, not permission", "Bookkeeping moves
             * into the host"): a question the model drops from open_questions without a disposition is not refused.  The host carries it as
             * CARRIED_AS_RESIDUAL, so it stays disclosed as an open question (A6) and nothing is lost.  (Was
             * the retired "hypothesis open question disposition required" refusal, a record-procedure refusal.) */
            if ([priorStatus isEqualToString:@"CARRIED_AS_RESIDUAL"]) [nextEntries addObject:priorEntry];
            else [nextEntries addObject:[NSDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",(question?:@""),@"question",@"CARRIED_AS_RESIDUAL",@"status",
                [NSArray array],@"evidenceReferences",@"Removed from open_questions without a disposition; Pantheon carries it as an open residual question.",@"rationale",
                [NSNumber numberWithBool:YES],@"hostCarried",nil]];
            continue;
        }
        NSString *disp=[dispositionRecord objectForKey:@"disposition"];
        [nextEntries addObject:[NSDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",(question?:@""),@"question",disp,@"status",([dispositionRecord objectForKey:@"evidenceReferences"]?:[NSArray array]),@"evidenceReferences",([dispositionRecord objectForKey:@"resolutionGapIdentifier"]?:@""),@"resolutionGapIdentifier",([dispositionRecord objectForKey:@"rationale"]?:@""),@"rationale",nil]];
        [dispositionByID removeObjectForKey:oqid];
    }
    if ([dispositionByID count]>0U) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"open_question_dispositions references an unknown OQ-* identity.");
    NSEnumerator *nqe=[questions objectEnumerator]; NSString *nq=nil;
    while((nq=[nqe nextObject])!=nil) if (![matchedCurrentQuestions containsObject:nq]) {
        NSString *openQuestionIdentifier=PCEOIdentifier(@"OQ",_investigationPath);
        if (openQuestionIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_OQ", @"kind", @"OQ"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
        [nextEntries addObject:[NSDictionary dictionaryWithObjectsAndKeys:openQuestionIdentifier,@"openQuestionIdentifier",nq,@"question",@"OPEN",@"status",[NSArray array],@"evidenceReferences",@"",@"rationale",nil]];
    }

    unsigned int ordinal=[[prior objectForKey:@"revisionOrdinal"] unsignedIntValue]+1U;
    NSString *revisionIdentifier=PCEOIdentifier(@"HREV",_investigationPath);
    if (revisionIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_HREV", @"kind", @"HREV"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    /* Charter "Scientific records: information, not permission": recording this arms no reconciliation requirement. */
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        hypothesisIdentifier,@"hypothesisIdentifier", revisionIdentifier,@"revisionIdentifier", [NSNumber numberWithUnsignedInt:ordinal],@"revisionOrdinal",
        ([prior objectForKey:@"ledgerStateItemIdentifier"]!=nil?[prior objectForKey:@"ledgerStateItemIdentifier"]:@""),@"ledgerStateItemIdentifier",
        ([prior objectForKey:@"claim"]!=nil?[prior objectForKey:@"claim"]:@""),@"claim", [maturity uppercaseString],@"maturity",
        pred,@"predictions",fals,@"falsifiers",currentQuestions,@"openQuestions",nextEntries,@"openQuestionEntries",refs,@"evidenceReferences",
        ([prior objectForKey:@"originEvidenceReferences"]!=nil?[prior objectForKey:@"originEvidenceReferences"]:[NSArray array]),@"originEvidenceReferences",
        ([prior objectForKey:@"frameworkIdentifier"]!=nil?[prior objectForKey:@"frameworkIdentifier"]:@""),@"frameworkIdentifier",
        (assessment!=nil?assessment:@""),@"assessment",reason,@"reason",([prior objectForKey:@"revisionIdentifier"]!=nil?[prior objectForKey:@"revisionIdentifier"]:@""),@"supersedesRevisionIdentifier",
        successor,@"successorHypothesisIdentifier",
        (implicitReopen?priorMaturity:@""),@"implicitReopenFromMaturity",   /* A3 R3: the host-recorded REOPENED step, as information */
        (creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    /* G5C7 HYPOTHESIS_LEDGER_PROJECTION (D1): the ledger item carries the
       projection of this revision in the same commit. */
    if (![self writeRecord:record identifier:revisionIdentifier root:[self rootNamed:@"EpistemicHypotheses"]]) {
        NSArray *failedRecords=nil;   /* reconciliation was armed above (durable) */
        int failedMutation=[self mutationAfterFailedRecord:revisionIdentifier root:[self rootNamed:@"EpistemicHypotheses"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"HYPOTHESIS_REVISION_DURABLE", PCEOFacts(@"REVISE_HYPOTHESIS_RECORD", @"revision_id", revisionIdentifier),
            failedMutation, failedRecords, @"Could not retain hypothesis revision.");
    }
    NSDictionary *projectionFailure=[self projectHypothesisRecordIntoLedger:record successorHypothesisIdentifier:successor creator:creator];
    if (projectionFailure!=nil) return projectionFailure;
    return PCEOResult(@"revise_hypothesis_contract",record);
}

- (NSDictionary *)recordHypothesisRelationFrom:(NSString *)sourceHypothesisIdentifier
                                            to:(NSString *)targetHypothesisIdentifier
                                          type:(NSString *)relationType
                                     rationale:(NSString *)rationale
                            evidenceReferences:(NSArray *)evidenceReferences
                  supersedesRelationIdentifier:(NSString *)supersedesRelationIdentifier
                                       creator:(NSString *)creator
{
    NSArray *refs=PCEONormalisedStringArray(evidenceReferences);
    if ([self latestHypothesisRecord:sourceHypothesisIdentifier]==nil || [self latestHypothesisRecord:targetHypothesisIdentifier]==nil)
        return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Relation endpoints must reference existing hypotheses."));
    if (!PCEONonEmptyString(relationType) || !PCEONonEmptyString(rationale) || refs==nil || ![self evidenceReferencesExist:refs])
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Relation type/rationale/evidence are invalid.");
    if (PCEONonEmptyString(supersedesRelationIdentifier)) {
        NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"HypothesisRelations"],supersedesRelationIdentifier);
        if (path==nil && [supersedesRelationIdentifier hasPrefix:@"HREL-"]) {
            int issued=PCIdentityIssuedAtRoot(@"HREL",_investigationPath,supersedesRelationIdentifier);
            if (issued!=0)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"HYPOTHESIS_RELATION_VALID",
                    PCEOFacts(@"RECORD_HYPOTHESIS_RELATION", @"relation_id", supersedesRelationIdentifier), @"The relation identity was issued or its namespace is unavailable, but its record cannot be read.");
        }
        if (path==nil)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Superseded relation identifier does not name a retained hypothesis relation.");
        NSDictionary *previous=PCEOReadBoundDictionaryPropertyList(path);
        if (![previous isKindOfClass:[NSDictionary class]] || ![[previous objectForKey:@"relationIdentifier"] isEqual:supersedesRelationIdentifier])
            return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"HYPOTHESIS_RELATION_VALID",
                PCEOFacts(@"RECORD_HYPOTHESIS_RELATION", @"relation_id", supersedesRelationIdentifier), @"The retained hypothesis relation is unreadable or has a different identity.");
    }
    NSString *identifier=PCEOIdentifier(@"HREL",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_HREL", @"kind", @"HREL"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    /* Charter "Scientific records: information, not permission": recording this arms no reconciliation requirement. */
    NSMutableDictionary *details=[NSMutableDictionary dictionaryWithObjectsAndKeys:identifier,@"relationIdentifier",sourceHypothesisIdentifier,@"sourceHypothesisIdentifier",targetHypothesisIdentifier,@"targetHypothesisIdentifier",relationType,@"relationType",rationale,@"rationale",refs,@"evidenceReferences",(PCEONonEmptyString(supersedesRelationIdentifier)?supersedesRelationIdentifier:@""),@"supersedesRelationIdentifier",(creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [details setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    NSDictionary *ledgerEvidence=[_ledger recordEvidenceWithKind:@"HYPOTHESIS_RELATION" summary:[NSString stringWithFormat:@"%@ %@ %@",sourceHypothesisIdentifier,relationType,targetHypothesisIdentifier] details:details sha256:nil retainedPath:nil creator:creator error:NULL];
    if (![[ledgerEvidence objectForKey:@"ok"] boolValue])   /* provenance A.3: the same I7 seam as record_hypothesis_contract */
        return ledgerEvidence;
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithDictionary:details];
    NSString *evidenceIdentifier=[[ledgerEvidence objectForKey:@"result"] objectForKey:@"evidenceIdentifier"];
    if (evidenceIdentifier!=nil) [record setObject:evidenceIdentifier forKey:@"relationEvidenceIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"HypothesisRelations"]])
        return PCEOAuthorityCommittedError(@"Hypothesis relation evidence committed but the relation record could not be retained.", @"HYPOTHESIS_RELATION_RECORD_FAILED", evidenceIdentifier);
    return PCEOResult(@"record_hypothesis_relation",record);
}

- (NSDictionary *)recordEvidenceInterpretation:(NSString *)evidenceIdentifier
                            frameworkIdentifier:(NSString *)frameworkIdentifier
                                        effect:(NSString *)effect
                                     relevance:(NSString *)relevance
                  affectedHypothesisIdentifiers:(NSArray *)affectedHypothesisIdentifiers
                                      rationale:(NSString *)rationale
                                        creator:(NSString *)creator
{
    NSArray *hyp=PCEONormalisedStringArray(affectedHypothesisIdentifiers);
    /* G5C7 CLOSED_INTERPRETATION_VOCABULARY (D4): consequence is host-derived from
       the effect/relevance pair, so the pair is a closed vocabulary. */
    /* SO-01 / C3: the framework is optional; supplied values retain A1 type checking. */
    if (frameworkIdentifier != nil && ![frameworkIdentifier isKindOfClass:[NSString class]])
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"framework_id must be a string when supplied.");
    if (frameworkIdentifier == nil) frameworkIdentifier=@"";
    if ([_ledger evidenceForIdentifier:evidenceIdentifier]==nil || (PCEONonEmptyString(frameworkIdentifier) && [self frameworkRecord:frameworkIdentifier]==nil) || hyp==nil || ![self hypothesisIdentifiersExist:hyp] || !PCEONonEmptyString(effect) || !PCEONonEmptyString(relevance) || !PCEONonEmptyString(rationale))
        return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Evidence interpretation references/fields are invalid."));
    NSString *upperEffect=[effect uppercaseString], *upperRelevance=[relevance uppercaseString];
    if (!PCECInterpretationEffectValid([upperEffect UTF8String]) || !PCECInterpretationRelevanceValid([upperRelevance UTF8String]))
        return PCEOModelRefusal(@"EVIDENCE_INTERPRETATION_VOCABULARY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"effect must be SUPPORTS, CONTRADICTS, NEUTRAL or UNEXPLAINED and relevance must be CENTRAL, MATERIAL or PERIPHERAL.");
    /* SO-01 / C6: a CONTRADICTS interpretation that names no hypothesis is stored as information (it was refused). */
    unsigned int interpretationOrdinal=1U;
    /* G5C7 INTERPRETATION_ORDINAL (D12): recency is a host ordinal per
       (evidence, framework), never the wall clock. */
    NSDictionary *priorInterpretation=nil;
    {
        unsigned int bestOrdinal=0U;
        BOOL tiedLatest=NO;
        NSDictionary *bestRecord=nil;
        NSEnumerator *ie=[[self plistRecordsAtRoot:[self rootNamed:@"EvidenceInterpretations"]] objectEnumerator]; NSDictionary *prior=nil;
        while((prior=[ie nextObject])!=nil) {
            if (![[prior objectForKey:@"evidenceIdentifier"] isEqualToString:evidenceIdentifier] ||
                ![[prior objectForKey:@"frameworkIdentifier"] isEqualToString:frameworkIdentifier]) continue;
            unsigned int ordinal=0U;
            if (!PCEOPositiveOrdinal([prior objectForKey:@"interpretationOrdinal"],&ordinal))
                return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"INTERPRETATION_EVIDENCE_CARRIES_INTERPRETATION_HOLDS", PCEOFacts(@"RECORD_INTERPRETATION_ORDINAL", @"evidence_id", evidenceIdentifier), @"A retained interpretation has an invalid ordinal; its ordering cannot be extended safely.");
            if (ordinal>bestOrdinal) {
                bestOrdinal=ordinal; tiedLatest=NO;
                bestRecord=prior;
            } else if (ordinal==bestOrdinal) tiedLatest=YES;
        }
        if (tiedLatest || bestOrdinal==UINT_MAX)
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"INTERPRETATION_EVIDENCE_CARRIES_INTERPRETATION_HOLDS", PCEOFacts(@"RECORD_INTERPRETATION_ORDINAL", @"evidence_id", evidenceIdentifier), @"The latest retained interpretation is ambiguous or its ordinal cannot be advanced safely.");
        interpretationOrdinal=bestOrdinal+1U;
        if (bestRecord!=nil && PCEOSortedUniqueSemanticStrings([bestRecord objectForKey:@"affectedHypothesisIdentifiers"])==nil)
            return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"INTERPRETATION_TARGETS_VALID", PCEOFacts(@"RECORD_INTERPRETATION", @"evidence_id", evidenceIdentifier), @"The retained interpretation has malformed hypothesis targets.");
        priorInterpretation=bestRecord;
    }
    NSString *identifier=PCEOIdentifier(@"EINT",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_EINT", @"kind", @"EINT"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:identifier,@"interpretationIdentifier",evidenceIdentifier,@"evidenceIdentifier",frameworkIdentifier,@"frameworkIdentifier",upperEffect,@"effect",upperRelevance,@"relevance",hyp,@"affectedHypothesisIdentifiers",rationale,@"rationale",[NSNumber numberWithUnsignedInt:interpretationOrdinal],@"interpretationOrdinal",(creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"EvidenceInterpretations"]]) {
        NSArray *failedRecords=nil;   /* reconciliation was armed above when the interpretation is material */
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"EvidenceInterpretations"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"EVIDENCE_INTERPRETATION_DURABLE", PCEOFacts(@"RECORD_INTERPRETATION", @"interpretation_id", identifier),
            failedMutation, failedRecords, @"Could not retain evidence interpretation.");
    }
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:record];
    [result addEntriesFromDictionary:PCEOInterpretationAnnotations(record,priorInterpretation)];
    return PCEOResult(@"record_evidence_interpretation",result);
}

- (NSDictionary *)recordTestContractWithTitle:(NSString *)title
                                        intent:(NSString *)intent
                                       purpose:(NSString *)purpose
                           frameworkIdentifier:(NSString *)frameworkIdentifier
                         hypothesisIdentifiers:(NSArray *)hypothesisIdentifiers
                                   assumptions:(NSArray *)assumptions
                          expectedObservations:(NSArray *)expectedObservations
                       materialChangeCriterion:(NSString *)materialChangeCriterion
                            evidenceReferences:(NSArray *)evidenceReferences
                                          cost:(NSString *)cost
                                          risk:(NSString *)risk
                              userIntervention:(NSString *)userIntervention
                                       creator:(NSString *)creator
{
    NSArray *hyp=PCEONormalisedStringArray(hypothesisIdentifiers), *ass=PCEONormalisedStringArray(assumptions), *obs=PCEONormalisedStringArray(expectedObservations), *refs=PCEONormalisedStringArray(evidenceReferences);
    if ((frameworkIdentifier != nil && ![frameworkIdentifier isKindOfClass:[NSString class]]) ||
        (cost != nil && ![cost isKindOfClass:[NSString class]]) || (risk != nil && ![risk isKindOfClass:[NSString class]]))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Optional framework_id, cost and risk must be strings when supplied.");
    if (frameworkIdentifier == nil) frameworkIdentifier=@"";   /* a named framework must exist (A1) */
    if (!PCEONonEmptyString(title)||!PCEONonEmptyString(intent)||!PCEONonEmptyString(purpose)||(PCEONonEmptyString(frameworkIdentifier) && [self frameworkRecord:frameworkIdentifier]==nil)||hyp==nil||ass==nil||obs==nil||refs==nil||![self hypothesisIdentifiersExist:hyp]||![self evidenceReferencesExist:refs])
        return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Test contract fields/references are invalid."));
    /* A3 R3 (G3): a test contract without a material-change criterion is recorded as given (was refused for DISCRIMINATORY/
     * FALSIFICATION/VALIDATION intents) */
    NSString *identifier=PCEOIdentifier(@"TEST",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_TEST", @"kind", @"TEST"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:identifier,@"testIdentifier",title,@"title",[intent uppercaseString],@"intent",purpose,@"purpose",frameworkIdentifier,@"frameworkIdentifier",hyp,@"hypothesisIdentifiers",ass,@"assumptions",obs,@"expectedObservations",(materialChangeCriterion!=nil?materialChangeCriterion:@""),@"materialChangeCriterion",refs,@"evidenceReferences",(cost!=nil?cost:@""),@"cost",(risk!=nil?risk:@""),@"risk",(userIntervention!=nil?userIntervention:@""),@"userIntervention",@"READY",@"recordedStatus",(creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"TestContracts"]]) {
        NSArray *failedRecords=nil;
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"TestContracts"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"TEST_CONTRACT_DURABLE", PCEOFacts(@"RECORD_TEST_CONTRACT", @"test_id", identifier),
            failedMutation, failedRecords, @"Could not retain test contract.");
    }

    /* Charter: a recorded test contract is information.  It arms no revalidation fence and nothing is refused for want of one. */
    return PCEOResult(@"record_test_contract",record);
}

- (NSDictionary *)revalidateTestContract:(NSString *)testIdentifier
                             forFramework:(NSString *)frameworkIdentifier
                             disposition:(NSString *)disposition
                                rationale:(NSString *)rationale
                                  creator:(NSString *)creator
{
    if ([self testRecord:testIdentifier]==nil || [self frameworkRecord:frameworkIdentifier]==nil || !PCEONonEmptyString(disposition) || !PCEONonEmptyString(rationale)) {
        if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Test revalidation fields/references are invalid.");
    }
    NSString *upperDisposition=[disposition uppercaseString];
    if (!PCEOTestRevalidationDisposition(upperDisposition))
        return PCEOModelRefusal(@"TEST_REVALIDATION_DISPOSITION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"disposition must be REVALIDATED, DOWNGRADED, REDUNDANT or INVALIDATED.");
    NSString *identifier=PCEOIdentifier(@"TREV",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_TREV", @"kind", @"TREV"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    /* G5C7 (D12): per-(test, framework) revalidation ordinal. */
    unsigned int revalidationOrdinal=1U;
    {
        NSEnumerator *pe=[[self plistRecordsAtRoot:[self rootNamed:@"TestRevalidations"]] objectEnumerator]; NSDictionary *prior=nil;
        while((prior=[pe nextObject])!=nil) {
            if (![[prior objectForKey:@"testIdentifier"] isEqualToString:testIdentifier] ||
                ![[prior objectForKey:@"frameworkIdentifier"] isEqualToString:frameworkIdentifier]) continue;
            if (![[prior objectForKey:@"revalidationOrdinal"] isKindOfClass:[NSNumber class]])
                return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"TEST_REVALIDATION_CARRIES_REVALIDATION_HOLDS", PCEOFacts(@"REVALIDATE_TEST_ORDINAL", @"test_id", testIdentifier), @"A retained test revalidation carries no revalidation ordinal (an unsupported record schema); it cannot be extended.");
            if ([[prior objectForKey:@"revalidationOrdinal"] unsignedIntValue]>=revalidationOrdinal)
                revalidationOrdinal=[[prior objectForKey:@"revalidationOrdinal"] unsignedIntValue]+1U;
        }
    }
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:identifier,@"revalidationIdentifier",testIdentifier,@"testIdentifier",frameworkIdentifier,@"frameworkIdentifier",upperDisposition,@"disposition",rationale,@"rationale",[NSNumber numberWithUnsignedInt:revalidationOrdinal],@"revalidationOrdinal",(creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if (PCEOValidRetainedIdentifier(_revisionOwnerTransaction)) [record setObject:_revisionOwnerTransaction forKey:@"ownerTransactionIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"TestRevalidations"]]) {
        NSArray *failedRecords=nil;
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"TestRevalidations"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"TEST_REVALIDATION_DURABLE", PCEOFacts(@"REVALIDATE_TEST", @"revalidation_id", identifier),
            failedMutation, failedRecords, @"Could not retain test revalidation.");
    }
    /* Charter "Scientific records: information, not permission": recording this arms no reconciliation requirement. */
    return PCEOResult(@"revalidate_test_contract",record);
}

- (NSString *)currentTestRevalidationDispositionForTestIdentifier:(NSString *)testIdentifier frameworkIdentifier:(NSString *)frameworkIdentifier issues:(NSMutableArray *)issues
{
    if (!PCEONonEmptyString(testIdentifier) || !PCEONonEmptyString(frameworkIdentifier)) return @"";
    NSString *root=[self rootNamed:@"TestRevalidations"]; NSArray *files=PCEORecordDirectoryListing(root);
    if (files==nil) { [self noteAuthorityReadFailureAtPath:root what:@"record directory is present but unreadable"]; return @""; }
    NSMutableArray *matching=[NSMutableArray array], *names=[NSMutableArray array];
    for (NSString *file in [files sortedArrayUsingSelector:@selector(compare:)]) {
        if (!PCEOIsAuthorityRecordName(file)) continue;
        NSDictionary *rv=PCEOReadBoundDictionaryPropertyList([root stringByAppendingPathComponent:file]);
        if (rv==nil) { [self noteAuthorityReadFailureAtPath:[root stringByAppendingPathComponent:file] what:@"authority record is present but unreadable or malformed"]; continue; }
        if ([[rv objectForKey:@"testIdentifier"] isEqual:testIdentifier] && [[rv objectForKey:@"frameworkIdentifier"] isEqual:frameworkIdentifier]) { [matching addObject:rv]; [names addObject:[file stringByDeletingPathExtension]]; }
    }
    unsigned int count=(unsigned int)[matching count], i=0U;
    if (count==0U) return @"";
    unsigned int *ordinals=(unsigned int *)calloc((size_t)count,sizeof(unsigned int)); int *present=(int *)calloc((size_t)count,sizeof(int));
    int ambiguous=0, index=-1;
    if (ordinals!=NULL && present!=NULL) {
        for (i=0U; i<count; i++) present[i]=PCEOPositiveOrdinal([[matching objectAtIndex:i] objectForKey:@"revalidationOrdinal"],&ordinals[i]);
        index=PCEISelectLatestOrdinal(ordinals,present,count,&ambiguous);
    }
    if (index<0) {
        BOOL invalid=NO; unsigned int maximum=0U;
        if (ordinals!=NULL && present!=NULL) for (i=0U;i<count;i++) { if (!present[i]) invalid=YES; else if (ordinals[i]>maximum) maximum=ordinals[i]; }
        for (i=0U;i<count;i++) if (ordinals==NULL || present==NULL || (invalid ? !present[i] : ordinals[i]==maximum))
            [issues addObject:[NSDictionary dictionaryWithObjectsAndKeys:testIdentifier,@"testIdentifier",frameworkIdentifier,@"frameworkIdentifier",[names objectAtIndex:i],@"revalidationIdentifier",(ordinals==NULL || present==NULL ? @"ORDER_UNAVAILABLE" : (invalid ? @"INVALID_ORDINAL" : @"AMBIGUOUS_ORDINAL")),@"reason",nil]];
        free(ordinals); free(present); return @"";
    }
    free(ordinals); free(present);
    id disposition=[[matching objectAtIndex:(unsigned int)index] objectForKey:@"disposition"];
    if (!PCEOTestRevalidationDisposition(disposition)) {
        [issues addObject:[NSDictionary dictionaryWithObjectsAndKeys:testIdentifier,@"testIdentifier",frameworkIdentifier,@"frameworkIdentifier",[names objectAtIndex:(unsigned int)index],@"revalidationIdentifier",@"INVALID_DISPOSITION",@"reason",nil]];
        return @"";
    }
    return [disposition uppercaseString];
}

- (NSArray *)derivedStaleTestIdentifiersForFramework:(NSString *)frameworkIdentifier issues:(NSMutableArray *)issues
{
    NSMutableArray *stale=[NSMutableArray array];
    NSArray *tests=[self plistRecordsAtRoot:[self rootNamed:@"TestContracts"]];
    NSEnumerator *te=[tests objectEnumerator]; NSDictionary *test=nil;
    while((test=[te nextObject])!=nil) {
        NSString *testID=[test objectForKey:@"testIdentifier"];
        NSString *createdFramework=[test objectForKey:@"frameworkIdentifier"];
        if ([createdFramework isEqualToString:frameworkIdentifier]) continue;
        NSString *disposition=[self currentTestRevalidationDispositionForTestIdentifier:testID frameworkIdentifier:frameworkIdentifier issues:issues];
        if (!PCEONonEmptyString(disposition)) [stale addObject:testID];
    }
    return stale;
}

- (NSArray *)currentLiveHypothesisIdentifiers
{
    /* breadth-exhaustion authority.  Terminal closure must account for
     * the same live hypothesis space reported by the frontier; count-only
     * diagnostics are insufficient because omission must never retire an avenue. */
    NSArray *records=[self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
    NSMutableSet *ids=[NSMutableSet set];
    NSEnumerator *e=[records objectEnumerator]; NSDictionary *r=nil;
    while((r=[e nextObject])!=nil) if(PCEONonEmptyString([r objectForKey:@"hypothesisIdentifier"])) [ids addObject:[r objectForKey:@"hypothesisIdentifier"]];
    NSMutableArray *live=[NSMutableArray array];
    e=[ids objectEnumerator]; NSString *identifier=nil;
    while ((identifier=[e nextObject])!=nil) {
        NSDictionary *latest=[self latestHypothesisRecord:identifier];
        NSString *maturity=[[[latest objectForKey:@"maturity"] description] uppercaseString];
        /* Evidence currency is a separate fact; it does not reopen the model's disposition. */
        if ([maturity isEqualToString:@"SUPERSEDED"] || [maturity isEqualToString:@"DISPROVED"]) continue;
        [live addObject:identifier];
    }
    [live sortUsingSelector:@selector(compare:)];
    return live;
}

- (unsigned int)currentLiveHypothesisCount
{
    return (unsigned int)[[self currentLiveHypothesisIdentifiers] count];
}

- (unsigned int)currentCentralUnexplainedCountForFramework:(NSString *)frameworkIdentifier complete:(BOOL *)complete
{
    /* G5C7 (D6/D12): the latest interpretation of each evidence object under
     * the current framework is selected by host ordinal; only evidence with
     * current derived authority counts.  An unorderable set makes this count
     * incomplete; the count is not a scientific judgment. */
    BOOL ambiguous=NO;
    NSDictionary *latest=[self latestInterpretationsForFramework:frameworkIdentifier ambiguous:&ambiguous ambiguousEvidence:nil];
    if (complete!=NULL) *complete=!ambiguous;
    unsigned int count=0U;
    NSEnumerator *e=[latest keyEnumerator]; NSString *evidenceIdentifier=nil;
    while((evidenceIdentifier=[e nextObject])!=nil) {
        NSDictionary *r=[latest objectForKey:evidenceIdentifier];
        if (![_ledger evidenceIdentifierHasCurrentDerivedAuthority:evidenceIdentifier]) continue;
        if (PCECInterpretationCentralUnexplained([[[r objectForKey:@"effect"] description] UTF8String],[[[r objectForKey:@"relevance"] description] UTF8String])) count++;
    }
    return count;
}

- (NSDictionary *)reconcileImpactWithTriggerIdentifiers:(NSArray *)triggerIdentifiers
                                                  impact:(NSDictionary *)impact
                                       frameworkAdequacy:(NSString *)frameworkAdequacy
                                            nextFrontier:(NSArray *)nextFrontier
                             nextFrontierClassifications:(NSArray *)nextFrontierClassifications
                                                  reason:(NSString *)reason
                                                 creator:(NSString *)creator
{
    NSArray *triggers=PCEONormalisedStringArray(triggerIdentifiers), *frontier=PCEONormalisedStringArray(nextFrontier);
    if (triggers==nil||frontier==nil||![nextFrontierClassifications isKindOfClass:[NSArray class]]||![impact isKindOfClass:[NSDictionary class]]||!PCEOValidFrameworkAdequacy(frameworkAdequacy)||!PCEONonEmptyString(reason))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Reconciliation fields are invalid; framework_adequacy must be ADEQUATE, INADEQUATE or RECONCEPTUALIZING and next_frontier_classifications must be an array.");
    NSMutableDictionary *named=[NSMutableDictionary dictionary]; NSMutableArray *witnesses=[NSMutableArray array], *claimPaths=[NSMutableArray array]; NSData *controlBytes=nil, *priorReconciliationBytes=nil;
    NSMutableDictionary *initialControl=[self loadControlWithRecords:named witnesses:witnesses reconciliationBytes:&priorReconciliationBytes controlBytes:&controlBytes];
    if (initialControl==nil) return [self authorityReadFailureResult];

    /* authored-time next-frontier accounting.  The model still authors
     * every domain description and its materiality; Pantheon only prevents a
     * previously retained MATERIAL_CANDIDATE from disappearing because a later
     * reconciliation submitted an empty next_frontier array. */
    NSDictionary *priorFrontierRecord=[named objectForKey:@"lastReconciliationIdentifier"];
    BOOL priorHasTypedFrontierEntries=[[priorFrontierRecord objectForKey:@"nextFrontierEntries"] isKindOfClass:[NSArray class]];
    NSArray *priorFrontierEntries=(priorHasTypedFrontierEntries ? [priorFrontierRecord objectForKey:@"nextFrontierEntries"] : [NSArray array]);
    NSMutableArray *mergedFrontierEntries=[NSMutableArray array];
    NSMutableDictionary *priorFrontierByID=[NSMutableDictionary dictionary];
    NSEnumerator *pfe=[priorFrontierEntries objectEnumerator]; NSDictionary *priorEntry=nil;
    while((priorEntry=[pfe nextObject])!=nil) {
        if (![priorEntry isKindOfClass:[NSDictionary class]]) continue;
        NSString *priorID=[priorEntry objectForKey:@"frontierEntryIdentifier"];
        if (!PCEONonEmptyString(priorID)) continue;
        [mergedFrontierEntries addObject:[NSMutableDictionary dictionaryWithDictionary:priorEntry]];
        [priorFrontierByID setObject:priorEntry forKey:priorID];
    }
    NSMutableSet *newDescriptions=[NSMutableSet set];
    NSMutableArray *unissuedFrontierEntryTokens=[NSMutableArray array];
    NSEnumerator *nfce=[nextFrontierClassifications objectEnumerator]; NSDictionary *submittedFrontier=nil;
    while((submittedFrontier=[nfce nextObject])!=nil) {
        NSString *submittedID=([[submittedFrontier objectForKey:@"frontier_entry_id"] isKindOfClass:[NSString class]] ? [submittedFrontier objectForKey:@"frontier_entry_id"] : @"");
        NSString *description=([[submittedFrontier objectForKey:@"description"] isKindOfClass:[NSString class]] ? [submittedFrontier objectForKey:@"description"] : @"");
        NSString *classification=([[submittedFrontier objectForKey:@"classification"] isKindOfClass:[NSString class]]?[[submittedFrontier objectForKey:@"classification"] uppercaseString]:@"");
        NSArray *accounted=PCEONormalisedStringArray([submittedFrontier objectForKey:@"accounted_by_ids"]);
        /* Rev5 closure (Haiku F-R3-001, F-R3-002; A1 input validity): a submitted frontier_entry_id must be a retained NF-* entry
         * (before, an unknown id was silently dropped with the model's classification), and a classification must be one of the four the
         * tool contract names (before, any string was stored and later matched nothing).  An update that leaves classification
         * empty keeps the retained value (the host re-supplies what it holds). */
        if (PCEONonEmptyString(submittedID) && [priorFrontierByID objectForKey:submittedID]==nil)
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"frontier_entry_id %@ is not a retained next-frontier entry; use an exact retained NF-* id, or leave it empty to add a new entry.",submittedID]),
                @"CONFLICT", @"next_frontier_classifications[].frontier_entry_id", @"a retained NF-* identifier or empty", nil);
        if ([classification length]==0U && PCEONonEmptyString(submittedID))
            classification=([[[priorFrontierByID objectForKey:submittedID] objectForKey:@"classification"] isKindOfClass:[NSString class]]
                ? [[[priorFrontierByID objectForKey:submittedID] objectForKey:@"classification"] uppercaseString] : @"");
        {
            NSArray *frontierClassifications=[NSArray arrayWithObjects:@"MATERIAL_CANDIDATE",@"OPTIONAL_FUTURE",@"ACCOUNTED_BY_RETAINED_WORK",@"SUPERSEDED_BY_EVIDENCE",nil];
            if (![frontierClassifications containsObject:classification])
                return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    @"next_frontier_classifications[].classification must be MATERIAL_CANDIDATE, OPTIONAL_FUTURE, ACCOUNTED_BY_RETAINED_WORK or SUPERSEDED_BY_EVIDENCE."),
                    @"ENUM", @"next_frontier_classifications[].classification", @"one of the four frontier classifications", frontierClassifications);
        }
        /* DESIGN-02 (SONNET-04r2 P2-2): A2 validation of the citations the model actually supplies -- never a demand that it cite
         * anything (a terminal disposition with no accounted_by_ids is her call).  Every supplied id must resolve to a retained
         * record of the type the published contract names for this disposition: SUPERSEDED_BY_EVIDENCE cites retained,
         * current evidence; ACCOUNTED_BY_RETAINED_WORK cites retained closure-accounted GAP-* or PLAN-* work (evidence is not
         * work -- closureAccountedWorkIdentifierExists); a non-terminal entry's ids, if any, must exist (evidence current).
         * (Replaces a loop that computed accountedWorkCited and discarded it, so nothing was checked.) */
        if (accounted==nil)
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"accounted_by_ids must be an array of retained identifiers."), @"TYPE", @"next_frontier_classifications[].accounted_by_ids", @"array of retained identifiers", nil);
        {
            NSEnumerator *ae=[accounted objectEnumerator]; NSString *aid=nil;
            BOOL evidenceOnly=[classification isEqualToString:@"SUPERSEDED_BY_EVIDENCE"];
            BOOL workOnly=[classification isEqualToString:@"ACCOUNTED_BY_RETAINED_WORK"];
            while((aid=[ae nextObject])!=nil) {
                BOOL isEvidence=([_ledger evidenceForIdentifier:aid]!=nil);
                BOOL isWork=(!isEvidence && [self closureAccountedWorkIdentifierExists:aid breadth:[named objectForKey:@"currentBreadthReconciliationIdentifier"]]);
                BOOL typeOK=(evidenceOnly ? isEvidence : (workOnly ? isWork : (isEvidence || isWork)));
                if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
                if (!typeOK)
                    return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                        [NSString stringWithFormat:(evidenceOnly ? @"accounted_by_ids %@ is not retained evidence; SUPERSEDED_BY_EVIDENCE cites retained EVD-* evidence."
                                                    : (workOnly ? @"accounted_by_ids %@ is not retained GAP-* or PLAN-* work; ACCOUNTED_BY_RETAINED_WORK cites retained closure-accounted work (cite evidence with SUPERSEDED_BY_EVIDENCE)."
                                                                : @"accounted_by_ids %@ is not a retained evidence, GAP-* or PLAN-* identifier.")),aid]),
                        @"CONFLICT", @"next_frontier_classifications[].accounted_by_ids",
                        (evidenceOnly ? @"retained EVD-* identifiers" : (workOnly ? @"retained GAP-* or PLAN-* identifiers" : @"retained EVD-*, GAP-* or PLAN-* identifiers")), nil);
                if (isEvidence && ![_ledger evidenceIdentifierHasCurrentDerivedAuthority:aid])
                    return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                        [NSString stringWithFormat:@"accounted_by_ids %@ is no longer current (it was invalidated or rests on invalidated evidence).",aid]),
                        @"CONFLICT", @"next_frontier_classifications[].accounted_by_ids", @"current retained identifiers", nil);
            }
        }
        if (PCEONonEmptyString(submittedID)) {
            NSDictionary *existing=[priorFrontierByID objectForKey:submittedID];
            NSString *oldClass=([[existing objectForKey:@"classification"] isKindOfClass:[NSString class]]?[[existing objectForKey:@"classification"] uppercaseString]:@"");
            /* G5C14b R-C4 / Rev6 V9 (AQ-07): MATERIAL_CANDIDATE -> OPTIONAL_FUTURE is a demotion, the model's call with or without a
             * basis.  The one demotion_basis rule (PCEIDemotionBasisDispositionFor, shared with the source-class and gap paths)
             * records, carries (append-only), notes or -- when it would cite this demotion and is not admissible -- refuses a
             * supplied basis (A1/A2); it never drops one (it was dropped when a basis was already retained or no demotion happened). */
            id submittedFrontierBasis=PCEOSuppliedDemotionBasis([submittedFrontier objectForKey:@"demotion_basis"]);
            NSDictionary *priorFrontierDemotion=([[existing objectForKey:@"demotionBasis"] isKindOfClass:[NSDictionary class]] ? [existing objectForKey:@"demotionBasis"] : nil);
            BOOL frontierDemoting=([oldClass isEqualToString:@"MATERIAL_CANDIDATE"] && [classification isEqualToString:@"OPTIONAL_FUTURE"]);
            NSDictionary *frontierDemotionBasis=((frontierDemoting && priorFrontierDemotion==nil && submittedFrontierBasis!=nil)
                ? [self validatedDemotionBasis:submittedFrontierBasis] : nil);
            unsigned int frontierBasisDisposition=PCEIDemotionBasisDispositionFor(frontierDemoting?1:0, priorFrontierDemotion!=nil?1:0,
                submittedFrontierBasis!=nil?1:0, frontierDemotionBasis!=nil?1:0,
                (priorFrontierDemotion!=nil && [priorFrontierDemotion isEqual:submittedFrontierBasis])?1:0);
            if ((frontierBasisDisposition & PCEI_DEMOTION_BASIS_REFUSE)!=0U)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"demotion_basis needs a reason and at least one evidence reference, every one retained and current (or omit it: the demotion does not need one).");
            NSUInteger replaceIndex=NSNotFound; unsigned int mi=0U; NSEnumerator *me=[mergedFrontierEntries objectEnumerator]; NSDictionary *candidate=nil;
            while((candidate=[me nextObject])!=nil) { if ([[candidate objectForKey:@"frontierEntryIdentifier"] isEqualToString:submittedID]) { replaceIndex=mi; break; } mi++; }
            NSMutableDictionary *updated=[NSMutableDictionary dictionaryWithDictionary:existing];
            if ((frontierBasisDisposition & PCEI_DEMOTION_BASIS_RECORD)!=0U)
                [updated setObject:frontierDemotionBasis forKey:@"demotionBasis"];
            if ((frontierBasisDisposition & PCEI_DEMOTION_BASIS_NOTE)!=0U)
                [updated setObject:PCEODemotionBasisNoteValue(submittedFrontierBasis) forKey:@"submittedDemotionBasisNote"];
            [updated setObject:classification forKey:@"classification"];
            [updated setObject:accounted forKey:@"accountedByIdentifiers"];
            [updated setObject:[NSDate date] forKey:@"updatedAt"];
            if (replaceIndex!=NSNotFound) [mergedFrontierEntries replaceObjectAtIndex:replaceIndex withObject:updated];
        } else {
            NSString *normalDescription=PCEONormalisedSemanticText(description);
            [newDescriptions addObject:normalDescription];
            NSString *newToken=[NSString stringWithFormat:@"__PCE_FRONTIER_NEW_%lu",(unsigned long)[unissuedFrontierEntryTokens count]];
            [unissuedFrontierEntryTokens addObject:newToken];
            NSMutableDictionary *created=[NSMutableDictionary dictionaryWithObjectsAndKeys:newToken,@"frontierEntryIdentifier",description,@"description",classification,@"classification",accounted,@"accountedByIdentifiers",[NSDate date],@"createdAt",nil];
            /* A supplied basis on a newly created frontier entry is authored information,
             * not a demotion decision. Preserve it in the note field without validating or
             * promoting it into demotion authority. */
            id submittedNewFrontierBasis=PCEOSuppliedDemotionBasis([submittedFrontier objectForKey:@"demotion_basis"]);
            unsigned int newFrontierBasisDisposition=PCEIDemotionBasisDispositionFor(0,0,submittedNewFrontierBasis!=nil?1:0,0,0);
            if ((newFrontierBasisDisposition & PCEI_DEMOTION_BASIS_NOTE)!=0U)
                [created setObject:PCEODemotionBasisNoteValue(submittedNewFrontierBasis) forKey:@"submittedDemotionBasisNote"];
            [mergedFrontierEntries addObject:created];
        }
    }
    /* Rev5 closure (Haiku W1-21-008): a loop here computed whether each next_frontier text was represented by a typed entry and
     * discarded the answer (its refusal was removed by design: frontier records are information).  It is deleted. */
    /* Gate 1 (Stage 2d): the trigger identifiers are the model's statement of what changed.  There is no host-held pending trigger set to
     * cover, clear or preserve (it was management state with no reader that could refuse anything): the only check is A1, that each
     * named trigger is a retained record. */
    NSEnumerator *te=[triggers objectEnumerator]; NSString *tid=nil;
    while((tid=[te nextObject])!=nil)
        if(![self recordIdentifierExists:tid named:named])
            return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Reconciliation trigger identifier does not exist: %@.",tid]));
    NSArray *hypothesisKeys=[NSArray arrayWithObjects:@"hypotheses_strengthened",@"hypotheses_weakened",@"hypotheses_unchanged",@"hypotheses_reopened",@"hypotheses_superseded",@"hypotheses_disproved",nil];
    NSEnumerator *ke=[hypothesisKeys objectEnumerator]; NSString *key=nil;
    NSMutableSet *impactNamedHypotheses=[NSMutableSet set];
    while((key=[ke nextObject])!=nil) {
        NSArray *ids=PCEONormalisedStringArray([impact objectForKey:key]);
        if (ids==nil || ![self hypothesisIdentifiersExist:ids])
            return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Reconciliation references an unknown hypothesis identifier."));
        [impactNamedHypotheses addObjectsFromArray:ids];
    }
    /* G5C7 RECONCILIATION_CONSEQUENCE_ACCOUNTING (D4).  Lifecycle impact
     * categories are claims about retained HYP state; a difference is recorded (impactNotYetRetained), never refused. */
    NSMutableArray *impactNotYetRetained=[NSMutableArray array];
    {
        NSDictionary *requiredMaturity=[NSDictionary dictionaryWithObjectsAndKeys:
            @"DISPROVED",@"hypotheses_disproved",@"SUPERSEDED",@"hypotheses_superseded",@"REOPENED",@"hypotheses_reopened",nil];
        NSEnumerator *rke=[requiredMaturity keyEnumerator]; NSString *lifecycleKey=nil;
        while((lifecycleKey=[rke nextObject])!=nil) {
            NSEnumerator *lie=[PCEONormalisedStringArray([impact objectForKey:lifecycleKey]) objectEnumerator]; NSString *lifecycleHypothesis=nil;
            while((lifecycleHypothesis=[lie nextObject])!=nil) {
                NSString *latestMaturity=[[[[self latestHypothesisRecord:lifecycleHypothesis] objectForKey:@"maturity"] description] uppercaseString];
                /* Rev5 closure (Haiku F4-004 / W1-21-004): a lifecycle impact that the hypothesis record does not (yet) carry is the model's
                 * stated assessment, recorded with the difference as information; requiring the hypothesis revision first was a
                 * sequencing gate (was the retired "reconciliation impact maturity mismatch" refusal). */
                if (![latestMaturity isEqualToString:[requiredMaturity objectForKey:lifecycleKey]])
                    [impactNotYetRetained addObject:[NSDictionary dictionaryWithObjectsAndKeys:lifecycleKey,@"impact",lifecycleHypothesis,@"hypothesis_id",
                        (latestMaturity?:@"UNKNOWN"),@"retained_maturity",nil]];
            }
        }
    }
    /* critical_blockers / unresolved_anomalies are optional free-form impact
     * keys in the tool contract.  Do not reject a reconciliation
     * merely because a model-authored payload used another shape.
     * Valid string-array values participate in authority idempotency; malformed
     * optional values simply disable no-op reuse for this call.  For
     * criticalBlockers specifically, omission means preserve the prior control
     * value and its breadth authority basis; an explicit array (including [])
     * refreshes the declaration against the current authoritative breadth state. */
    id rawCriticalBlockers=[impact objectForKey:@"critical_blockers"];
    id rawUnresolvedAnomalies=[impact objectForKey:@"unresolved_anomalies"];
    NSArray *submittedUnresolvedAnomalies=(rawUnresolvedAnomalies!=nil ? PCEONormalisedStringArray(rawUnresolvedAnomalies) : nil);
    /* UNRESOLVED_ANOMALIES_PRIOR_AUTHORITATIVE
     * Omission preserves the retained anomaly set. An explicit valid array,
     * including [], is the deliberate updated anomaly assessment. Malformed optional payloads cannot silently mutate
     * current retained anomaly state. */
    NSDictionary *blockerBreadth=[named objectForKey:@"currentBreadthReconciliationIdentifier"];
    NSString *criticalBlockersBreadthReconciliationIdentifier=[blockerBreadth objectForKey:@"breadthReconciliationIdentifier"];
    if (!PCEONonEmptyString(criticalBlockersBreadthReconciliationIdentifier))
        criticalBlockersBreadthReconciliationIdentifier=@"NO_BREADTH_RECONCILIATION";

    /* Gate 1 (Stage 2d): critical_blockers is the model's own declaration, recorded as it gives it.  There is no currency state machine
     * over it (CURRENT / STALE_*), no rule about when it may be cleared and no refusal: an explicit [] clears the declaration.  A
     * critical_blockers_clear_basis she SUPPLIES is a citation (A2): an array of retained, current evidence identifiers; it is
     * retained in the authored reconciliation impact as information. */
    NSArray *clearBasisRefs=nil;
    if ([rawCriticalBlockers isKindOfClass:[NSArray class]] && [rawCriticalBlockers count]==0U) {
        id rawClearBasis=[impact objectForKey:@"critical_blockers_clear_basis"];
        clearBasisRefs=(rawClearBasis!=nil ? PCEONormalisedStringArray(rawClearBasis) : [NSArray array]);
        if (clearBasisRefs==nil)
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"critical_blockers_clear_basis must be an array of retained evidence identifiers."), @"TYPE", @"reconciliation.impact.critical_blockers_clear_basis", @"array of retained evidence ids", nil);
        /* DESIGN-02 (SONNET-04r2 P2-2): a clear basis is optional, but one the model SUPPLIES is a citation: every id must be retained
         * evidence and current (A2). */
        if ([clearBasisRefs count]>0U && ![self evidenceReferencesExist:clearBasisRefs])
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"critical_blockers_clear_basis cites an identifier that is not retained evidence."), @"CONFLICT", @"reconciliation.impact.critical_blockers_clear_basis", @"retained EVD-* identifiers", nil);
        if ([clearBasisRefs count]>0U && ![self evidenceReferencesAllCurrent:clearBasisRefs])
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"critical_blockers_clear_basis cites evidence that is no longer current (invalidated or resting on invalidated evidence)."), @"CONFLICT", @"reconciliation.impact.critical_blockers_clear_basis", @"current retained evidence identifiers", nil);
    }

    NSString *authorityFingerprint=PCEOReconciliationAuthorityFingerprintForInputs(triggers,impact,frameworkAdequacy,frontier,nextFrontierClassifications,
        mergedFrontierEntries,priorFrontierByID,
        criticalBlockersBreadthReconciliationIdentifier,reason);
    NSDictionary *prior=priorFrontierRecord;
    if (prior!=nil) {
        if (!PCEOValidReconciliationImpact(prior))
            return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"RECONCILIATION_IMPACT_VALID",
                PCEOFacts(@"RECONCILE_PRIOR_IMPACT", @"reconciliation_id", [prior objectForKey:@"reconciliationIdentifier"]), @"The retained reconciliation impact is malformed.");
    }
    /* RC582 SCIENTIFIC_POSITION: the position in force before this call (nothing above has written control) */
    NSDictionary *positionControlBefore=initialControl;
    NSString *changedWitness=PCEOChangedNamedWitness(witnesses);
    if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
        [self noteAuthorityReadFailureAtPath:(changedWitness!=nil ? changedWitness : [self controlPath]) what:@"reconciliation authority changed during the call"];
        return [self authorityReadFailureResult];
    }
    id blockersBefore=[positionControlBefore objectForKey:@"criticalBlockers"];
    id anomaliesBefore=[positionControlBefore objectForKey:@"unresolvedAnomalies"];
    NSArray *priorParts=([prior isKindOfClass:[NSDictionary class]] ? PCEOReconciliationPositionParts([prior objectForKey:@"frameworkAdequacy"],[prior objectForKey:@"nextFrontierEntries"],blockersBefore,anomaliesBefore) : nil);
    NSArray *parts=PCEOReconciliationPositionParts(frameworkAdequacy,mergedFrontierEntries,
        ([rawCriticalBlockers isKindOfClass:[NSArray class]] ? rawCriticalBlockers : blockersBefore),
        (submittedUnresolvedAnomalies!=nil ? (id)submittedUnresolvedAnomalies : anomaliesBefore));
    if (!PCEOPositionPartsValid(parts) || (prior!=nil && !PCEOPositionPartsValid(priorParts)))
        return PCEOPositionComparisonUnavailable(@"RECONCILIATION_POSITION_COMPARISON",claimPaths);
    if ([prior isKindOfClass:[NSDictionary class]] && [authorityFingerprint length]>0U &&
        [authorityFingerprint isEqualToString:[prior objectForKey:@"authorityFingerprint"]]) {
        NSMutableDictionary *control=[NSMutableDictionary dictionaryWithDictionary:initialControl];
        [control setObject:[frameworkAdequacy uppercaseString] forKey:@"frameworkAdequacy"];
        if ([rawCriticalBlockers isKindOfClass:[NSArray class]]) {
            [control setObject:rawCriticalBlockers forKey:@"criticalBlockers"];
            [control setObject:criticalBlockersBreadthReconciliationIdentifier forKey:@"criticalBlockersBreadthReconciliationIdentifier"];
        }
        if (submittedUnresolvedAnomalies!=nil)
            [control setObject:submittedUnresolvedAnomalies forKey:@"unresolvedAnomalies"];
        NSMutableDictionary *noChange=[NSMutableDictionary dictionaryWithDictionary:prior];
        [noChange removeObjectForKey:@"ownerTransactionIdentifier"];
        [noChange removeObjectForKey:@"ownerRecoveryAnnotations"];
        [noChange removeObjectForKey:@"ownerReconciliationWitness"];
        [noChange setObject:[NSNumber numberWithBool:YES] forKey:@"no_change"];
        NSDictionary *result=PCEOWithUnchangedNote(PCEOWithPositionChange(noChange,PCEC_POSITION_UNCHANGED),@"reconcile_epistemic_impact");
        if (PCEOValidRetainedIdentifier(_reconciliationOwnerTransaction)) {
            NSString *fingerprint=PCEODataSHA256(priorReconciliationBytes);
            if (fingerprint==nil) return PCEOHostFault(@"EPISTEMIC_RECONCILIATION_WITNESS_UNAVAILABLE",@"EPISTEMIC_RECONCILIATION_AUTHORITY_PERSISTED_HOLDS",nil,@"The existing reconciliation could not be witnessed for recovery.");
            [control setObject:[NSDictionary dictionaryWithObjectsAndKeys:_reconciliationOwnerTransaction,@"transactionIdentifier",PCEOReconciliationReceiptPayload(result),@"payload",fingerprint,@"recordSHA256",nil] forKey:@"lastReconciliationTransactionReceipt"];
        } else [control removeObjectForKey:@"lastReconciliationTransactionReceipt"];
        changedWitness=PCEOChangedNamedWitness(witnesses);
        if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
            [self noteAuthorityReadFailureAtPath:(changedWitness!=nil ? changedWitness : [self controlPath]) what:@"reconciliation authority changed before publication"];
            return [self authorityReadFailureResult];
        }
        if (![self writeControl:control])
            return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"EPISTEMIC_RECONCILIATION_AUTHORITY_PERSISTED_HOLDS", PCEOFacts(@"RECONCILE_IMPACT_NO_CHANGE", @"path", [self controlPath]), PC_MUT_UNKNOWN, nil, @"Epistemic reconciliation authority could not be persisted.");
        return PCEOResult(@"reconcile_epistemic_impact",result);
    }

    pcec_position_change reconciliationPosition;
    {
        int claimChange=PCEOImpactHypothesisClaimChange(impact,[prior objectForKey:@"impact"]);
        reconciliationPosition=PCEOPositionChangeForParts([prior isKindOfClass:[NSDictionary class]],claimChange==1,priorParts,parts);
        if (claimChange==2 && reconciliationPosition==PCEC_POSITION_UNCHANGED) reconciliationPosition=PCEC_POSITION_CHANGED;
    }
    if (reconciliationPosition==PCEC_POSITION_UNKNOWN)
        return PCEOPositionComparisonUnavailable(@"RECONCILIATION_POSITION_COMPARISON",claimPaths);

    /* Reserve NF identities only after the canonical retry check: an exact
     * or writer-normalized equivalent no-op must not leave an orphan claim. */
    {
        NSEnumerator *te=[unissuedFrontierEntryTokens objectEnumerator]; NSString *token=nil;
        while((token=[te nextObject])!=nil) {
            NSString *newID=PCEOIdentifier(@"NF",_investigationPath);
            if (newID==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_NF", @"kind", @"NF"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
            [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"NF",newID)];
            NSMutableDictionary *entry=nil; NSUInteger mi=0U; NSEnumerator *me=[mergedFrontierEntries objectEnumerator]; NSDictionary *candidate=nil;
            while((candidate=[me nextObject])!=nil) {
                if ([[candidate objectForKey:@"frontierEntryIdentifier"] isEqualToString:token]) { entry=[mergedFrontierEntries objectAtIndex:mi]; break; }
                mi++;
            }
            if (entry==nil)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"FRONTIER_NEW_IDENTITY_TOKEN_POSITION", PCEOFacts(@"RECONCILE_FRONTIER", nil, nil), @"A newly added frontier entry lost its reserved identity position before commit.");
            [entry setObject:newID forKey:@"frontierEntryIdentifier"];
        }
    }

    NSString *identifier=PCEOIdentifier(@"RECON",_investigationPath);

    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_RECON", @"kind", @"RECON"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"RECON",identifier)];
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        identifier,@"reconciliationIdentifier",triggers,@"triggerIdentifiers",impact,@"impact",
        [frameworkAdequacy uppercaseString],@"frameworkAdequacy",frontier,@"nextFrontier",
        mergedFrontierEntries,@"nextFrontierEntries",
        reason,@"reason",(creator!=nil?creator:@"unknown"),@"creator",[NSDate date],@"createdAt",
        authorityFingerprint,@"authorityFingerprint",nil];
    if ([rawCriticalBlockers isKindOfClass:[NSArray class]])
        [record setObject:criticalBlockersBreadthReconciliationIdentifier forKey:@"criticalBlockersBreadthReconciliationIdentifier"];
    if ([impactNotYetRetained count]>0U) [record setObject:impactNotYetRetained forKey:@"impactNotYetRetained"];   /* information (F4-004) */
    NSDictionary *result=PCEOWithPositionChange(record,reconciliationPosition);
    if (reconciliationPosition==PCEC_POSITION_UNCHANGED) {
        NSMutableDictionary *noted=[NSMutableDictionary dictionaryWithDictionary:result];
        [noted setObject:@"The reconciliation is recorded; the scientific position is unchanged." forKey:@"scientificPositionNote"];
        result=noted;
    }
    if (PCEOValidRetainedIdentifier(_reconciliationOwnerTransaction))
        [record setObject:[NSDictionary dictionaryWithObjectsAndKeys:_reconciliationOwnerTransaction,@"transactionIdentifier",
            [result objectForKey:@"scientificPositionChange"],@"scientificPositionChange",nil] forKey:@"ownerReconciliationWitness"];
    BOOL witnessRequired=PCEOValidRetainedIdentifier(_reconciliationOwnerTransaction);
    PCEORecordWriteWitness writeWitness={record,nil};
    PCEORecordWriteWitness *previousWitness=(witnessRequired ? PCEOCurrentRecordWriteWitness() : NULL);
    BOOL recordWritten=NO;
    @try {
        if (witnessRequired && !PCEOSetCurrentRecordWriteWitness(&writeWitness))
            return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"EPISTEMIC_IMPACT_RECONCILIATION_DURABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:@"RECONCILE_IMPACT",@"stage",identifier,@"reconciliation_id",claimPaths,@"known_identity_claim_paths",nil],
                PC_MUT_UNKNOWN, nil, @"A reconciliation witness context could not be established after reserving durable identities.");
        recordWritten=[self writeRecord:record identifier:identifier root:[self rootNamed:@"Reconciliations"]];
    } @finally {
        if (witnessRequired) (void)PCEOSetCurrentRecordWriteWitness(previousWitness);
        [writeWitness.bytes autorelease];
    }
    if (!recordWritten) {
        NSArray *failedRecords=nil;
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"Reconciliations"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"EPISTEMIC_IMPACT_RECONCILIATION_DURABLE", PCEOFacts(@"RECONCILE_IMPACT", @"reconciliation_id", identifier),
            failedMutation, failedRecords, @"Could not retain epistemic impact reconciliation.");
    }
    NSMutableDictionary *control=[NSMutableDictionary dictionaryWithDictionary:initialControl];
    [control setObject:identifier forKey:@"lastReconciliationIdentifier"];
    [control setObject:[frameworkAdequacy uppercaseString] forKey:@"frameworkAdequacy"];
    if ([rawCriticalBlockers isKindOfClass:[NSArray class]]) {
        [control setObject:rawCriticalBlockers forKey:@"criticalBlockers"];
        [control setObject:criticalBlockersBreadthReconciliationIdentifier forKey:@"criticalBlockersBreadthReconciliationIdentifier"];
    }
    if (submittedUnresolvedAnomalies!=nil)
        [control setObject:submittedUnresolvedAnomalies forKey:@"unresolvedAnomalies"];
    if (PCEOValidRetainedIdentifier(_reconciliationOwnerTransaction)) {
        NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"Reconciliations"],identifier);
        NSString *fingerprint=PCEOReconciliationFileFingerprint(path,writeWitness.bytes);
        if (fingerprint==nil) {
            NSString *rollbackProof=[self discardUncommittedRecordWithIdentifier:identifier root:[self rootNamed:@"Reconciliations"]];
            return PCEOPointerNotCommittedError(@"Epistemic reconciliation was not committed: its retained record could not be witnessed.",@"RECONCILIATION_RECORD_WITNESS_FAILED",identifier,rollbackProof);
        }
        [control setObject:[NSDictionary dictionaryWithObjectsAndKeys:_reconciliationOwnerTransaction,@"transactionIdentifier",PCEOReconciliationReceiptPayload(result),@"payload",fingerprint,@"recordSHA256",nil] forKey:@"lastReconciliationTransactionReceipt"];
    } else [control removeObjectForKey:@"lastReconciliationTransactionReceipt"];
    changedWitness=PCEOChangedNamedWitness(witnesses);
    if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
        return PCRefusalWithExtras(PCEOHostFaultWithMutation(@"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED", @"CURRENT_AUTHORITY_POINTER_DURABLE", [NSDictionary dictionaryWithObjectsAndKeys:@"RECONCILIATION_CONTROL_CHANGED",@"stage",identifier,@"retained_identifier",claimPaths,@"known_identity_claim_paths",nil], PC_MUT_UNKNOWN, nil, @"The current authority changed or could not be confirmed; the written record and identity claims are retained for reconciliation."), [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"retry_safe",identifier,@"retained_identifier",nil]);
    }
    { NSDictionary *failure = [self commitPointerControl:control identifier:identifier root:[self rootNamed:@"Reconciliations"] stage:@"RECONCILIATION_CONTROL_PERSISTENCE_FAILED"];
      if (failure != nil) return failure; }
    return PCEOResult(@"reconcile_epistemic_impact",result);
}

- (NSDictionary *)currentBreadthReconciliationRecord
{
    NSMutableDictionary *named=[NSMutableDictionary dictionary];
    return ([self loadControlWithRecords:named witnesses:nil reconciliationBytes:NULL controlBytes:NULL]!=nil ? [named objectForKey:@"currentBreadthReconciliationIdentifier"] : nil);
}

- (NSDictionary *)currentMaterialEvidenceGapWithIdentifier:(NSString *)gapIdentifier
{
    if (!PCEONonEmptyString(gapIdentifier)) return nil;
    NSDictionary *breadth=[self currentBreadthReconciliationRecord];
    NSArray *gaps=([[breadth objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]]
        ? [breadth objectForKey:@"evidenceGaps"] : [NSArray array]);
    NSEnumerator *enumerator=[gaps objectEnumerator];
    NSDictionary *gap=nil;
    while((gap=[enumerator nextObject])!=nil) {
        if (![gap isKindOfClass:[NSDictionary class]]) continue;
        if ([[gap objectForKey:@"id"] isEqualToString:gapIdentifier] &&
            [[gap objectForKey:@"material"] boolValue])
            return gap;
    }
    return nil;
}

- (NSDictionary *)currentMaterialUnresolvedEvidenceGapWithIdentifier:(NSString *)gapIdentifier
{
    NSDictionary *gap=[self currentMaterialEvidenceGapWithIdentifier:gapIdentifier];
    if (gap==nil) return nil;
    NSString *status=([[gap objectForKey:@"status"] isKindOfClass:[NSString class]]
        ? [[gap objectForKey:@"status"] uppercaseString] : @"");
    if ([status isEqualToString:@"RESOLVED"] || [status isEqualToString:@"ABANDONED"]) return nil;
    return gap;
}

- (NSDictionary *)currentMaterialRequalifiableEvidenceGapWithIdentifier:(NSString *)gapIdentifier
{
    NSDictionary *unresolved=[self currentMaterialUnresolvedEvidenceGapWithIdentifier:gapIdentifier];
    if (unresolved!=nil) return unresolved;
    NSDictionary *gap=[self currentMaterialEvidenceGapWithIdentifier:gapIdentifier];
    return ([self gapResolutionAuthorityWithdrawn:gap] ? gap : nil);
}

- (NSDictionary *)currentEpistemicReconciliationRecord
{
    NSMutableDictionary *named=[NSMutableDictionary dictionary];
    return ([self loadControlWithRecords:named witnesses:nil reconciliationBytes:NULL controlBytes:NULL]!=nil ? [named objectForKey:@"lastReconciliationIdentifier"] : nil);
}

/* ---- G5C14b RC-2 helpers (ledger R-B1, R-B2) ---- */

- (BOOL)evidenceReferencesAllCurrent:(NSArray *)identifiers
{
    NSEnumerator *e=([identifiers isKindOfClass:[NSArray class]] ? [identifiers objectEnumerator] : nil);
    NSString *identifier=nil;
    if (e==nil) return NO;
    while ((identifier=[e nextObject])!=nil)
        if (![identifier isKindOfClass:[NSString class]] || ![_ledger evidenceIdentifierHasCurrentDerivedAuthority:identifier]) return NO;
    return YES;
}

/* R-B1(1): retained observations that no interpretation under any framework cites yet (advisory only). */
- (unsigned int)uninterpretedRetainedObservationCount
{
    NSMutableSet *interpreted=[NSMutableSet set];
    NSEnumerator *ie=[[self plistRecordsAtRoot:[self rootNamed:@"EvidenceInterpretations"]] objectEnumerator]; NSDictionary *interpretation=nil;
    NSArray *observations=[_ledger evidenceIdentifiersForKinds:[NSArray arrayWithObject:@"TOOL_RESULT"]];
    NSEnumerator *oe; NSString *observation=nil;
    unsigned int count=0U;
    while ((interpretation=[ie nextObject])!=nil)
        if (PCEONonEmptyString([interpretation objectForKey:@"evidenceIdentifier"])) [interpreted addObject:[interpretation objectForKey:@"evidenceIdentifier"]];
    oe=[observations objectEnumerator];
    while ((observation=[oe nextObject])!=nil)
        if (![interpreted containsObject:observation] && [_ledger isEvidenceIdentifierCurrentlyValid:observation]) count++;
    return count;
}

- (NSArray *)currentBreadthEvidenceGaps
{
    NSArray *gaps=[[self currentBreadthReconciliationRecord] objectForKey:@"evidenceGaps"];
    return ([gaps isKindOfClass:[NSArray class]] ? gaps : nil);
}

- (NSDictionary *)breadthRecordWithLoaderAttributionWarnings:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return record;
    NSArray *gaps=[record objectForKey:@"evidenceGaps"];
    if (![gaps isKindOfClass:[NSArray class]]) return record;
    NSMutableArray *projected=[NSMutableArray arrayWithCapacity:[gaps count]];
    for (id raw in gaps) {
        if (![raw isKindOfClass:[NSDictionary class]]) { [projected addObject:raw]; continue; }
        NSMutableDictionary *gap=[NSMutableDictionary dictionaryWithDictionary:raw];
        [gap removeObjectForKey:@"loaderDiagnosticAttributionWarnings"];
        [gap removeObjectForKey:@"loaderDiagnosticAttributionWarningsState"];
        [gap removeObjectForKey:@"derivativeScopeAdvisories"];
        [gap removeObjectForKey:@"derivativeScopeAdvisoriesState"];
        NSDictionary *basis=([[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
        NSArray *refs=([[basis objectForKey:@"evidence_refs"] isKindOfClass:[NSArray class]] ? [basis objectForKey:@"evidence_refs"] : nil);
        NSMutableArray *warnings=[NSMutableArray array]; NSMutableSet *seen=[NSMutableSet set]; BOOL available=YES;
        NSMutableArray *scopeWarnings=[NSMutableArray array]; NSMutableSet *scopeSeen=[NSMutableSet set]; BOOL scopeAvailable=YES;
        for (id ref in refs) {
            if (![ref isKindOfClass:[NSString class]]) { available=NO;scopeAvailable=NO;continue; }
            NSDictionary *evidence=[_ledger evidenceForIdentifier:ref];
            if (![evidence isKindOfClass:[NSDictionary class]]) { available=NO;scopeAvailable=NO;continue; }
            NSDictionary *scopeDirect=[_ledger derivativeScopeAdvisoryForEvidenceRecord:evidence];
            if (scopeDirect!=nil && ![scopeSeen containsObject:ref]) { NSMutableDictionary *w=[NSMutableDictionary dictionaryWithDictionary:scopeDirect]; [w setObject:ref forKey:@"evidence_id"]; [scopeWarnings addObject:w]; [scopeSeen addObject:ref]; }
            NSDictionary *direct=[_ledger loaderDiagnosticAttributionWarningForEvidenceRecord:evidence];
            if (direct!=nil && ![seen containsObject:ref]) { NSMutableDictionary *w=[NSMutableDictionary dictionaryWithDictionary:direct]; [w setObject:ref forKey:@"evidence_id"]; [warnings addObject:w]; [seen addObject:ref]; }
            if ([[evidence objectForKey:@"kind"] isEqual:@"VERIFICATION_BASIS"]) {
                NSArray *scopeIndirect=[_ledger derivativeScopeAdvisoriesForBasisRecord:evidence];
                if (scopeIndirect==nil) scopeAvailable=NO;
                for (NSDictionary *w in scopeIndirect) { id source=[w objectForKey:@"evidence_id"]; if (source!=nil && ![scopeSeen containsObject:source]) { [scopeWarnings addObject:w]; [scopeSeen addObject:source]; } }
                NSArray *indirect=[_ledger loaderDiagnosticAttributionWarningsForBasisRecord:evidence];
                if (indirect==nil) available=NO;
                for (NSDictionary *w in indirect) { id source=[w objectForKey:@"evidence_id"]; if (source!=nil && ![seen containsObject:source]) { [warnings addObject:w]; [seen addObject:source]; } }
            }
        }
        if ([warnings count]>0U) [gap setObject:warnings forKey:@"loaderDiagnosticAttributionWarnings"];
        if (!available) [gap setObject:@"UNAVAILABLE" forKey:@"loaderDiagnosticAttributionWarningsState"];
        if ([scopeWarnings count]>0U) [gap setObject:scopeWarnings forKey:@"derivativeScopeAdvisories"];
        if (!scopeAvailable) [gap setObject:@"UNAVAILABLE" forKey:@"derivativeScopeAdvisoriesState"];
        [projected addObject:gap];
    }
    NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:record];
    [view setObject:projected forKey:@"evidenceGaps"];
    return view;
}

- (NSDictionary *)breadthGapWithIdentifier:(NSString *)identifier
{
    if (!PCEONonEmptyString(identifier)) return nil;
    NSDictionary *breadth = [self currentBreadthReconciliationRecord];
    NSArray *gaps = [breadth objectForKey:@"evidenceGaps"];
    NSEnumerator *e = [gaps objectEnumerator];
    NSDictionary *gap = nil;
    while ((gap = [e nextObject]) != nil)
        if ([[gap objectForKey:@"id"] isEqualToString:identifier]) return gap;
    return nil;
}

- (NSDictionary *)retainedEvidenceGapWithIdentifier:(NSString *)identifier
{
    return [self retainedEvidenceGapWithIdentifier:identifier currentBreadth:[self currentBreadthReconciliationRecord]];
}

- (NSDictionary *)retainedEvidenceGapWithIdentifier:(NSString *)identifier currentBreadth:(NSDictionary *)current
{
    NSDictionary *gap=nil;
    for (NSDictionary *candidate in [current objectForKey:@"evidenceGaps"]) if ([candidate isKindOfClass:[NSDictionary class]] && [[candidate objectForKey:@"id"] isEqual:identifier]) { gap=candidate; break; }
    if (gap!=nil || !PCEONonEmptyString(identifier)) return gap;
    /* committedBreadthHistoryRecords lists the chain root first, then current -> prior: walk the chain, the root last */
    NSArray *history=[self committedBreadthHistoryRecordsFromCurrent:current];
    NSUInteger n=[history count], i;
    for (i=1U; i<=n; i++) {
        NSDictionary *breadth=[history objectAtIndex:(i<n ? i : 0U)];
        NSArray *gaps=([[breadth objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]] ? [breadth objectForKey:@"evidenceGaps"] : [NSArray array]);
        NSEnumerator *ge=[gaps objectEnumerator]; NSDictionary *g=nil;
        while ((g=[ge nextObject])!=nil)
            if ([g isKindOfClass:[NSDictionary class]] && [[g objectForKey:@"id"] isEqual:identifier]) return g;
    }
    return nil;
}

- (NSDictionary *)derivedGapOriginRecordForIdentifier:(NSString *)identifier
{
    if (!PCEOValidRetainedIdentifier(identifier) || ![identifier hasPrefix:@"GAP-AUTO-"] || [identifier length]!=73U) return nil;
    NSString *root=[self rootNamed:@"DerivedGapOrigins"];
    NSString *path=[root stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    struct stat st;
    if (!PCEONonEmptyString(root) || lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode) ||
        lstat([path fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode)) return nil;
    NSDictionary *record=PCEOReadBoundDictionaryPropertyList(path);
    if (![record isKindOfClass:[NSDictionary class]] ||
        ![[record objectForKey:@"gapIdentifier"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"gapIdentifier"] isEqualToString:identifier] ||
        !PCEONonEmptyString([record objectForKey:@"question"]) || !PCEONonEmptyString([record objectForKey:@"resolutionObjective"]) ||
        !PCEONonEmptyString([record objectForKey:@"rationale"]) || !PCEONonEmptyString([record objectForKey:@"originEvidenceRef"])) return nil;
    return record;
}

/* 0 is no named origin in a readable store; -1 is unavailable or invalid.
 * A previously observed origin disappearing is handled by its caller. */
- (int)derivedGapOriginPresenceForIdentifier:(NSString *)identifier
{
    if (!PCEOValidRetainedIdentifier(identifier) || ![identifier hasPrefix:@"GAP-AUTO-"] || [identifier length]!=73U) return 0;
    NSString *root=[self rootNamed:@"DerivedGapOrigins"];
    NSString *path=[root stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    struct stat st;
    if (!PCEONonEmptyString(root) || lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) return -1;
    if (lstat([path fileSystemRepresentation],&st)!=0) return (errno==ENOENT ? 0 : -1);
    if (!S_ISREG(st.st_mode)) return -1;
    return ([self derivedGapOriginRecordForIdentifier:identifier]!=nil ? 1 : -1);
}

/* COMMITTED_BREADTH_HISTORY.
 * A breadth record is authoritative history only if it was committed, i.e.
 * the control pointer named it.  Records written by carry
 * priorBreadthReconciliationIdentifier, so the committed set is exactly the
 * chain reachable from the current pointer. a lineage-bearing record that is
 * not on the chain is an orphan of a transaction whose pointer never swung
 * and is never history authority. */
- (NSArray *)committedBreadthHistoryRecords
{
    NSDictionary *control=[self loadControl];
    if (control==nil) return nil;
    NSDictionary *current=[self currentBreadthReconciliationRecord];
    if ([self authorityReadFailure]!=nil) return nil;
    return [self committedBreadthHistoryRecordsFromCurrent:current];
}

- (NSArray *)committedBreadthHistoryRecordsFromCurrent:(NSDictionary *)current
{
    NSMutableArray *newestFirst=[NSMutableArray array];
    NSString *root=[self rootNamed:@"BreadthReconciliations"];
    NSString *cursor=[current objectForKey:@"breadthReconciliationIdentifier"];
    NSMutableSet *visited=[NSMutableSet set];
    while (PCEONonEmptyString(cursor)) {
        if ([visited containsObject:cursor]) {
            [self noteAuthorityReadFailureAtPath:root what:@"breadth history contains a cycle"];
            return nil;
        }
        [visited addObject:cursor];
        NSString *path=PCEOExistingRetainedPlistPath(root,cursor);
        NSDictionary *link=([[current objectForKey:@"breadthReconciliationIdentifier"] isEqual:cursor] ? current : (path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil));
        if (!PCEOValidBreadthRecord(link,cursor)) {
            [self noteAuthorityReadFailureAtPath:(path?:root) what:@"committed breadth history is unavailable or invalid"];
            return nil;
        }
        [newestFirst addObject:link];
        id prior=[link objectForKey:@"priorBreadthReconciliationIdentifier"];
        if (![prior isKindOfClass:[NSString class]]) {
            [self noteAuthorityReadFailureAtPath:path what:@"breadth predecessor is malformed"];
            return nil;
        }
        cursor=prior;
    }
    if ([newestFirst count]==0U) return [NSArray array];
    /* Existing consumers expect root first, followed by newest to oldest. */
    NSMutableArray *committed=[NSMutableArray arrayWithObject:[newestFirst lastObject]];
    if ([newestFirst count]>1U) [committed addObjectsFromArray:[newestFirst subarrayWithRange:NSMakeRange(0,[newestFirst count]-1U)]];
    return committed;
}

/* G5C16 A.3: returns the re-read proof (nil when the removal cannot be proven), so the caller declares ROLLED_BACK only with
 * its proof and UNKNOWN otherwise. */
- (NSString *)discardUncommittedRecordWithIdentifier:(NSString *)identifier root:(NSString *)root
{
    struct stat st;
    const char *leaf;
    if (!PCEOValidRetainedIdentifier(identifier) || !PCEONonEmptyString(root)) return nil;
    NSString *path=[root stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",identifier]];
    NSString *standardRoot=[root stringByStandardizingPath];
    NSString *prefix=[standardRoot hasSuffix:@"/"] ? standardRoot : [standardRoot stringByAppendingString:@"/"];
    if (![[path stringByStandardizingPath] hasPrefix:prefix]) return nil;
    leaf = [path fileSystemRepresentation];
    if (leaf == NULL || (unlink(leaf) != 0 && errno != ENOENT)) return nil;
    if (pc_df_sync_parent_directory(leaf) != 0) return nil;
    if (lstat(leaf, &st) == 0 || errno != ENOENT) return nil;
    return [NSString stringWithFormat:@"parent synced and lstat(%@)=ENOENT after removal", path];
}

/* G5C16 A.3: the mutation of a host fault raised after a failed -writeRecord: (the record can be durable when only the
 * hypothesis high-water mark failed) and after `prior` durable records of this call (the armed EpistemicControl). */
- (int)mutationAfterFailedRecord:(NSString *)identifier root:(NSString *)root prior:(NSArray *)prior records:(NSArray **)records
{
    NSMutableArray *declared=[NSMutableArray arrayWithArray:([prior isKindOfClass:[NSArray class]] ? prior : [NSArray array])];
    if (PCEOValidRetainedIdentifier(identifier) && PCEONonEmptyString(root) &&
        [[NSFileManager defaultManager] fileExistsAtPath:[root stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]]])
        [declared addObject:identifier];
    if (records != NULL) *records=declared;
    return ([declared count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE);
}

/* provenance A.3 (audit I7): a ledger refusal after this call armed reconciliation for `trigger`.  (a) Disarm by restoring the
 * pre-arm control and prove it by re-reading control (the trigger is absent and the arm epochs are the pre-call ones):
 * the ledger's refusal is returned with mutation ROLLED_BACK, records [EpistemicControl], and the proof.  (b) When the
 * disarm cannot be proven: EPISTEMIC_PARTIAL_COMMIT (HOST, 2, DECLARED [EpistemicControl]), never a model-coded refusal
 * with a dangling durable trigger. */
/* ACQ_EFFECTIVE_ACQUISITION_GAP_IDENTITY.
 * An EvidenceContract's evidenceGapIDs are frozen at PLAN time.  A plan made
 * while its question was still local work binds the SOURCE; after the atomic
 * source->successor transition, request creation and the plan obligation
 * already resolve that contract to the reciprocal successor.  Acquisition-
 * exhaustion consumers must use exactly the same rule, otherwise authority
 * minted for the acquisition can never be attributed to the gap that the
 * acquisition was for.  The mapping is read-only (retained records are never
 * rewritten) and admits only current-authority reciprocal lineage. */
- (BOOL)contractGapIdentifier:(NSString *)contractGapIdentifier acquiresForGap:(NSDictionary *)gap
{
    NSString *gapID=([[gap objectForKey:@"id"] isKindOfClass:[NSString class]] ? [gap objectForKey:@"id"] : nil);
    if (!PCEONonEmptyString(contractGapIdentifier) || !PCEONonEmptyString(gapID)) return NO;
    if ([contractGapIdentifier isEqualToString:gapID]) return YES;
    NSString *origin=([[gap objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]] ? [gap objectForKey:@"origin_gap_id"] : nil);
    if (!PCEONonEmptyString(origin) || ![origin isEqualToString:contractGapIdentifier]) return NO;
    NSDictionary *source=[self breadthGapWithIdentifier:contractGapIdentifier];
    if (![source isKindOfClass:[NSDictionary class]]) return NO;
    return ([[source objectForKey:@"material"] boolValue] &&
        [[source objectForKey:@"locally_resolvable"] boolValue] &&
        [[[[source objectForKey:@"status"] description] uppercaseString] isEqualToString:@"RESOLVED"] &&
        [[[[source objectForKey:@"disposition"] description] uppercaseString] isEqualToString:@"EXTERNAL_INPUT_REQUIRED"] &&
        [self gapResolutionAuthorityCurrent:source] &&
        [[[source objectForKey:@"linked_successor_gap_id"] description] isEqualToString:gapID]);
}

/* A capability-exhaustion record is attributable to a gap when it was minted
 * for that exact gap, or when it was minted for the gap's reciprocal source
 * AND the exact EvidenceRequest it names was retained against this gap. */
- (BOOL)acquisitionCapabilityExhaustionDetails:(NSDictionary *)details attributableToGap:(NSDictionary *)gap
{
    if (![details isKindOfClass:[NSDictionary class]]) return NO;
    NSString *gapID=([[gap objectForKey:@"id"] isKindOfClass:[NSString class]] ? [gap objectForKey:@"id"] : nil);
    NSString *origin=([[details objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]] ? [details objectForKey:@"origin_gap_id"] : nil);
    if (!PCEONonEmptyString(gapID) || !PCEONonEmptyString(origin)) return NO;
    if ([origin isEqualToString:gapID]) return YES;
    if (![self contractGapIdentifier:origin acquiresForGap:gap]) return NO;
    NSString *requestID=([[details objectForKey:@"evidence_request_id"] isKindOfClass:[NSString class]] ? [details objectForKey:@"evidence_request_id"] : nil);
    if (!PCEONonEmptyString(requestID)) return NO;
    NSString *requestPath=PCEOExistingRetainedPlistPath([self rootNamed:@"EvidenceRequests"],requestID);
    NSDictionary *request=(requestPath!=nil ? PCEOReadBoundDictionaryPropertyList(requestPath) : nil);
    NSArray *requestGapIDs=PCEONormalisedStringArray([request objectForKey:@"evidence_gap_ids"]);
    return ([request isKindOfClass:[NSDictionary class]] &&
        [[request objectForKey:@"requestIdentifier"] isEqualToString:requestID] &&
        requestGapIDs!=nil && [requestGapIDs containsObject:gapID]);
}

/* Rev6 V9 (AQ-05): the first of `candidates` that is a current ACQUISITION_CAPABILITY_EXHAUSTION record attributable to `gap`
 * (id, origin_gap_id), minted CAPABILITY_BLOCKED for a no-qualified-backend code, with its target bound when the code needs one,
 * and whose recorded authority fingerprint and semantic identity are the ones its own details recompute (an altered record does
 * not bind).  nil when none is.  This is the check the breadth path computed and discarded before. */
- (NSString *)boundAcquisitionCapabilityExhaustionEvidenceAmong:(NSArray *)candidates forGap:(NSDictionary *)gap
{
    NSEnumerator *e=([candidates isKindOfClass:[NSArray class]] ? [candidates objectEnumerator] : nil);
    NSString *candidate=nil;
    while ((candidate=[e nextObject])!=nil) {
        NSDictionary *evidence, *details;
        NSString *kind, *compilerDisposition, *blockedCode, *authorityFingerprint, *semanticIdentity;
        BOOL codeAllowed, hostedTargetBound;
        if (![candidate isKindOfClass:[NSString class]] || ![_ledger isEvidenceIdentifierCurrentlyValid:candidate]) continue;
        evidence=[_ledger evidenceForIdentifier:candidate];
        kind=([[evidence objectForKey:@"kind"] isKindOfClass:[NSString class]]?[[evidence objectForKey:@"kind"] uppercaseString]:@"");
        if (![kind isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTION"]) continue;
        details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]]?[evidence objectForKey:@"details"]:[NSDictionary dictionary]);
        compilerDisposition=[[[details objectForKey:@"compilerDisposition"] description] uppercaseString];
        blockedCode=[details objectForKey:@"blockedCode"];
        authorityFingerprint=[details objectForKey:@"authority_fingerprint"];
        semanticIdentity=[details objectForKey:@"semantic_identity"];
        codeAllowed=([blockedCode isEqual:@"HOST_MEDIATED_MODULE_TRACE_BACKEND_QUALIFICATION_REQUIRED"] ||
            [blockedCode isEqual:@"FILE_METADATA_BACKEND_QUALIFICATION_REQUIRED"] ||
            [blockedCode isEqual:@"PRIMITIVE_PLATFORM_QUALIFICATION_REQUIRED"]);
        hostedTargetBound=(![blockedCode isEqual:@"HOST_MEDIATED_MODULE_TRACE_BACKEND_QUALIFICATION_REQUIRED"] ||
            PCEONonEmptyString([details objectForKey:@"target_path"]));
        if ([self acquisitionCapabilityExhaustionDetails:details attributableToGap:gap] &&
            [compilerDisposition isEqualToString:@"CAPABILITY_BLOCKED"] && codeAllowed && hostedTargetBound &&
            PCEONonEmptyString(authorityFingerprint) && [authorityFingerprint isEqual:PCEOAcquisitionExhaustionAuthorityFingerprint(details)] &&
            PCEONonEmptyString(semanticIdentity) && [semanticIdentity isEqual:PCEOAcquisitionExhaustionSemanticIdentity(details)])
            return candidate;
    }
    return nil;
}

/* The breadth transaction body.  Not public: every caller enters through
 * -reconcileInvestigationBreadthForOrigin:sourceCoverage:evidenceGaps:reason:creator: (G5C16 PCEOSubmissionOrigin). */
- (NSDictionary *)reconcileInvestigationBreadthWithSourceCoverage:(NSArray *)sourceCoverage
                                                     evidenceGaps:(NSArray *)evidenceGaps
                                                           reason:(NSString *)reason
                                                          creator:(NSString *)creator
{
    /* G5C14b R-C1: this call consumes the pending disposition_statements delta (set by the owner just before it). */
    NSArray *dispositionStatements=[[_pendingBreadthDispositionStatements retain] autorelease];
    [self setPendingBreadthDispositionStatements:nil];
    if (![sourceCoverage isKindOfClass:[NSArray class]] ||
        ![evidenceGaps isKindOfClass:[NSArray class]] || !PCEONonEmptyString(reason))
        return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Breadth reconciliation requires valid source-coverage/evidence-gap delta arrays and reason.");
    NSMutableDictionary *named=[NSMutableDictionary dictionary]; NSMutableArray *witnesses=[NSMutableArray array], *claimPaths=[NSMutableArray array]; NSData *controlBytes=nil;
    NSMutableDictionary *initialControl=[self loadControlWithRecords:named witnesses:witnesses reconciliationBytes:NULL controlBytes:&controlBytes];
    if (initialControl==nil) return [self authorityReadFailureResult];

    /* Breadth is the authored current account. Historical tool origins remain
       available as provenance and are not implicitly added to it. */
    NSDictionary *prior=[named objectForKey:@"currentBreadthReconciliationIdentifier"];
    NSDictionary *frameworkControl=initialControl;
    NSString *currentFrameworkIdentifier=[frameworkControl objectForKey:@"currentFrameworkIdentifier"];
    NSDictionary *currentFramework=[named objectForKey:@"currentFrameworkIdentifier"];
    if (PCEONonEmptyString(currentFrameworkIdentifier) && (![currentFrameworkIdentifier hasPrefix:@"FRAME-"] || !PCEOPositiveOrdinal([currentFramework objectForKey:@"generationOrdinal"],NULL))) {
        [self noteAuthorityReadFailureAtPath:[[self rootNamed:@"Frameworks"] stringByAppendingPathComponent:[currentFrameworkIdentifier stringByAppendingPathExtension:@"plist"]] what:@"named framework generation is malformed"];
        return [self authorityReadFailureResult];
    }
    NSArray *currentFrameworkDimensionIDs=PCEOFrameworkDimensionIdentifiers(currentFramework);
    /* amend-provenance §4.3 rule EPfw: a current pointer whose retained record is missing or malformed is host state */
    if (PCEONonEmptyString(currentFrameworkIdentifier) && (currentFramework==nil || currentFrameworkDimensionIDs==nil))
        return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"CURRENT_FRAMEWORK_RECORD_VALID",
            PCEOFacts(@"BREADTH_FRAMEWORK_DIMENSIONS", @"framework_id", currentFrameworkIdentifier),
            @"the current framework pointer names a framework record that is missing or malformed.");
    /* DESIGN-02: breadth is the model's own record; it needs no framework.  Without one there are simply no dimensions to bind to
     * (a submitted dimension binding then does not resolve, which is the record's own validity). */
    if (currentFrameworkDimensionIDs==nil) currentFrameworkDimensionIDs=[NSArray array];
    /* A3 R3 (G3): a DIM-* binding is information; it must name a dimension that exists in SOME retained framework generation (A1),
     * not necessarily the current one (was EVIDENCE_GAP_ / SOURCE_COVERAGE_DIMENSION_UNRESOLVED against the current generation). */
    NSMutableArray *retainedFrameworkDimensionIDs=[NSMutableArray arrayWithArray:currentFrameworkDimensionIDs];
    BOOL hasSubmittedDimensions=NO;
    for (NSArray *items in [NSArray arrayWithObjects:sourceCoverage, evidenceGaps, nil]) {
        for (id item in items) {
            NSArray *submitted=([item isKindOfClass:[NSDictionary class]] ? PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"]) : nil);
            for (NSString *dimension in submitted) if (![currentFrameworkDimensionIDs containsObject:dimension]) { hasSubmittedDimensions=YES; break; }
            if (hasSubmittedDimensions) break;
        }
        if (hasSubmittedDimensions) break;
    }
    BOOL frameworkHistoryIncomplete=NO;
    if (hasSubmittedDimensions) {
        NSString *root=[self rootNamed:@"Frameworks"];
        struct stat rootStat;
        NSArray *files=(PCEONonEmptyString(root) && lstat([root fileSystemRepresentation],&rootStat)==0 && S_ISDIR(rootStat.st_mode) ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL] : nil);
        if (files==nil) frameworkHistoryIncomplete=YES;
        for (NSString *file in files) {
            if (!PCEOIsAuthorityRecordName(file)) continue;
            NSString *identifier=[file stringByDeletingPathExtension];
            NSDictionary *framework=([identifier isEqual:currentFrameworkIdentifier] ? currentFramework : ([identifier hasPrefix:@"FRAME-"] ? [self frameworkRecord:identifier] : nil));
            NSArray *dims=PCEOFrameworkDimensionIdentifiers(framework);
            if (dims==nil) { frameworkHistoryIncomplete=YES; continue; }
            for (NSString *dimension in dims)
                if (![retainedFrameworkDimensionIDs containsObject:dimension]) [retainedFrameworkDimensionIDs addObject:dimension];
        }
    }
    /* An unresolved DIM in incomplete history is a host uncertainty. Check all
     * submitted bindings before breadth can reserve GAP or SRC identities. */
    if (frameworkHistoryIncomplete) {
        for (NSArray *items in [NSArray arrayWithObjects:sourceCoverage, evidenceGaps, nil]) {
            for (id item in items) {
                NSArray *submitted=([item isKindOfClass:[NSDictionary class]] ? PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"]) : nil);
                for (NSString *dimension in submitted)
                    if (![retainedFrameworkDimensionIDs containsObject:dimension])
                        return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"FRAMEWORK_DIMENSION_HISTORY_READABLE", PCEOFacts(@"BREADTH_FRAMEWORK_DIMENSIONS", @"dimension_id", dimension), @"The submitted dimension could not be resolved because retained framework history is incomplete.");
            }
        }
    }
    /* A3 R3 (G3): breadth needs no source-class bootstrap; an empty source_coverage is simply no source-coverage record yet
     * (Rev6 V9 W4EPI-03/04: the never-read priorCoverageAtAdmission that fed the retired bootstrap rule is deleted). */
    NSArray *priorGaps=([prior objectForKey:@"evidenceGaps"]!=nil
        ? [prior objectForKey:@"evidenceGaps"] : [NSArray array]);

    /* ATOMIC_EXTERNAL_SUCCESSOR_ID_BINDING.
     * requires a local EXTERNAL_INPUT_REQUIRED source and its
     * external successor to enter one breadth transaction.
     *
     * Hydrate exactly one unambiguous source/successor pair before ordinary
     * validation. The model identifies the retained source through
     * successor.origin_gap_id and omits both the new successor id and the
     * source linked_successor_gap_id. Pantheon mints one id and writes the
     * reciprocal link into this in-memory delta. Every existing locality,
     * evidence, unified-resolution and reciprocal-lineage fence below remains
     * unchanged and validates the hydrated transaction before persistence. */
    NSMutableArray *hydratedEvidenceGaps=[NSMutableArray arrayWithCapacity:[evidenceGaps count]];
    NSEnumerator *rawGapEnumerator=[evidenceGaps objectEnumerator];
    NSDictionary *rawGap=nil;
    while ((rawGap=[rawGapEnumerator nextObject])!=nil) {
        if (![rawGap isKindOfClass:[NSDictionary class]])
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each evidence gap must be an object.");
        [hydratedEvidenceGaps addObject:[NSMutableDictionary dictionaryWithDictionary:rawGap]];
    }

    /* Validate every model-supplied GAP identity and identity-only cross-reference
     * before any branch below can reserve a host identity.  In particular, an
     * invalid linked_successor_gap_id used to be refused after external-successor
     * hydration had durably claimed a GAP-* id, leaving an orphan claim on a
     * transaction that never committed.  This preflight is deliberately limited
     * to identity existence; disposition, reciprocal lineage and scientific
     * relationship validation remain in their existing validators below. */
    NSMutableDictionary *provenDerivedOrigins=[NSMutableDictionary dictionary];
    NSEnumerator *preflightGapEnumerator=[hydratedEvidenceGaps objectEnumerator];
    NSDictionary *preflightGap=nil;
    while ((preflightGap=[preflightGapEnumerator nextObject])!=nil) {
        id rawPreflightID=[preflightGap objectForKey:@"id"];
        if (rawPreflightID!=nil && ![rawPreflightID isKindOfClass:[NSString class]])
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                @"Each supplied evidence gap id must be a string; omit id for a new gap.");
        NSString *preflightID=(NSString *)rawPreflightID;
        if (!PCEONonEmptyString(preflightID)) continue;
        BOOL retained=NO;
        NSEnumerator *preflightPriorEnumerator=[priorGaps objectEnumerator];
        NSDictionary *preflightPrior=nil;
        while ((preflightPrior=[preflightPriorEnumerator nextObject])!=nil)
            if ([[preflightPrior objectForKey:@"id"] isEqualToString:preflightID]) { retained=YES; break; }
        NSDictionary *derived=[self derivedGapOriginRecordForIdentifier:preflightID];
        if (derived!=nil) [provenDerivedOrigins setObject:derived forKey:preflightID];
        if (derived==nil && [preflightID hasPrefix:@"GAP-AUTO-"]) {
            BOOL knownRetained=retained;
            if (!knownRetained && PCEOValidRetainedIdentifier(preflightID) && [preflightID length]==73U) {
                knownRetained=([self retainedEvidenceGapWithIdentifier:preflightID currentBreadth:prior]!=nil);
                if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
            }
            if (knownRetained || [self derivedGapOriginPresenceForIdentifier:preflightID]!=0)
                return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                    PCEOFacts(@"BREADTH_DERIVED_GAP",@"gap_id",preflightID), @"The retained derived-gap origin or its store is unavailable or invalid.");
            return PCEOModelRefusal(@"UNKNOWN_DERIVED_GAP_IDENTIFIER", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"%@ is not a Pantheon-registered derived gap in this investigation; copy the exact GAP-AUTO-* id from retained state and do not invent, shorten, alter or recompute it.",preflightID]);
        }
        if (derived==nil && !retained) {
            int issued=(!PCEOValidRetainedIdentifier(preflightID) || ![preflightID hasPrefix:@"GAP-"]
                ? 0 : [self gapIdentityIssuanceState:preflightID currentBreadth:prior known:YES]);
            if (issued<0)
                return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"GAP_IDENTITY_NAMESPACE_READABLE", PCEOFacts(@"BREADTH_GAP_IDENTITY", @"gap_id", preflightID), @"The investigation's GAP-* identity namespace could not be read, so whether this id was issued cannot be established.");
            if (issued==0)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    [NSString stringWithFormat:@"%@ is not a GAP-* id Pantheon issued in this investigation. For a new gap omit id (Pantheon mints it); for a retained gap use its exact id.",preflightID]);
        }
    }
    NSArray *identityReferenceFields=[NSArray arrayWithObjects:@"linked_successor_gap_id",@"origin_gap_id",@"related_parent_gap_id",nil];
    NSEnumerator *preflightReferenceGapEnumerator=[hydratedEvidenceGaps objectEnumerator];
    NSDictionary *preflightReferenceGap=nil;
    while ((preflightReferenceGap=[preflightReferenceGapEnumerator nextObject])!=nil) {
        NSEnumerator *fieldEnumerator=[identityReferenceFields objectEnumerator];
        NSString *field=nil;
        while ((field=[fieldEnumerator nextObject])!=nil) {
            id rawReference=[preflightReferenceGap objectForKey:field];
            if (rawReference!=nil && ![rawReference isKindOfClass:[NSString class]])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    [NSString stringWithFormat:@"%@ must be a string identity or an empty string; non-string references are invalid.",field]);
            if (!PCEONonEmptyString(rawReference)) continue;
            NSString *reference=(NSString *)rawReference;
            if ([field isEqualToString:@"related_parent_gap_id"] && [reference isEqual:[preflightReferenceGap objectForKey:@"id"]])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    @"related_parent_gap_id must name a different retained gap, not the gap itself.");
            BOOL exists=NO;
            NSEnumerator *submittedEnumerator=[hydratedEvidenceGaps objectEnumerator];
            NSDictionary *submitted=nil;
            while ((submitted=[submittedEnumerator nextObject])!=nil) {
                id submittedID=[submitted objectForKey:@"id"];
                if ([submittedID isKindOfClass:[NSString class]] && [(NSString *)submittedID isEqualToString:reference]) { exists=YES; break; }
            }
            if (!exists) {
                NSEnumerator *priorEnumerator=[priorGaps objectEnumerator];
                NSDictionary *priorGap=nil;
                while ((priorGap=[priorEnumerator nextObject])!=nil)
                    if ([[priorGap objectForKey:@"id"] isEqualToString:reference]) { exists=YES; break; }
            }
            if (!exists && [self retainedEvidenceGapWithIdentifier:reference currentBreadth:prior]!=nil) exists=YES;
            if (!exists && [self derivedGapOriginRecordForIdentifier:reference]!=nil) exists=YES;
            if (!exists) {
                if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
                if ([reference hasPrefix:@"GAP-AUTO-"] && [self derivedGapOriginPresenceForIdentifier:reference]!=0)
                    return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                        PCEOFacts(@"BREADTH_GAP_REFERENCE",field,reference), @"The referenced derived-gap origin or its store is unavailable or invalid.");
                /* A missing retained record cannot be attributed to the model
                 * when its GAP identity was reserved or its namespace is
                 * unavailable. Derived origins have separate authority. */
                if (PCEOValidRetainedIdentifier(reference) && [reference hasPrefix:@"GAP-"] &&
                    ![reference hasPrefix:@"GAP-AUTO-"] && [self gapIdentityIssuanceState:reference currentBreadth:prior known:YES]!=0)
                    return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"GAP_IDENTITY_NAMESPACE_READABLE",
                        PCEOFacts(@"BREADTH_GAP_REFERENCE",field,reference),
                        @"The referenced GAP identity is reserved or its namespace is unavailable, but its retained record could not be read.");
                NSString *message=[NSString stringWithFormat:@"%@ %@ was never issued in this investigation.",field,reference];
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, message);
            }
        }
    }

    NSMutableDictionary *newExternalSuccessorByOrigin=[NSMutableDictionary dictionary];
    NSEnumerator *successorScan=[hydratedEvidenceGaps objectEnumerator];
    NSMutableDictionary *candidateSuccessor=nil;
    while ((candidateSuccessor=[successorScan nextObject])!=nil) {
        NSString *candidateID=([[candidateSuccessor objectForKey:@"id"] isKindOfClass:[NSString class]]
            ? [candidateSuccessor objectForKey:@"id"] : @"");
        NSString *candidateOrigin=([[candidateSuccessor objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]]
            ? [candidateSuccessor objectForKey:@"origin_gap_id"] : @"");
        NSString *candidateStatus=[[[candidateSuccessor objectForKey:@"status"] description] uppercaseString];
        BOOL candidateMaterial=([[candidateSuccessor objectForKey:@"material"] respondsToSelector:@selector(boolValue)] &&
            [[candidateSuccessor objectForKey:@"material"] boolValue]);
        BOOL candidateLocal=([[candidateSuccessor objectForKey:@"locally_resolvable"] respondsToSelector:@selector(boolValue)] &&
            [[candidateSuccessor objectForKey:@"locally_resolvable"] boolValue]);
        NSString *candidateEnvironment=([[candidateSuccessor objectForKey:@"environment"] isKindOfClass:[NSString class]]
            ? [candidateSuccessor objectForKey:@"environment"] : @"");
        BOOL candidatePendingExternal=([candidateStatus isEqualToString:@"EXTERNAL_REQUIRED"] ||
            [candidateStatus isEqualToString:@"ACQUISITION_PLANNED"]);
        if (PCEONonEmptyString(candidateID) || !PCEONonEmptyString(candidateOrigin) ||
            !candidateMaterial || candidateLocal || !candidatePendingExternal ||
            !PCEONonEmptyString(candidateEnvironment)) continue;
        [newExternalSuccessorByOrigin setObject:candidateSuccessor forKey:candidateOrigin];
    }
    NSString *changedWitness=PCEOChangedNamedWitness(witnesses);
    if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
        [self noteAuthorityReadFailureAtPath:(changedWitness!=nil ? changedWitness : [self controlPath]) what:@"breadth authority changed during the call"];
        return [self authorityReadFailureResult];
    }
    NSEnumerator *originEnumerator=[newExternalSuccessorByOrigin keyEnumerator];
    NSString *sourceGapIdentifier=nil;
    while ((sourceGapIdentifier=[originEnumerator nextObject])!=nil) {
        NSMutableDictionary *sourceDelta=nil;
        NSEnumerator *sourceScan=[hydratedEvidenceGaps objectEnumerator];
        NSMutableDictionary *candidateSource=nil;
        while ((candidateSource=[sourceScan nextObject])!=nil) {
            if ([[candidateSource objectForKey:@"id"] isEqualToString:sourceGapIdentifier]) {
                sourceDelta=candidateSource;
                break;
            }
        }
        if (sourceDelta==nil) continue;
        NSString *sourceStatus=[[[sourceDelta objectForKey:@"status"] description] uppercaseString];
        NSString *sourceDisposition=[[[sourceDelta objectForKey:@"disposition"] description] uppercaseString];
        NSString *sourceLink=([[sourceDelta objectForKey:@"linked_successor_gap_id"] isKindOfClass:[NSString class]]
            ? [sourceDelta objectForKey:@"linked_successor_gap_id"] : @"");
        if (![sourceStatus isEqualToString:@"RESOLVED"] ||
            ![sourceDisposition isEqualToString:@"EXTERNAL_INPUT_REQUIRED"] ||
            PCEONonEmptyString(sourceLink)) continue;

        NSDictionary *retainedSource=nil;
        NSEnumerator *priorSourceScan=[priorGaps objectEnumerator];
        NSDictionary *priorSourceCandidate=nil;
        while ((priorSourceCandidate=[priorSourceScan nextObject])!=nil) {
            if ([[priorSourceCandidate objectForKey:@"id"] isEqualToString:sourceGapIdentifier]) {
                retainedSource=priorSourceCandidate;
                break;
            }
        }
        NSString *retainedStatus=[[[retainedSource objectForKey:@"status"] description] uppercaseString];
        if (![retainedSource isKindOfClass:[NSDictionary class]] ||
            ![[retainedSource objectForKey:@"material"] boolValue] ||
            ![[retainedSource objectForKey:@"locally_resolvable"] boolValue] ||
            [retainedStatus isEqualToString:@"RESOLVED"] ||
            [retainedStatus isEqualToString:@"ABANDONED"])
            continue;

        NSMutableDictionary *successor=[newExternalSuccessorByOrigin objectForKey:sourceGapIdentifier];
        NSString *mintedSuccessorIdentifier=PCEOIdentifier(@"GAP",_investigationPath);
        if (mintedSuccessorIdentifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_GAP", @"kind", @"GAP"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
        [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"GAP",mintedSuccessorIdentifier)];
        [successor setObject:mintedSuccessorIdentifier forKey:@"id"];
        [sourceDelta setObject:mintedSuccessorIdentifier forKey:@"linked_successor_gap_id"];
    }
    evidenceGaps=hydratedEvidenceGaps;

    /* Current breadth records retain the sentinel for replay identity. */
    NSString *strategicFrontierIdentifierAtReconciliation=@"NO_STRATEGIC_FRONTIER";

    /* RETAINED_SOURCE_COVERAGE_DELTA_HYDRATION
     * Breadth source coverage is prior-authoritative retained state, not a
     * model-owned replacement snapshot.  A submitted item updates the retained
     * source class by canonical id (preferred) or exact source_class; omitted
     * fields inherit from prior state and evidence_refs are append-only. */
    NSArray *priorCoverage=([prior objectForKey:@"sourceCoverage"]!=nil
        ? [prior objectForKey:@"sourceCoverage"] : [NSArray array]);
    NSMutableArray *normalCoverage = [NSMutableArray array];
    NSMutableSet *retainedCoverageIDsSeen=[NSMutableSet set];
    NSMutableSet *retainedCoverageClassesSeen=[NSMutableSet set];
    NSEnumerator *ce = [sourceCoverage objectEnumerator];
    NSDictionary *item = nil;
    while ((item = [ce nextObject]) != nil) {
        if (![item isKindOfClass:[NSDictionary class]])
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each source coverage item must be an object.");

        NSString *submittedID=([[item objectForKey:@"id"] isKindOfClass:[NSString class]] ? [item objectForKey:@"id"] : @"");
        NSString *submittedClass=([[item objectForKey:@"source_class"] isKindOfClass:[NSString class]] ? [item objectForKey:@"source_class"] : @"");
        NSDictionary *priorCoverageItem=nil;
        NSEnumerator *priorCoverageLookup=[priorCoverage objectEnumerator];
        NSDictionary *priorCoverageCandidate=nil;
        while ((priorCoverageCandidate=[priorCoverageLookup nextObject])!=nil) {
            NSString *priorID=[priorCoverageCandidate objectForKey:@"id"];
            NSString *priorClass=[priorCoverageCandidate objectForKey:@"source_class"];
            if (PCEONonEmptyString(submittedID) && [priorID isEqualToString:submittedID]) {
                priorCoverageItem=priorCoverageCandidate; break;
            }
            if (!PCEONonEmptyString(submittedID) && PCEONonEmptyString(submittedClass) && [priorClass isEqualToString:submittedClass]) {
                priorCoverageItem=priorCoverageCandidate; break;
            }
        }
        /* If the model redundantly minted a new id for an already-retained exact
         * source_class, preserve Pantheon's canonical id instead of forking the
         * same source class merely because of serializer drift. */
        if (priorCoverageItem==nil && PCEONonEmptyString(submittedClass)) {
            priorCoverageLookup=[priorCoverage objectEnumerator];
            while ((priorCoverageCandidate=[priorCoverageLookup nextObject])!=nil) {
                if ([[priorCoverageCandidate objectForKey:@"source_class"] isEqualToString:submittedClass]) {
                    priorCoverageItem=priorCoverageCandidate; break;
                }
            }
        }

        NSString *sourceClass=PCEORetainedValueOrSubmittedValue(item,priorCoverageItem,@"source_class");
        NSString *status=[[PCEORetainedValueOrSubmittedValue(item,priorCoverageItem,@"status") description] uppercaseString];
        NSString *rationale=PCEORetainedValueOrSubmittedValue(item,priorCoverageItem,@"rationale");
        BOOL materialValid=YES, priorMaterialValid=YES, submittedMaterialValid=YES;
        BOOL material=PCEORetainedBoolOrSubmittedBool(item,priorCoverageItem,@"material",&materialValid);
        BOOL priorCoverageMaterial=PCEOValidatedBoolValue((priorCoverageItem!=nil ? [priorCoverageItem objectForKey:@"material"] : nil),NO,&priorMaterialValid);
        BOOL submittedCoverageMaterial=PCEOValidatedBoolValue([item objectForKey:@"material"],NO,&submittedMaterialValid);
        if (!materialValid || !priorMaterialValid || !submittedMaterialValid)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Source coverage material authority is malformed; material must be a boolean NSNumber.");
        /* G5C14b R-C4 / Rev6 V9 (AQ-07): demoting a retained material source class is the model's call with or without a basis; the
         * demotion is retained on the item (DEMOTED, not deleted).  A supplied basis follows the one rule shared with the frontier
         * and gap paths (PCEIDemotionBasisDispositionFor): recorded, carried (append-only), noted, or refused when it would cite
         * this demotion and is not admissible (A1/A2) -- never dropped. */
        id submittedCoverageBasis=PCEOSuppliedDemotionBasis([item objectForKey:@"demotion_basis"]);
        NSDictionary *priorCoverageDemotion=([[priorCoverageItem objectForKey:@"demotion_basis"] isKindOfClass:[NSDictionary class]]
            ? [priorCoverageItem objectForKey:@"demotion_basis"] : nil);
        BOOL coverageDemoting=(priorCoverageItem!=nil && priorCoverageMaterial && [item objectForKey:@"material"]!=nil && !submittedCoverageMaterial);
        NSDictionary *coverageDemotionBasis=((coverageDemoting && priorCoverageDemotion==nil && submittedCoverageBasis!=nil)
            ? [self validatedDemotionBasis:submittedCoverageBasis] : nil);
        unsigned int coverageBasisDisposition=PCEIDemotionBasisDispositionFor(coverageDemoting?1:0, priorCoverageDemotion!=nil?1:0,
            submittedCoverageBasis!=nil?1:0, coverageDemotionBasis!=nil?1:0,
            (priorCoverageDemotion!=nil && [priorCoverageDemotion isEqual:submittedCoverageBasis])?1:0);
        if ((coverageBasisDisposition & PCEI_DEMOTION_BASIS_REFUSE)!=0U)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"demotion_basis needs a reason and at least one evidence reference, every one retained and current (or omit it: the demotion does not need one).");

        NSArray *priorDimensionIDs=PCEONormalisedStringArray((priorCoverageItem!=nil ? [priorCoverageItem objectForKey:@"framework_dimension_ids"] : nil));
        NSArray *submittedDimensionIDs=([item objectForKey:@"framework_dimension_ids"]!=nil
            ? PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"]) : [NSArray array]);
        NSArray *frameworkDimensionIDs=([item objectForKey:@"framework_dimension_ids"]!=nil ? submittedDimensionIDs : priorDimensionIDs);
        /* Earlier bindings remain in prior breadth revisions; every supplied
         * current binding must still resolve to a retained framework. */
        NSEnumerator *dimensionBindingEnumerator=[submittedDimensionIDs objectEnumerator]; NSString *dimensionBindingIdentifier=nil;
        while ((dimensionBindingIdentifier=[dimensionBindingEnumerator nextObject])!=nil)
            if (![retainedFrameworkDimensionIDs containsObject:dimensionBindingIdentifier]) {
                return PCEOModelRefusal(@"SOURCE_COVERAGE_DIMENSION_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ is not a dimension of any retained framework.",dimensionBindingIdentifier]);
            }

        id submittedRefs=[item objectForKey:@"evidence_refs"];
        NSArray *refs=nil;
        if (priorCoverageItem!=nil) {
            NSArray *priorRefs=PCEONormalisedStringArray([priorCoverageItem objectForKey:@"evidence_refs"]);
            NSArray *deltaRefs=(submittedRefs!=nil ? PCEONormalisedStringArray(submittedRefs) : [NSArray array]);
            /* Rev5 closure (Haiku W1-21-010): only malformed RETAINED refs are a host fault; malformed submitted refs are the model's input. */
            if (deltaRefs==nil) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Source coverage evidence_refs must be an array of retained evidence identifiers.");
            if (priorRefs==nil) return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"SOURCE_COVERAGE_EVIDENCE_REFS_DURABLE", PCEOFacts(@"BREADTH_SOURCE_COVERAGE", nil, nil), @"Retained source coverage evidence_refs are malformed.");
            refs=PCEOUnionStringArrays(priorRefs,deltaRefs);
        } else {
            /* A3 R3 (bookkeeping): an omitted material flag defaults to NO and omitted evidence_refs to [] (was refused) */
            refs=(submittedRefs!=nil ? PCEONormalisedStringArray(submittedRefs) : [NSArray array]);
        }
        if (!PCEONonEmptyString(sourceClass) || !PCEONonEmptyString(status) || !PCEONonEmptyString(rationale) || refs == nil)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Source coverage item is invalid; source_class, status, rationale and evidence_refs must be well-formed.");
        if (![self evidenceReferencesExist:refs]) {
            NSEnumerator *missingEnumerator=[refs objectEnumerator]; NSString *missingRef=nil;
            while((missingRef=[missingEnumerator nextObject])!=nil) {
                if ([_ledger evidenceForIdentifier:missingRef]==nil)
                    return PCEOModelRefusal(@"REFERENCE_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Source coverage '%@' references unknown retained evidence %@. Use an exact EVD identifier from the active ledger.",sourceClass,missingRef]);
            }
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Source coverage '%@' contains an unresolved evidence reference.",sourceClass]);
        }
        NSArray *allowed = [NSArray arrayWithObjects:@"UNASSESSED",@"PLANNED",@"SEARCHED",@"RETAINED",@"EXHAUSTED",@"NOT_AVAILABLE",@"NOT_RELEVANT",nil];
        if (![allowed containsObject:status]) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Unknown source coverage status.");
        /* Rev6 V9 (W4EPI-03/04): the closureReadyStatus predicate computed here fed the retired "closure-ready source needs
         * cited evidence" refusal and was never read; it is deleted. */
        /* SOURCE_COVERAGE_NOT_RELEVANT_REQUIRES_EVIDENCE
         * material records investigation materiality; it is not a
         * mutable completion switch.  Later retained evidence may establish
         * that the source class is NOT_RELEVANT, while the durable material=true
         * history remains intact. */
        /* A3 R3 (G3): closure-ready coverage citing no evidence is recorded as given (refs that ARE cited are validated, A2) */
        NSString *coverageID=(priorCoverageItem!=nil ? [priorCoverageItem objectForKey:@"id"] : submittedID);
        if (!PCEONonEmptyString(coverageID)) { coverageID = PCEOIdentifier(@"SRC",_investigationPath); if (coverageID!=nil) [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"SRC",coverageID)]; }
        if (coverageID==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_SRC", @"kind", @"SRC"), @"Source coverage identity could not be reserved.");
        [retainedCoverageIDsSeen addObject:coverageID];
        [retainedCoverageClassesSeen addObject:sourceClass];
        NSMutableDictionary *normalCoverageItem=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            coverageID,@"id",sourceClass,@"source_class",status,@"status",
            [NSNumber numberWithBool:material],@"material",refs,@"evidence_refs",frameworkDimensionIDs,@"framework_dimension_ids",rationale,@"rationale",nil];
        if ((coverageBasisDisposition & PCEI_DEMOTION_BASIS_CARRY)!=0U) [normalCoverageItem setObject:priorCoverageDemotion forKey:@"demotion_basis"];
        else if ((coverageBasisDisposition & PCEI_DEMOTION_BASIS_RECORD)!=0U) [normalCoverageItem setObject:coverageDemotionBasis forKey:@"demotion_basis"];
        if ((coverageBasisDisposition & PCEI_DEMOTION_BASIS_NOTE)!=0U)
            [normalCoverageItem setObject:PCEODemotionBasisNoteValue(submittedCoverageBasis) forKey:@"submitted_demotion_basis_note"];
        [normalCoverage addObject:normalCoverageItem];
    }

    /* RETAINED_SOURCE_COVERAGE_OMISSION_CANONICAL_CARRY_FORWARD
     * Omission is not deletion.  Preserve every previously retained source
     * class that the model did not explicitly update in this delta. */
    NSEnumerator *priorCoverageCarry=[priorCoverage objectEnumerator];
    NSDictionary *priorCoverageCarryItem=nil;
    while ((priorCoverageCarryItem=[priorCoverageCarry nextObject])!=nil) {
        NSString *coverageID=[priorCoverageCarryItem objectForKey:@"id"];
        NSString *sourceClass=[priorCoverageCarryItem objectForKey:@"source_class"];
        if ((PCEONonEmptyString(coverageID) && [retainedCoverageIDsSeen containsObject:coverageID]) ||
            (PCEONonEmptyString(sourceClass) && [retainedCoverageClassesSeen containsObject:sourceClass])) continue;
        [normalCoverage addObject:priorCoverageCarryItem];
        if (PCEONonEmptyString(coverageID)) [retainedCoverageIDsSeen addObject:coverageID];
        if (PCEONonEmptyString(sourceClass)) [retainedCoverageClassesSeen addObject:sourceClass];
    }

    NSMutableArray *normalGaps = [NSMutableArray array];
    /* Rev6 V9 (W4EPI-03/04): the G5C7 GAP_EQUIVALENCE map (retained gap identities by normalised question, claim class and
     * environment) was filled here and below but never read (its equivalence refusal is retired); it is deleted. */
    NSMutableSet *submittedGapIdentitiesSeen=[NSMutableSet set];
    NSEnumerator *ge = [evidenceGaps objectEnumerator];
    while ((item = [ge nextObject]) != nil) {
        NSString *gapID = [item objectForKey:@"id"];
        /* W4ORCH-04 (A1): one GAP-* identity names one gap; a delta naming it twice would append two records with the same id
         * (first-match readers then pick either).  Not an issued-id check: host-minted successors reach this loop unretained. */
        if (PCEONonEmptyString(gapID)) {
            if ([submittedGapIdentitiesSeen containsObject:gapID])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"evidence_gaps names %@ more than once; one GAP-* identity is one gap, so submit it once.",gapID]);
            [submittedGapIdentitiesSeen addObject:gapID];
        }
        /* RETAINED_BREADTH_GAP_DELTA_HYDRATION
         * An already-retained GAP-* is Pantheon-owned authoritative state.
         * The model submits a delta, not a replacement snapshot. Resolve the
         * retained identity before interpreting omitted fields so nil/false
         * serializer defaults can never rewrite machine-owned prior state. */
        NSDictionary *priorGap=nil;
        if (PCEONonEmptyString(gapID)) {
            NSEnumerator *priorLookup=[priorGaps objectEnumerator];
            NSDictionary *priorCandidate=nil;
            while ((priorCandidate=[priorLookup nextObject])!=nil) {
                if ([[priorCandidate objectForKey:@"id"] isEqualToString:gapID]) { priorGap=priorCandidate; break; }
            }
        }
        NSDictionary *derivedOrigin=(PCEONonEmptyString(gapID)?[self derivedGapOriginRecordForIdentifier:gapID]:nil);
        BOOL derived=(derivedOrigin!=nil);
        NSDictionary *preflightOrigin=(PCEONonEmptyString(gapID)?[provenDerivedOrigins objectForKey:gapID]:nil);
        if (derived && preflightOrigin!=nil && ![derivedOrigin isEqual:preflightOrigin])
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                PCEOFacts(@"BREADTH_DERIVED_GAP",@"gap_id",gapID), @"The retained derived-gap origin changed during reconciliation.");
        if (!derived && PCEONonEmptyString(gapID) && [gapID hasPrefix:@"GAP-AUTO-"] &&
            (priorGap!=nil || preflightOrigin!=nil || [self derivedGapOriginPresenceForIdentifier:gapID]!=0))
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"DERIVED_GAP_ORIGIN_READABLE",
                PCEOFacts(@"BREADTH_DERIVED_GAP",@"gap_id",gapID), @"The retained derived-gap origin changed or became unavailable during reconciliation.");
        if (!derived && PCEONonEmptyString(gapID) && [gapID hasPrefix:@"GAP-AUTO-"])
            return PCEOModelRefusal(@"UNKNOWN_DERIVED_GAP_IDENTIFIER", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ is not a Pantheon-registered derived gap in this investigation; copy the exact GAP-AUTO-* id from retained state and do not invent, shorten, alter or recompute it.",gapID]);
        /* Rev6 V9 (AQ-06-UNISSUED; Charter A1 "unknown or unissued id"): a GAP-* id that names no retained gap must be one Pantheon
         * issued in this investigation.  Every GAP-* the orchestrator mints (a new gap with no id, a host-minted successor) is
         * claimed durably in the investigation's identity namespace before it is used, so the claim is the issue record and
         * host-minted ids are never refused; an invented id (or one from another investigation) was accepted as a new gap.  Omit
         * the id for a new gap: Pantheon mints it. */
        if (!derived && priorGap==nil && PCEONonEmptyString(gapID)) {
            int gapIssued=PCIdentityIssuedAtRoot(@"GAP",_investigationPath,gapID);
            if (gapIssued<0)
                return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"GAP_IDENTITY_NAMESPACE_READABLE", PCEOFacts(@"BREADTH_GAP_IDENTITY", @"gap_id", gapID), @"The investigation's GAP-* identity namespace could not be read, so whether this id was issued cannot be established.");
            if (gapIssued==0)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ is not a GAP-* id Pantheon issued in this investigation. For a new gap omit id (Pantheon mints it); for a retained gap use its exact id.",gapID]);
        }
        NSString *question = (derived?[derivedOrigin objectForKey:@"question"]:PCEORetainedValueOrSubmittedValue(item,priorGap,@"question"));
        NSString *environment = (derived?@"":PCEORetainedValueOrSubmittedValue(item,priorGap,@"environment"));
        NSString *status = [[PCEORetainedValueOrSubmittedValue(item,priorGap,@"status") description] uppercaseString];

        /* A revision may change the model's claim class; omitted values retain the prior class. */
        id classValue=[item objectForKey:@"claim_class"];
        NSString *submittedClaimClass=([classValue isKindOfClass:[NSString class]] ? [classValue uppercaseString] : @"");
        NSString *priorClaimClass=([[priorGap objectForKey:@"claim_class"] isKindOfClass:[NSString class]] ? [[priorGap objectForKey:@"claim_class"] uppercaseString] : @"");
        BOOL submittedClaimClassValid=(PCECGapClaimClassValid([submittedClaimClass UTF8String]) ? YES : NO);
        BOOL priorClaimClassValid=(PCECGapClaimClassValid([priorClaimClass UTF8String]) ? YES : NO);
        NSString *gapClaimClass=nil;
        if (priorGap!=nil && !priorClaimClassValid)
            return PCEOHostFault(@"EPISTEMIC_HOST_OPERATION_FAILED", @"EVIDENCE_GAP_HAS_FROZEN_HOLDS", PCEOFacts(@"BREADTH_GAP_CLAIM_CLASS", @"gap_id", gapID), @"A retained evidence gap has no valid claim_class; it cannot be continued.");
        if (classValue!=nil && !submittedClaimClassValid)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"claim_class must be GENERAL or BOUNDED_NEGATIVE when supplied.");
        if (classValue!=nil) gapClaimClass=submittedClaimClass;
        else if (priorClaimClassValid) gapClaimClass=priorClaimClass;
        else if (derived) gapClaimClass=@"GENERAL";
        else
            return PCEOModelRefusal(@"NEW_GAP_CLAIM_CLASS_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A new ordinary evidence gap must declare claim_class GENERAL or BOUNDED_NEGATIVE.");
        id submittedObjectiveValue=[item objectForKey:@"acquisition_objective"];
        if (submittedObjectiveValue!=nil && ![submittedObjectiveValue isKindOfClass:[NSString class]])
            return PCEOModelRefusal(@"EVIDENCE_GAP_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"acquisition_objective must be a string when supplied.");
        NSString *objective = (derived?[derivedOrigin objectForKey:@"resolutionObjective"]:PCEORetainedValueOrSubmittedValue(item,priorGap,@"acquisition_objective"));
        if (objective==nil) objective=@"";
        NSString *rationale = PCEORetainedValueOrSubmittedValue(item,priorGap,@"rationale");
        if (derived && rationale==nil) rationale=[derivedOrigin objectForKey:@"rationale"];
        BOOL materialValid=YES, locallyResolvableValid=YES;
        BOOL material = PCEORetainedBoolOrSubmittedBool(item,priorGap,@"material",&materialValid);
        BOOL locallyResolvable = PCEORetainedBoolOrSubmittedBool(item,priorGap,@"locally_resolvable",&locallyResolvableValid);
        if (!materialValid || !locallyResolvableValid)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Evidence-gap structural authority is malformed; material and locally_resolvable must be boolean NSNumber values.");
        /* Historical origins provide defaults on first explicit tracking, not
         * permanent authorship of the current materiality or locality. */
        if (derived && priorGap==nil) {
            if ([item objectForKey:@"material"]==nil) material=YES;
            if ([item objectForKey:@"locally_resolvable"]==nil) locallyResolvable=YES;
        }

        NSArray *priorGapDimensionIDs=PCEONormalisedStringArray((priorGap!=nil ? [priorGap objectForKey:@"framework_dimension_ids"] : nil));
        NSArray *submittedGapDimensionIDs=([item objectForKey:@"framework_dimension_ids"]!=nil
            ? PCEONormalisedStringArray([item objectForKey:@"framework_dimension_ids"]) : [NSArray array]);
        NSArray *priorGapHypothesisIDs=PCEONormalisedStringArray((priorGap!=nil ? [priorGap objectForKey:@"hypothesis_ids"] : nil));
        NSArray *submittedGapHypothesisIDs=([item objectForKey:@"hypothesis_ids"]!=nil
            ? PCEONormalisedStringArray([item objectForKey:@"hypothesis_ids"]) : [NSArray array]);
        if (priorGapDimensionIDs==nil || submittedGapDimensionIDs==nil || priorGapHypothesisIDs==nil || submittedGapHypothesisIDs==nil)
            return PCEOModelRefusal(@"EVIDENCE_GAP_SCOPE_BINDING_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"framework_dimension_ids and hypothesis_ids must be arrays of exact Pantheon identifiers.");
        /* These are current scientific associations. Omission carries the
         * prior set; an explicit array replaces it, including an empty set.
         * The prior committed breadth preserves the earlier associations. */
        NSArray *gapFrameworkDimensionIDs=([item objectForKey:@"framework_dimension_ids"]!=nil ? submittedGapDimensionIDs : priorGapDimensionIDs);
        NSArray *gapHypothesisIDs=([item objectForKey:@"hypothesis_ids"]!=nil ? submittedGapHypothesisIDs : priorGapHypothesisIDs);
        /* A3 R3 (G3): dimension bindings are optional information (was the retired "evidence gap dimension binding required" refusal for a new material gap) */
        /* As with source coverage, retained prior-generation DIM-* bindings
         * remain immutable provenance. Submitted bindings must resolve in
         * some retained framework generation, not only the current one. */
        NSEnumerator *gapDimensionEnumerator=[submittedGapDimensionIDs objectEnumerator]; NSString *gapDimensionIdentifier=nil;
        while ((gapDimensionIdentifier=[gapDimensionEnumerator nextObject])!=nil)
            if (![retainedFrameworkDimensionIDs containsObject:gapDimensionIdentifier]) {
                return PCEOModelRefusal(@"EVIDENCE_GAP_DIMENSION_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ is not a dimension of any retained framework.",gapDimensionIdentifier]);
            }
        if (![self hypothesisIdentifiersExist:gapHypothesisIDs])
            return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EVIDENCE_GAP_HYPOTHESIS_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"hypothesis_ids must contain only exact retained HYP-* identifiers."));

        NSString *disposition=[[PCEORetainedValueOrSubmittedValue(item,priorGap,@"disposition") description] uppercaseString];
        if (!PCEONonEmptyString(disposition)) disposition=@"";
        NSString *linkedSuccessor=([[PCEORetainedValueOrSubmittedValue(item,priorGap,@"linked_successor_gap_id") description] length]>0U
            ? [PCEORetainedValueOrSubmittedValue(item,priorGap,@"linked_successor_gap_id") description] : @"");
        NSString *originGapID=([[PCEORetainedValueOrSubmittedValue(item,priorGap,@"origin_gap_id") description] length]>0U
            ? [PCEORetainedValueOrSubmittedValue(item,priorGap,@"origin_gap_id") description] : @"");
        NSString *relatedParentGapID=([[PCEORetainedValueOrSubmittedValue(item,priorGap,@"related_parent_gap_id") description] length]>0U
            ? [PCEORetainedValueOrSubmittedValue(item,priorGap,@"related_parent_gap_id") description] : @"");
        /* DESIGN-02 Option A (ChatGPT 27 Oct): the gap-level capability substate is retired.  binary_lab_request_capability
         * remains the canonical engineering record; a gap no longer carries a REQUIRES_PRODUCT_CAPABILITY authority state.
         * The model-facing fields, their instructions and the auto-retirement authority are removed below.  Historical
         * records that still carry these fields load unchanged (record reads are not re-validated against the input schema)
         * and keep all scientific substance, including the CAPABILITY_REQUEST EVD in append-only evidence_refs. */
        NSDictionary *resolutionBasis=([[item objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]]
            ? [item objectForKey:@"resolution_basis"] : nil);
        if ([item objectForKey:@"resolution_basis"] != nil && resolutionBasis == nil)
            return PCEOModelRefusal(@"DIRECT_EXTERNAL_GAP_RESOLUTION_BASIS_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis must be an object when supplied.");
        NSString *originType=(derived?@"DERIVED_ANALYSIS_AVENUE":@"");
        NSString *originTool=(derived?[derivedOrigin objectForKey:@"originTool"]:@"");
        NSString *originResultFingerprint=(derived?[derivedOrigin objectForKey:@"originResultFingerprint"]:@"");
        NSString *originEvidenceRef=(derived?[derivedOrigin objectForKey:@"originEvidenceRef"]:@"");
        NSString *avenueCode=(derived?[derivedOrigin objectForKey:@"avenueCode"]:@"");
        NSArray *suggestedTools=(derived?PCEONormalisedStringArray([derivedOrigin objectForKey:@"suggestedTools"]):[NSArray array]);
        if (suggestedTools==nil) return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"MATERIAL_GAP_SUGGESTED_TOOL_METADATA_COMPUTABLE", PCEOFacts(@"BREADTH_DERIVED_GAP_TOOLS", @"gap_id", gapID), @"Derived material-gap suggested tool metadata is malformed.");

        BOOL priorMaterialValid=YES, priorLocallyResolvableValid=YES;
        BOOL priorMaterial=(priorGap!=nil ? PCEOValidatedBoolValue([priorGap objectForKey:@"material"],NO,&priorMaterialValid) : NO);
        BOOL priorLocallyResolvable=(priorGap!=nil ? PCEOValidatedBoolValue([priorGap objectForKey:@"locally_resolvable"],NO,&priorLocallyResolvableValid) : NO);
        if (!priorMaterialValid || !priorLocallyResolvableValid)
            return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"EVIDENCE_GAP_STRUCTURAL_AUTHORITY_MALFORMED_DURABLE", PCEOFacts(@"BREADTH_GAP_STRUCTURE", @"gap_id", gapID), @"Retained evidence-gap structural authority is malformed; material and locally_resolvable must be boolean NSNumber values.");
        NSString *priorStatus=(priorGap!=nil ? [[priorGap objectForKey:@"status"] uppercaseString] : @"");
        NSString *priorDisposition=(priorGap!=nil && [[priorGap objectForKey:@"disposition"] isKindOfClass:[NSString class]]
            ? [[priorGap objectForKey:@"disposition"] uppercaseString] : @"");
        NSString *priorLinkedSuccessor=(priorGap!=nil && [[priorGap objectForKey:@"linked_successor_gap_id"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"linked_successor_gap_id"] : @"");
        NSString *priorOriginGapID=(priorGap!=nil && [[priorGap objectForKey:@"origin_gap_id"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"origin_gap_id"] : @"");
        NSString *priorRelatedParentGapID=(priorGap!=nil && [[priorGap objectForKey:@"related_parent_gap_id"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"related_parent_gap_id"] : @"");
        NSDictionary *priorResolutionBasis=(priorGap!=nil && [[priorGap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]]
            ? [priorGap objectForKey:@"resolution_basis"] : nil);
        id priorBasisGap=[priorResolutionBasis objectForKey:@"gap_id"];
        if (([priorGap objectForKey:@"resolution_basis"]!=nil && priorResolutionBasis==nil) ||
            (priorResolutionBasis!=nil && PCEONormalisedStringArray([priorResolutionBasis objectForKey:@"evidence_refs"])==nil) ||
            (priorBasisGap!=nil && (![priorBasisGap isKindOfClass:[NSString class]] || ![gapID isEqual:priorBasisGap])))
            return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"GAP_RESOLUTION_BASIS_MALFORMED_VALID",
                PCEOFacts(@"BREADTH_RESOLUTION_BASIS", @"gap_id", gapID), @"The retained gap resolution basis is malformed and cannot be treated as absent.");
        /* The prior gap carries a canonical resolution record (RESOLVED with its
           typed resolution_basis).  Structural carry-forward branch selection
           uses it; CURRENT authority is gapResolutionAuthorityCurrent:
           (withdrawn handling below). */
        BOOL priorResolutionAuthorityGeneration=PCEpistemicGapHasResolutionRecord(priorGap);
        /* A retained terminal-looking record may predate the typed basis.
         * Preserve its unknown authority; an explicit new basis is still
         * qualified normally, and no basis is invented on carry-forward. */
        BOOL priorResolutionBasisMissing=(priorGap!=nil &&
            [priorStatus isEqualToString:@"RESOLVED"] && [priorGap objectForKey:@"resolution_basis"]==nil);
        /* WITHDRAWN_RESOLUTION_REQUALIFICATION.
         * A RESOLVED gap admitted under current unified authority whose basis
         * later lost current authority (shared GAP resolution rule) is not
         * terminal any more.  Two explicit transitions are admitted:
         *   A. requalification: status RESOLVED (or omitted) with a submitted
         *      resolution_basis re-enters the unified gate under the gap's
         *      existing route/lineage structure;
         *   B. reopen: status OPEN, only for lineage-free local gaps.
         *   C. re-acquisition:
         *      status EXTERNAL_REQUIRED without resolution_basis, only for a
         *      material NON-local gap (external successor, direct external gap,
         *      related external sibling).  Its honest recovery is new external
         *      evidence, so it returns to pending external acquisition with its
         *      environment and lineage unchanged.
         * A delta that carries neither a basis nor one of these statuses
         * carries the withdrawn state unchanged (closure keeps reporting
         * RESOLUTION_AUTHORITY_WITHDRAWN); any other explicit status is refused
         * rather than silently ignored.  The withdrawn basis stays append-only
         * provenance in withdrawn_resolution_bases. */
        BOOL priorResolutionWithdrawn=(priorGap!=nil && priorMaterial && [self gapResolutionAuthorityWithdrawn:priorGap]);
        NSDictionary *submittedResolutionBasis=resolutionBasis;
        NSString *submittedGapStatus=([[item objectForKey:@"status"] isKindOfClass:[NSString class]] ? [[item objectForKey:@"status"] uppercaseString] : @"");
        /* Demotion changes materiality, not the authored resolution record.
         * Carry it through an omitted basis; promotion still passes the
         * material-resolution qualification below. */
        if (priorGap!=nil && !priorMaterial && [priorStatus isEqualToString:@"RESOLVED"] &&
            [status isEqualToString:@"RESOLVED"] && submittedResolutionBasis==nil && priorResolutionBasis!=nil)
            resolutionBasis=priorResolutionBasis;
        BOOL withdrawnRequalificationRequested=(priorResolutionWithdrawn && submittedResolutionBasis!=nil &&
            ([submittedGapStatus length]==0U || [submittedGapStatus isEqualToString:@"RESOLVED"]));
        /* A3 R3 (G2): the locality-dependent state machine after a withdrawal is gone.  the model may give a withdrawn gap any valid
         * status: RESOLVED with a basis requalifies it (the basis is validated A1/A2 below); OPEN reopens it; EXTERNAL_REQUIRED
         * returns it to acquisition; any other valid status is applied as given.  The withdrawn basis stays append-only in
         * withdrawn_resolution_bases.  (Was the retired "withdrawn resolution transition invalid" refusal.) */
        BOOL withdrawnReopenRequested=(priorResolutionWithdrawn && submittedResolutionBasis==nil && [submittedGapStatus isEqualToString:@"OPEN"]);
        BOOL withdrawnReacquisitionRequested=(priorResolutionWithdrawn && submittedResolutionBasis==nil &&
            [submittedGapStatus isEqualToString:@"EXTERNAL_REQUIRED"]);
        BOOL withdrawnStatusChangeRequested=(priorResolutionWithdrawn && [submittedGapStatus length]>0U &&
            ![submittedGapStatus isEqualToString:@"RESOLVED"] && !withdrawnReopenRequested && !withdrawnReacquisitionRequested);
        /* SO-02 / C9 (Charter: the model owns local exhaustion; the revised judgement is retained and disclosed).  An explicit OPEN on a gap
         * whose resolution is still current is the model's reopening, honoured as a new breadth revision (the prior revision keeps the
         * resolution, append-only) and stated on the record in reopened_resolutions.  It was overridden to RESOLVED by the canonical
         * carry-forward blocks below. Related gaps retain their lineage when reopened. */
        BOOL reopenResolvedRequested=(priorGap!=nil && !priorResolutionWithdrawn &&
            submittedResolutionBasis==nil && [submittedGapStatus isEqualToString:@"OPEN"] && [priorStatus isEqualToString:@"RESOLVED"]);
        BOOL abandonResolvedRequested=(priorGap!=nil && !priorResolutionWithdrawn && submittedResolutionBasis==nil &&
            [submittedGapStatus isEqualToString:@"ABANDONED"] && [priorStatus isEqualToString:@"RESOLVED"]);
        BOOL pendingResolvedRequested=(priorGap!=nil && !priorResolutionWithdrawn && submittedResolutionBasis==nil &&
            ([submittedGapStatus isEqualToString:@"EXTERNAL_REQUIRED"] || [submittedGapStatus isEqualToString:@"ACQUISITION_PLANNED"]) && [priorStatus isEqualToString:@"RESOLVED"]);
        if (withdrawnStatusChangeRequested && submittedResolutionBasis!=nil)   /* A1: contradictory arguments, not a sequencing rule */
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis is given with a status other than RESOLVED; give status RESOLVED with the basis, or omit the basis.");
        if (priorMaterial && PCEpistemicGapHasNoncanonicalTerminalRecord(priorGap) && !priorResolutionBasisMissing)
            return PCEOHostFault(@"GAP_RESOLUTION_RECORD_NONCANONICAL", @"GAP_RESOLUTION_RECORD_NONCANONICAL_HOLDS", PCEOFacts(@"BREADTH_GAP_RESOLUTION_RECORD", nil, nil), @"a retained material gap carries a terminal status without its typed resolution record; the investigation record is not canonical and is not continuable.");
        BOOL priorAcquisitionExhausted=([priorDisposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"]);
        BOOL priorRelatedSibling=(priorGap!=nil && PCEONonEmptyString(priorRelatedParentGapID));
        NSString *priorRelatedQuestion=(priorRelatedSibling && [[priorGap objectForKey:@"question"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"question"] : @"");
        NSString *priorRelatedEnvironment=(priorRelatedSibling && [[priorGap objectForKey:@"environment"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"environment"] : @"");
        NSString *priorRelatedObjective=(priorRelatedSibling && [[priorGap objectForKey:@"acquisition_objective"] isKindOfClass:[NSString class]]
            ? [priorGap objectForKey:@"acquisition_objective"] : @"");

        NSMutableDictionary *retainedIdentityNotes=[NSMutableDictionary dictionary];
        /* RETAINED_GAP_SCIENTIFIC_IDENTITY_IMMUTABLE
         * A retained GAP-* id names one scientific question/scope. Retained
         * breadth may evolve status, evidence and qualified disposition, but
         * cannot silently rebind the same identity to a new question,
         * environment or acquisition objective. A materially different scope
         * is represented by a new GAP-* identity. */
        if (priorGap!=nil) {
            NSString *priorQuestion=([priorGap objectForKey:@"question"]!=nil ? [priorGap objectForKey:@"question"] : @"");
            NSString *priorEnvironment=([priorGap objectForKey:@"environment"]!=nil ? [priorGap objectForKey:@"environment"] : @"");
            NSString *priorObjective=([priorGap objectForKey:@"acquisition_objective"]!=nil ? [priorGap objectForKey:@"acquisition_objective"] : @"");
            id submittedQuestion=[item objectForKey:@"question"];
            id submittedEnvironment=[item objectForKey:@"environment"];
            id submittedObjective=[item objectForKey:@"acquisition_objective"];
            /* A3 R3 (bookkeeping): the GAP-* id wins.  The host already holds the retained question, environment and objective, so
             * re-typed prose that differs (by a word or by case) is not refused: the retained text is kept unchanged (identity is
             * still immutable) and the submitted text is noted on the revision (was RETAINED_GAP_QUESTION_ / _ENVIRONMENT_ /
             * _ACQUISITION_OBJECTIVE_MUTATION_NOT_PERMITTED).  New scope is a new GAP-*, as before. */
            if (submittedQuestion!=nil && ![[submittedQuestion description] isEqualToString:[priorQuestion description]])
                [retainedIdentityNotes setObject:[submittedQuestion description] forKey:@"submitted_question_note"];
            if (submittedEnvironment!=nil && ![[submittedEnvironment description] isEqualToString:[priorEnvironment description]])
                [retainedIdentityNotes setObject:[submittedEnvironment description] forKey:@"submitted_environment_note"];
            if (PCEONonEmptyString(priorObjective) && submittedObjective!=nil && ![[submittedObjective description] isEqualToString:[priorObjective description]])
                [retainedIdentityNotes setObject:[submittedObjective description] forKey:@"submitted_acquisition_objective_note"];
            question=priorQuestion;
            environment=priorEnvironment;
            objective=(!PCEONonEmptyString(priorObjective) && PCEONonEmptyString(submittedObjective) ? submittedObjective : priorObjective);
        }

        /* RETAINED_MATERIAL_GAP_STRUCTURE_CANONICAL
         * Once a gap is retained as material, materiality/locality are
         * machine-owned structural state. Redundant serializer values cannot
         * change them; route-specific transitions below operate within that
         * retained structure or create a distinct successor identity. */
        /* SO-02 / C14: an explicit locally_resolvable on an existing ordinary material gap is the model's call and persists (it was
         * restored to the prior value, discarding the submission). Materiality is considered by the demotion block below, and the route-specific canonical blocks below
         * (related sibling, acquisition exhaustion, terminal carry-forward) still apply to the states they describe. */
        BOOL explicitLocallyResolvable=[[item objectForKey:@"locally_resolvable"] isKindOfClass:[NSNumber class]];
        if (priorMaterial) {
            material=YES;
            if (!explicitLocallyResolvable) locallyResolvable=priorLocallyResolvable;
        }

        /* RETAINED_EXTERNAL_SIBLING_CANONICAL_CARRY_FORWARD
           Once a mixed external sibling has been admitted, Pantheon owns its
           immutable lineage and target-observation identity.  The model still
           names the retained GAP-* and authors any new scientific disposition,
           but it need not losslessly re-serialize these already-authoritative
           strings on every successor authoritative breadth state. */
        if (priorRelatedSibling) {
            /* RESOLVED_RELATED_EXTERNAL_SIBLING_CANONICAL_CARRY_FORWARD
             * A sibling that has already crossed the evidence-qualified
             * RESOLVED boundary is terminal scientific state.  Later breadth
             * snapshots carry that status mechanically rather than reopening
             * it or asking the model to prove evidence novelty again. */
            if ([priorStatus isEqualToString:@"RESOLVED"] && priorResolutionAuthorityGeneration) {
                status=@"RESOLVED";
                resolutionBasis=priorResolutionBasis;
            }
            /* The related identity is retained below; materiality and locality
             * remain authored judgments, carried when omitted. */
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]]
                ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
            /* RETAINED_PENDING_SIBLING_REDUNDANT_SERIALIZATION_CANONICALIZED
               Pending carry-forward is idempotent: stale/redundant model copies
               of immutable metadata cannot mutate authority and do not make the
               whole breadth transaction fail.  At a scientific resolution
               boundary the model/Pantheon shared binding remains fail-closed. */
            relatedParentGapID=priorRelatedParentGapID;
            if (PCEONonEmptyString(priorRelatedQuestion)) question=priorRelatedQuestion;
            if (PCEONonEmptyString(priorRelatedEnvironment)) environment=priorRelatedEnvironment;
            if (PCEONonEmptyString(priorRelatedObjective)) objective=priorRelatedObjective;
        }

        /* ACQUISITION_EXHAUSTION_TRANSITION_STRUCTURAL_STATE_CANONICALIZED
         * The first acquisition-exhaustion disposition is
         * applied to an already-retained material non-local gap.  Pantheon
         * carries omitted prior values into the transition. Explicit current
         * materiality, locality and status remain authored judgments. */
        BOOL acquisitionExhaustionTransitionRequested=(!derived && priorGap!=nil && priorMaterial &&
            !priorLocallyResolvable && ([priorStatus isEqualToString:@"EXTERNAL_REQUIRED"] ||
            [priorStatus isEqualToString:@"ACQUISITION_PLANNED"]) &&
            [disposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"]);
        if (acquisitionExhaustionTransitionRequested && ![status isEqualToString:@"RESOLVED"]) {
            if ([item objectForKey:@"status"]==nil) status=priorStatus;
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
            originGapID=priorOriginGapID;
            relatedParentGapID=priorRelatedParentGapID;
            if ([[priorGap objectForKey:@"question"] isKindOfClass:[NSString class]])
                question=[priorGap objectForKey:@"question"];
            if ([[priorGap objectForKey:@"environment"] isKindOfClass:[NSString class]])
                environment=[priorGap objectForKey:@"environment"];
            if (PCEONonEmptyString([priorGap objectForKey:@"acquisition_objective"]))
                objective=[priorGap objectForKey:@"acquisition_objective"];
        }

        /* ACQUISITION_EXHAUSTION_CANONICAL_CARRY_FORWARD
         * Carry omitted current judgments and authentic identity. A bound
         * exhaustion witness remains in the earlier committed revision when
         * the author explicitly changes the disposition. RESOLVED still
         * passes the ordinary scientific resolution gates. */
        if (priorAcquisitionExhausted && ![status isEqualToString:@"RESOLVED"]) {
            if ([item objectForKey:@"status"]==nil) status=priorStatus;
            /* An open derived gap cannot carry a terminal disposition.  When
             * reopening it without a new disposition, retain the old label in
             * its immutable earlier revision, not on the open generation. */
            if (derived && [status isEqualToString:@"OPEN"] && [item objectForKey:@"disposition"]==nil)
                disposition=@"";
            else if ([item objectForKey:@"disposition"]==nil)
                disposition=@"ACQUISITION_CAPABILITY_EXHAUSTED";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
            originGapID=priorOriginGapID;
            relatedParentGapID=priorRelatedParentGapID;
            if ([[priorGap objectForKey:@"question"] isKindOfClass:[NSString class]])
                question=[priorGap objectForKey:@"question"];
            if ([[priorGap objectForKey:@"environment"] isKindOfClass:[NSString class]])
                environment=[priorGap objectForKey:@"environment"];
            if (PCEONonEmptyString([priorGap objectForKey:@"acquisition_objective"]))
                objective=[priorGap objectForKey:@"acquisition_objective"];
        }
        /* ACQUISITION_EXHAUSTION_RESOLUTION_HANDOFF_CANONICALIZED
         * ACQUISITION_CAPABILITY_EXHAUSTED is acquisition-only authority, not
         * a scientific terminal disposition. Other explicit
         * dispositions remain untouched and therefore fail closed normally. */
        if (priorAcquisitionExhausted && [status isEqualToString:@"RESOLVED"] &&
            [disposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"])
            disposition=@"";

        BOOL priorUnresolvedMaterialLocal=(priorMaterial && priorLocallyResolvable &&
            ![priorStatus isEqualToString:@"RESOLVED"]);
        BOOL priorOrdinaryExternalSource=(!derived && priorMaterial && priorLocallyResolvable &&
            [priorStatus isEqualToString:@"RESOLVED"] && [priorDisposition isEqualToString:@"EXTERNAL_INPUT_REQUIRED"] &&
            PCEONonEmptyString(priorLinkedSuccessor));
        BOOL priorExternalSuccessor=(priorMaterial && !priorLocallyResolvable &&
            ([priorStatus isEqualToString:@"EXTERNAL_REQUIRED"] || [priorStatus isEqualToString:@"ACQUISITION_PLANNED"]) &&
            PCEONonEmptyString(priorOriginGapID));
        BOOL priorResolvedExternalSuccessor=(priorMaterial && !priorLocallyResolvable && priorResolutionAuthorityGeneration &&
            [priorStatus isEqualToString:@"RESOLVED"] && PCEONonEmptyString(priorOriginGapID));
        BOOL priorResolvedDirectExternalGap=(!derived && priorMaterial && !priorLocallyResolvable &&
            [priorStatus isEqualToString:@"RESOLVED"] && !PCEONonEmptyString(priorOriginGapID) &&
            !PCEONonEmptyString(priorRelatedParentGapID) && priorResolutionBasis!=nil);
        BOOL priorResolvedDerivedGap=(derived && priorGap!=nil && priorResolutionAuthorityGeneration && [priorStatus isEqualToString:@"RESOLVED"]);
        BOOL priorResolvedOrdinaryLocalGap=(!derived && priorMaterial && priorLocallyResolvable &&
            [priorStatus isEqualToString:@"RESOLVED"] && !PCEONonEmptyString(priorDisposition) &&
            !PCEONonEmptyString(priorLinkedSuccessor) && !PCEONonEmptyString(priorOriginGapID) &&
            !PCEONonEmptyString(priorRelatedParentGapID));

        /* RESOLVED_ORDINARY_LOCAL_GAP_CANONICAL_CARRY_FORWARD
         * An ordinary local GAP-* already admitted as RESOLVED has no implicit
         * reopen transition in the breadth protocol.  Preserve its terminal
         * status and structural state; genuinely new work must use a new gap. */
        if (priorResolvedOrdinaryLocalGap) {
            status=@"RESOLVED";
            resolutionBasis=priorResolutionBasis;
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : YES);
        }

        /* RESOLVED_DERIVED_GAP_CANONICAL_CARRY_FORWARD
         * Once a GAP-AUTO avenue has passed the evidence-backed resolution
         * validator, its terminal status/disposition/link are durable Pantheon
         * state.  A later breadth state cannot reopen that exact avenue. */
        if (priorResolvedDerivedGap) {
            status=@"RESOLVED";
            resolutionBasis=priorResolutionBasis;
            disposition=priorDisposition;
            linkedSuccessor=priorLinkedSuccessor;
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
            originGapID=@"";
        }

        /* RETAINED_ORDINARY_EXTERNAL_SOURCE_CANONICAL_CARRY_FORWARD
         * A local source already accepted as RESOLVED / EXTERNAL_INPUT_REQUIRED
         * is terminal authority.  Its structural state and successor link are
         * carried by Pantheon; later scientific work belongs on the successor. */
        if (priorOrdinaryExternalSource) {
            status=@"RESOLVED";
            disposition=@"EXTERNAL_INPUT_REQUIRED";
            linkedSuccessor=priorLinkedSuccessor;
            material=YES;
            locallyResolvable=YES;
            originGapID=@"";
        }
        /* RESOLVED_EXTERNAL_SUCCESSOR_CANONICAL_CARRY_FORWARD
         * An evidence-resolved external successor is likewise terminal.
         * Preserve its structural state and lineage mechanically instead of
         * requiring another exact model serialization on every breadth pass. */
        if (priorResolvedExternalSuccessor) {
            status=@"RESOLVED";
            resolutionBasis=priorResolutionBasis;
            material=YES;
            locallyResolvable=NO;
            originGapID=priorOriginGapID;
        }
        /* RESOLVED_DIRECT_EXTERNAL_GAP_CANONICAL_CARRY_FORWARD
         * Repair B qualifies the first direct-external RESOLVED transition.
         * Once accepted, the typed basis, structural state and prior evidence
         * are durable authority; later breadth delta reconciliations must not re-enter the
         * first-resolution novelty gate merely because they retain this gap. */
        if (priorResolvedDirectExternalGap) {
            status=@"RESOLVED";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : NO);
            originGapID=@"";
            relatedParentGapID=@"";
            resolutionBasis=priorResolutionBasis;
        }

        if (withdrawnRequalificationRequested) {
            resolutionBasis=submittedResolutionBasis;
            status=@"RESOLVED";
            if (priorResolvedDerivedGap)
                disposition=[[[submittedResolutionBasis objectForKey:@"disposition"] description] uppercaseString];
        } else if (withdrawnReopenRequested) {
            status=@"OPEN";
            resolutionBasis=nil;
            disposition=@"";
            linkedSuccessor=@"";
            material=YES;
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
        } else if (reopenResolvedRequested) {   /* SO-02 / C9: same structural result as the withdrawn reopen; an explicit locality is honoured (C14) */
            status=@"OPEN";
            resolutionBasis=nil;
            disposition=@"";
            linkedSuccessor=@"";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
        } else if (abandonResolvedRequested || pendingResolvedRequested) {
            status=submittedGapStatus;
            resolutionBasis=nil;
            disposition=@"";
            linkedSuccessor=@"";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
        } else if (withdrawnReacquisitionRequested) {
            /* Environment and lineage are retained; materiality and locality
               remain the submitted judgments or their prior values. */
            status=@"EXTERNAL_REQUIRED";
            resolutionBasis=nil;
            disposition=@"";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
        } else if (withdrawnStatusChangeRequested) {
            status=submittedGapStatus;   /* validated against the status vocabulary below */
            resolutionBasis=nil;
            disposition=@"";
            material=([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]] ? [[item objectForKey:@"material"] boolValue] : priorMaterial);
            locallyResolvable=(explicitLocallyResolvable ? [[item objectForKey:@"locally_resolvable"] boolValue] : priorLocallyResolvable);
        }

        /* ORDINARY_LOCAL_RESOLUTION_STRUCTURAL_STATE_CANONICALIZED
         * ORDINARY_EXTERNALIZATION_STRUCTURAL_STATE_CANONICALIZED
         * For an already-retained material local gap, a RESOLVED transition
         * does not gain scientific authority by retyping material/locality. */
        /* Component audit C08-03 (S4, owner-approved 15 Dec): the canonical values route this transition (the unified resolution gate
         * below still runs for it), but the record keeps the material/locally_resolvable judgement the model supplied; an omitted
         * value keeps the canonical default.  Applied where the gap record is built. */
        BOOL resolvedLocalCanonicalised=(priorUnresolvedMaterialLocal && !derived && [status isEqualToString:@"RESOLVED"]);
        if (resolvedLocalCanonicalised) {
            material=YES;
            locallyResolvable=YES;
        }
        BOOL ordinaryExternalTransitionRequested=(!derived && [status isEqualToString:@"RESOLVED"] &&
            [disposition isEqualToString:@"EXTERNAL_INPUT_REQUIRED"]);
        /* — a directly retained external GAP-* has no 
           origin lineage and no related-parent coexistence lineage. It
           still needs evidence progression before it may become RESOLVED. */
        BOOL priorDirectExternalGap=(priorMaterial && !priorLocallyResolvable &&
            ([priorStatus isEqualToString:@"EXTERNAL_REQUIRED"] || [priorStatus isEqualToString:@"ACQUISITION_PLANNED"]) &&
            !PCEONonEmptyString(priorOriginGapID) && !PCEONonEmptyString(priorRelatedParentGapID));
        /* EXTERNAL_SUCCESSOR_RESOLUTION_STRUCTURAL_STATE_CANONICALIZED
         * The source lineage and local/non-local structure of a retained
         * successor are already authoritative. Omission is harmless; an
         * explicit conflicting lineage remains fail-closed. */
        if (priorExternalSuccessor && [status isEqualToString:@"RESOLVED"]) {
            originGapID=priorOriginGapID;
            material=YES;
            locallyResolvable=NO;
        }
        /* DIRECT_EXTERNAL_RESOLUTION_STRUCTURAL_STATE_CANONICALIZED
         * A retained direct external gap is already material and non-local;
         * Repair B remains responsible for the scientific resolution basis. */
        if (priorDirectExternalGap && [status isEqualToString:@"RESOLVED"]) {
            material=YES;
            locallyResolvable=NO;
        }
        BOOL directExternalResolutionRequested=(!derived && [status isEqualToString:@"RESOLVED"] && !locallyResolvable &&
            !PCEONonEmptyString(originGapID) && !PCEONonEmptyString(relatedParentGapID) &&
            !PCEONonEmptyString(disposition) && !PCEONonEmptyString(linkedSuccessor));
        BOOL externalSuccessorResolutionRequested=(PCEONonEmptyString(originGapID) && [status isEqualToString:@"RESOLVED"]);
        if ((ordinaryExternalTransitionRequested || externalSuccessorResolutionRequested || directExternalResolutionRequested) && priorGap!=nil) {
            NSString *priorQuestion=[priorGap objectForKey:@"question"];
            NSString *priorObjective=[priorGap objectForKey:@"acquisition_objective"];
            if (PCEONonEmptyString(priorQuestion)) question=priorQuestion;
            if (PCEONonEmptyString(priorObjective)) objective=priorObjective;
            if ((externalSuccessorResolutionRequested || directExternalResolutionRequested) && PCEONonEmptyString([priorGap objectForKey:@"environment"]))
                environment=[priorGap objectForKey:@"environment"];
        }
        /* G5C14b R-C5: DERIVED_MATERIAL_GAP_INITIAL_RESOLUTION_NOT_PERMITTED is removed.  A Pantheon-registered derived gap
         * may be resolved on first appearance, through the same unified resolution path below as any gap (qualifyUnifiedResolutionBasis:
         * a supplied basis is checked A1/A2; RESOLVED without one is recorded as uncited, A3 R3 G2).  Rev6 V9 (W3G2-05): this
         * comment named PCEFirstResolutionAdmissible and DERIVED_MATERIAL_GAP_AUTHORITY_INVALID, neither of which this path has
         * used since A3 R3; the never-called predicate is deleted. */
        /* RETAINED_BREADTH_GAP_EVIDENCE_APPEND_ONLY
         * evidence_refs on retained GAP-* are a delta. Prior evidence cannot
         * disappear merely because the model omits or incompletely serializes
         * the array in a later reconciliation. */
        NSArray *submittedRefs=([item objectForKey:@"evidence_refs"]!=nil
            ? PCEONormalisedStringArray([item objectForKey:@"evidence_refs"]) : [NSArray array]);
        NSArray *rawRefs=nil;
        if (priorGap!=nil) {
            NSArray *priorRefs=PCEONormalisedStringArray([priorGap objectForKey:@"evidence_refs"]);
            if (submittedRefs==nil)   /* Rev5 closure (Haiku W1-21-010): the model's input, not a host fault */
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap %@ evidence_refs must be an array of retained evidence identifiers.",(PCEONonEmptyString(gapID)?gapID:@"NEW")]);
            if (priorRefs==nil)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"EVIDENCE_GAP_EVIDENCE_REFS_ARE_DURABLE", PCEOFactsWithField(PCEOFacts(@"BREADTH_GAP_EVIDENCE_REFS", @"gap_id", gapID), @"evidence_refs"), @"Retained evidence-gap evidence_refs are malformed.");
            rawRefs=PCEOUnionStringArrays(priorRefs,submittedRefs);
        } else {
            /* A3 R3 (bookkeeping): omitted evidence_refs on a new gap default to [] (was refused); malformed refs stay A1 below */
            if ([item objectForKey:@"evidence_refs"]!=nil && submittedRefs==nil)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"gap evidence_refs must be an array of retained evidence identifiers.");
            rawRefs=submittedRefs;
        }
        if (!PCEONonEmptyString(question))
            return PCEOModelRefusal(@"EVIDENCE_GAP_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap %@ field question must be a non-empty string.",(PCEONonEmptyString(gapID)?gapID:@"NEW")]);
        if (!PCEONonEmptyString(status))
            return PCEOModelRefusal(@"EVIDENCE_GAP_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap %@ field status must be a non-empty supported state.",(PCEONonEmptyString(gapID)?gapID:@"NEW")]);
        if (!PCEONonEmptyString(rationale))
            return PCEOModelRefusal(@"EVIDENCE_GAP_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap %@ field rationale must be a non-empty string.",(PCEONonEmptyString(gapID)?gapID:@"NEW")]);
        if (rawRefs == nil)
            return PCEOModelRefusal(@"EVIDENCE_GAP_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap %@ field evidence_refs must be an array of exact retained evidence identifiers.",(PCEONonEmptyString(gapID)?gapID:@"NEW")]);
        NSMutableArray *refs=[NSMutableArray arrayWithArray:rawRefs];
        if (derived && PCEONonEmptyString(originEvidenceRef) && ![refs containsObject:originEvidenceRef])
            [refs addObject:originEvidenceRef];
        if (![self evidenceReferencesExist:refs]) {
            NSEnumerator *missingEnumerator=[refs objectEnumerator]; NSString *missingRef=nil;
            while((missingRef=[missingEnumerator nextObject])!=nil) {
                if ([_ledger evidenceForIdentifier:missingRef]==nil)
                    return PCEOModelRefusal(@"REFERENCE_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Evidence gap '%@' references unknown retained evidence %@. Use an exact EVD identifier from the active ledger.",question,missingRef]);
            }
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Evidence gap '%@' contains an unresolved evidence reference.",question]);
        }

        /* A3 R3 (G2, Charter "records are information"): ABANDONED is the model's notebook status for a question it stops pursuing; it
         * is accepted like any other and carries no resolution authority.  (Was the retired "scientific gap abandoned not writable" refusal.) */
        NSArray *allowed = PCEOEvidenceGapStatusVocabulary();
        if (![allowed containsObject:status]) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Unknown evidence-gap status.");

        NSString *exhaustionEvidenceBinding=nil;   /* Rev6 V9 AQ-05: the exhaustion record this disposition was computed from */
        if (derived) {
            if ([status isEqualToString:@"OPEN"] && (PCEONonEmptyString(disposition) || PCEONonEmptyString(linkedSuccessor)))
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Open derived material gaps cannot carry terminal disposition or successor authority.");
        } else if ([disposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"]) {
            /* acquisition capability exhaustion is an unresolved,
             * machine-bound acquisition disposition. It is not scientific
             * resolution and does not reuse local product-capability state. */

            /* Rev6 V9 (AQ-05): the disposition is BOUND to the exact ACQUISITION_CAPABILITY_EXHAUSTION record it rests on.  That
             * record is minted by the acquisition compiler with an authority fingerprint over the gap, contract, contract-set
             * fingerprint, target tuple, blocked code and EvidenceRequest, and a semantic identity over the qualified-backend
             * registry.  Before, the binding was computed here (and the prior one re-checked) and then discarded: the gap
             * carried the label with no record of which state it was computed from, so a later change of contract set, target
             * or backend registry could not be told apart from the state that justified it.  The binding is now recorded
             * (acquisition_capability_exhaustion_evidence_ref) and carried, append-only, while the disposition stands.  A record
             * retained by an earlier disposition is kept; otherwise the record is taken from the model's citations or, when it
             * did not cite it, from the ledger (host bookkeeping: Pantheon holds it).  With no such record the label is kept as
             * the model stated it and carries no binding: nothing is refused (this is information, not a gate). */
            NSString *priorExhaustionBinding=([[priorGap objectForKey:@"acquisition_capability_exhaustion_evidence_ref"] isKindOfClass:[NSString class]]
                ? [priorGap objectForKey:@"acquisition_capability_exhaustion_evidence_ref"] : nil);
            if ([priorDisposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"] && PCEONonEmptyString(priorExhaustionBinding)) {
                exhaustionEvidenceBinding=priorExhaustionBinding;
            } else {
                NSDictionary *exhaustionTargetGap=[NSDictionary dictionaryWithObjectsAndKeys:gapID,@"id",(priorOriginGapID?:@""),@"origin_gap_id",nil];
                exhaustionEvidenceBinding=[self boundAcquisitionCapabilityExhaustionEvidenceAmong:refs forGap:exhaustionTargetGap];
                if (exhaustionEvidenceBinding==nil) {
                    NSArray *universe=[_ledger evidenceIdentifiersForKinds:[NSArray arrayWithObject:@"ACQUISITION_CAPABILITY_EXHAUSTION"]];
                    if (universe!=nil) exhaustionEvidenceBinding=[self boundAcquisitionCapabilityExhaustionEvidenceAmong:universe forGap:exhaustionTargetGap];
                }
            }
        } else if (PCEONonEmptyString(disposition) || PCEONonEmptyString(linkedSuccessor)) {
            /* — ordinary material/local gaps gain exactly one new
               lawful exit after real local evidence progression: resolve the
               retained source obligation and link a distinct bounded external
               successor. The R4 locality/externalization fences below remain
               unchanged and direct same-ID downgrades remain forbidden. */
            NSArray *priorGapEvidenceRefs=PCEONormalisedStringArray([priorGap objectForKey:@"evidence_refs"]);
            if (priorGapEvidenceRefs==nil)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"ORDINARY_GAP_PRIOR_EVIDENCE_STATE_INVALID",   /* provenance O-23 */
                    [NSDictionary dictionaryWithObjectsAndKeys:(gapID != nil ? gapID : @""), @"gap_id", @"evidence_refs", @"field", nil], @"prior gap evidence_refs are malformed, so externalization cannot be qualified safely.");
            /* DESIGN-02: revising a gap's evidence_refs is the model's; prior records keep what earlier revisions cited */
            /* Scientific disposition authority is qualified once by the unified gate below. */
        }

        if (externalSuccessorResolutionRequested) {
            NSArray *priorSuccessorEvidenceRefs=PCEONormalisedStringArray([priorGap objectForKey:@"evidence_refs"]);
            if (priorSuccessorEvidenceRefs==nil)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"EXTERNAL_SUCCESSOR_PRIOR_EVIDENCE_STATE_INVALID",   /* provenance O-23 */
                    [NSDictionary dictionaryWithObjectsAndKeys:(gapID != nil ? gapID : @""), @"gap_id", @"evidence_refs", @"field", nil], @"prior successor evidence_refs are malformed, so resolution cannot be qualified safely.");
            /* DESIGN-02: revising a gap's evidence_refs is the model's; prior records keep what earlier revisions cited */
            /* Scientific disposition authority is qualified once by the unified gate below. */
        }

        /* — direct external resolution provenance. This
           path is deliberately disjoint from linked successors and 
           mixed siblings: the pending direct gap itself must retain its prior
           evidence and add new substantive evidence before resolution. */
        if (directExternalResolutionRequested) {
            NSArray *priorDirectExternalEvidenceRefs=PCEONormalisedStringArray([priorGap objectForKey:@"evidence_refs"]);
            if (priorDirectExternalEvidenceRefs==nil)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"DIRECT_EXTERNAL_GAP_PRIOR_EVIDENCE_STATE_INVALID",   /* provenance O-23 */
                    [NSDictionary dictionaryWithObjectsAndKeys:(gapID != nil ? gapID : @""), @"gap_id", @"evidence_refs", @"field", nil], @"prior direct external gap evidence_refs are malformed, so resolution cannot be qualified safely.");
            /* DESIGN-02 (A3 R3 G2, the missed third sibling): revising a gap's evidence_refs is the model's; prior records keep what earlier
               revisions cited (append-only breadth history), as for the ordinary and external-successor branches above.  (Was
               the retired "direct external gap evidence erasure not permitted" refusal.)  This branch retains only lineage invariants. */

            /* Direct-external structure/provenance remains route-specific; scientific disposition is admitted by the unified gate below. */
        }

        /* UNIFIED_MATERIAL_RESOLUTION_AUTHORITY_GATE — all first material
         * RESOLVED transitions, regardless of route, converge here.
         * Branch-specific structure above remains necessary but cannot mint scientific terminal authority on evidence kind/novelty alone. */
        BOOL priorResolvedCarriedUnderGeneration=(priorGap!=nil && priorMaterial &&
            [priorStatus isEqualToString:@"RESOLVED"] && priorResolutionAuthorityGeneration &&
            !withdrawnRequalificationRequested && !withdrawnReopenRequested && !withdrawnReacquisitionRequested && !withdrawnStatusChangeRequested &&
            !reopenResolvedRequested && !abandonResolvedRequested && !pendingResolvedRequested);
        NSDictionary *carriedResolutionBasis=priorResolutionBasis;
        /* RESOLVED_GAP_BASIS_NO_SILENT_DISCARD.  A submitted basis
         * that restates the retained one (same disposition and evidence set) is
         * an idempotent carry-forward; a different basis on a gap whose
         * resolution is still current is a new scientific claim and is refused
         * explicitly rather than accepted and ignored. */
        if (priorResolvedCarriedUnderGeneration && !priorResolutionWithdrawn && submittedResolutionBasis!=nil && priorResolutionBasis!=nil) {
            NSString *submittedDisposition=[[[submittedResolutionBasis objectForKey:@"disposition"] description] uppercaseString];
            NSString *retainedDisposition=[[[priorResolutionBasis objectForKey:@"disposition"] description] uppercaseString];
            NSArray *submittedBasisRefs=PCEONormalisedStringArray([submittedResolutionBasis objectForKey:@"evidence_refs"]);
            NSArray *retainedBasisRefs=PCEONormalisedStringArray([priorResolutionBasis objectForKey:@"evidence_refs"]);
            BOOL restatesRetained=([submittedDisposition isEqualToString:retainedDisposition] &&
                submittedBasisRefs!=nil && retainedBasisRefs!=nil && PCEOStringArraysEqualAsSets(submittedBasisRefs,retainedBasisRefs));
            if (restatesRetained && [submittedResolutionBasis objectForKey:@"rationale"]!=nil) {
                id rationale=[submittedResolutionBasis objectForKey:@"rationale"];
                if (![rationale isKindOfClass:[NSString class]])
                    return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"resolution_basis rationale must be a string when supplied.");
                NSMutableDictionary *revised=[NSMutableDictionary dictionaryWithDictionary:priorResolutionBasis];
                [revised setObject:rationale forKey:@"rationale"];
                carriedResolutionBasis=revised;
            }
            /* A3 R3 (G2): a different basis on a current resolution is the model's requalification, not refused.  It is validated by the
             * same A1/A2 checks as a first resolution (below); the prior basis stays in the retained prior breadth revision
             * (append-only).  (Was the retired "resolved gap resolution basis immutable" refusal.) */
            if (!restatesRetained) {
                priorResolvedCarriedUnderGeneration=NO;
                /* SO-02 / C10: the canonical carry-forward blocks above re-imposed the prior basis (and, for a derived avenue, the prior
                 * disposition) over the submission, so the gate below would have qualified the OLD basis and discarded the new one.
                 * The submitted basis is the one qualified and kept; the prior basis stays in the prior revision (append-only). */
                resolutionBasis=submittedResolutionBasis;
                if (priorResolvedDerivedGap) disposition=submittedDisposition;
            }
        }
        BOOL firstMaterialResolution=(material && [status isEqualToString:@"RESOLVED"] && !priorResolvedCarriedUnderGeneration &&
            !(priorResolutionBasisMissing && submittedResolutionBasis==nil));
        if (priorResolvedCarriedUnderGeneration) {
            resolutionBasis=carriedResolutionBasis;
        } else if (firstMaterialResolution) {
            NSArray *allowedResolutionDispositions=nil;
            if (derived) {
                allowedResolutionDispositions=[NSArray arrayWithObjects:@"DISPOSITIVE_EVIDENCE",@"SUPERSEDED_BY_EVIDENCE",@"INAPPLICABLE_WITH_EVIDENCE",@"EXTERNAL_INPUT_REQUIRED",@"NONDISCRIMINATING_EVIDENCE",nil];
            } else if (ordinaryExternalTransitionRequested) {
                allowedResolutionDispositions=[NSArray arrayWithObject:@"EXTERNAL_INPUT_REQUIRED"];
            } else {
                allowedResolutionDispositions=[NSArray arrayWithObjects:@"QUESTION_ANSWERED",@"QUESTION_FALSIFIED",@"SUPERSEDED_BY_PROVED_BOUNDARY",@"NONDISCRIMINATING_EVIDENCE",nil];
            }
            NSDictionary *resolutionFailure=[self qualifyUnifiedResolutionBasis:resolutionBasis
                gapIdentifier:gapID question:question gapClaimClass:gapClaimClass environment:environment evidenceReferences:refs
                allowedDispositions:allowedResolutionDispositions];
            /* A3 R3 (G2): RESOLVED without a basis is accepted and recorded as uncited (no evidence authority, no verdict) */
            if (resolutionFailure==nil && ![resolutionBasis isKindOfClass:[NSDictionary class]])
                resolutionBasis=PCEOUncitedResolutionBasis();
            if (resolutionFailure!=nil) {
                NSString *resolutionFailureCode=[resolutionFailure objectForKey:@"code"];
                NSString *requestedDisposition=[[[resolutionBasis objectForKey:@"disposition"] description] uppercaseString];
                if ([resolutionFailureCode isEqualToString:@"UNIFIED_GAP_RESOLUTION_AUTHORITY_ASSERTION_MISMATCH"]) {
                    NSString *requiredAssertion=PCEORequiredResolutionAssertionForDisposition(requestedDisposition);
                    if (PCEONonEmptyString(requiredAssertion))
                        return PCEOResolutionAssertionQualificationRequired();
                }
                return resolutionFailure;
            }
            if (derived || ordinaryExternalTransitionRequested) {
            } else if (PCEONonEmptyString(disposition) && ![disposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"]) {
                /* Ordinary scientific resolution uses the basis disposition as
                 * authority; branch-local disposition labels do not. */
            }
        }

        /* A3 R3 (G2/G3, EPISTEMIC_ARGUMENT_INVALID gate sites): an external gap without an environment and a RESOLVED gap without
         * evidence_refs are notebook records the model may keep; the environment a request needs is stated with the request. */
        if (!PCEONonEmptyString(gapID)) { gapID = PCEOIdentifier(@"GAP",_investigationPath); if (gapID!=nil) [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"GAP",gapID)]; }
        if (gapID==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_GAP", @"kind", @"GAP"), @"Gap identity could not be reserved.");
        if (submittedResolutionBasis!=nil) {
            NSArray *suppliedBasisRefs=PCEONormalisedStringArray([submittedResolutionBasis objectForKey:@"evidence_refs"]);
            id suppliedBasisGap=[submittedResolutionBasis objectForKey:@"gap_id"];
            if (suppliedBasisRefs==nil || (suppliedBasisGap!=nil && (![suppliedBasisGap isKindOfClass:[NSString class]] || ![gapID isEqual:suppliedBasisGap])))
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    @"resolution_basis evidence_refs must be an array of exact evidence identifiers, and a supplied gap_id must name this gap.");
            if (![self evidenceReferencesExist:suppliedBasisRefs]) {
                if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
                return PCEOModelRefusal(@"UNIFIED_GAP_RESOLUTION_EVIDENCE_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    @"resolution_basis references evidence absent from the active ledger.");
            }
        }

        /* G5C7 HYPOTHESIS_PREDICTIONS (D3/D4/D5).  Each HYP bound to a material
         * gap carries a prediction of the gap proposition's verdict
         * (AFFIRM or FALSIFY) if that HYP is true.  The host derives refutation
         * from the current typed resolution and the current prediction; a changed prediction is a new revision (SO-02 / C16). */
        NSMutableDictionary *predictionByHypothesis=[NSMutableDictionary dictionary];
        NSArray *priorPredictions=([[priorGap objectForKey:@"hypothesis_predictions"] isKindOfClass:[NSArray class]]
            ? [priorGap objectForKey:@"hypothesis_predictions"] : [NSArray array]);
        NSEnumerator *priorPredictionEnumerator=[priorPredictions objectEnumerator]; NSDictionary *priorPrediction=nil;
        while((priorPrediction=[priorPredictionEnumerator nextObject])!=nil) {
            if (![priorPrediction isKindOfClass:[NSDictionary class]] || !PCEONonEmptyString([priorPrediction objectForKey:@"hypothesis_id"]) ||
                PCEIVerdictFromString([[[priorPrediction objectForKey:@"predicted_verdict"] description] UTF8String])==PCEI_VERDICT_NONE)
                return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"HYPOTHESIS_PREDICTION_MALFORMED_VALID", PCEOFacts(@"BREADTH_HYPOTHESIS_PREDICTION", @"gap_id", gapID), @"A retained hypothesis prediction is malformed.");
            [predictionByHypothesis setObject:[priorPrediction objectForKey:@"predicted_verdict"] forKey:[priorPrediction objectForKey:@"hypothesis_id"]];
        }
        id rawPredictions=[item objectForKey:@"hypothesis_predictions"];
        if (rawPredictions!=nil && ![rawPredictions isKindOfClass:[NSArray class]])
            return PCEOModelRefusal(@"HYPOTHESIS_PREDICTION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"hypothesis_predictions must be an array of {hypothesis_id, predicted_verdict} objects.");
        NSMutableSet *submittedPredictionIDs=[NSMutableSet set];
        NSMutableArray *predictionRevisions=[NSMutableArray array];
        NSEnumerator *submittedPredictionEnumerator=(rawPredictions!=nil ? [(NSArray *)rawPredictions objectEnumerator] : nil);
        NSDictionary *submittedPrediction=nil;
        while((submittedPrediction=[submittedPredictionEnumerator nextObject])!=nil) {
            NSString *predictionHypothesis=([submittedPrediction isKindOfClass:[NSDictionary class]] ? [submittedPrediction objectForKey:@"hypothesis_id"] : nil);
            NSString *predictionVerdict=([submittedPrediction isKindOfClass:[NSDictionary class]]
                ? [[[submittedPrediction objectForKey:@"predicted_verdict"] description] uppercaseString] : @"");
            if (!PCEONonEmptyString(predictionHypothesis) || PCEIVerdictFromString([predictionVerdict UTF8String])==PCEI_VERDICT_NONE ||
                [submittedPredictionIDs containsObject:predictionHypothesis])
                return PCEOModelRefusal(@"HYPOTHESIS_PREDICTION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each hypothesis_predictions entry needs one exact hypothesis_id (once per gap) and predicted_verdict AFFIRM or FALSIFY.");
            /* A3 R3 (bookkeeping): a prediction naming an existing HYP-* the gap does not list binds it to the gap (the host binds;
             * was the retired "hypothesis prediction unbound" refusal).  An unknown HYP-* stays refused (A1). */
            if (![gapHypothesisIDs containsObject:predictionHypothesis]) {
                if (![self hypothesisIdentifiersExist:[NSArray arrayWithObject:predictionHypothesis]])
                    return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EVIDENCE_GAP_HYPOTHESIS_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"hypothesis_predictions names a HYP-* that is not a retained hypothesis."));
                /* A supplied prediction does not override an explicitly
                 * authored association set. With an omitted set, retain the
                 * existing convenience of binding a supplied prediction. */
                if ([item objectForKey:@"hypothesis_ids"]==nil)
                    gapHypothesisIDs=[gapHypothesisIDs arrayByAddingObject:predictionHypothesis];
            }
            [submittedPredictionIDs addObject:predictionHypothesis];
            NSString *retainedVerdict=[predictionByHypothesis objectForKey:predictionHypothesis];
            /* SO-02 / C16: a changed predicted_verdict is the model's revised judgement.  It is accepted as this revision's prediction (the
             * prior revision keeps the earlier one, append-only), the change is stated in prediction_revisions, and refutation is
             * derived from the current prediction.  (Was the frozen-prediction refusal.) */
            if (retainedVerdict!=nil && ![[retainedVerdict uppercaseString] isEqualToString:predictionVerdict])
                [predictionRevisions addObject:[NSDictionary dictionaryWithObjectsAndKeys:predictionHypothesis,@"hypothesis_id",
                    [retainedVerdict uppercaseString],@"previous_verdict",predictionVerdict,@"predicted_verdict",nil]];
            [predictionByHypothesis setObject:predictionVerdict forKey:predictionHypothesis];
        }
        /* Rev5 closure (Haiku F4-004 / W1-21-004): a prediction is optional scientific information.  A HYP-* bound to a material gap
         * without one is accepted (a missing prediction is surfaced as information, HYPOTHESIS_PREDICTION_MISSING); requiring it was a
         * record-completeness gate (was the retired "hypothesis prediction required" refusal).  Supplied predictions are still validated (A1); a changed one is recorded as the model's revised judgement. */
        NSMutableArray *canonicalPredictions=[NSMutableArray array];
        NSEnumerator *canonicalEnumerator=[[[predictionByHypothesis allKeys] sortedArrayUsingSelector:@selector(compare:)] objectEnumerator];
        NSString *canonicalHypothesis=nil;
        while((canonicalHypothesis=[canonicalEnumerator nextObject])!=nil)
            [canonicalPredictions addObject:[NSDictionary dictionaryWithObjectsAndKeys:canonicalHypothesis,@"hypothesis_id",
                [[predictionByHypothesis objectForKey:canonicalHypothesis] uppercaseString],@"predicted_verdict",nil]];

        NSMutableDictionary *normal=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            gapID,@"id",question,@"question",gapClaimClass,@"claim_class",(environment != nil ? environment : @""),@"environment",status,@"status",
            [NSNumber numberWithBool:material],@"material",[NSNumber numberWithBool:locallyResolvable],@"locally_resolvable",
            refs,@"evidence_refs",objective,@"acquisition_objective",rationale,@"rationale",
            originType,@"origin_type",originTool,@"origin_tool",originResultFingerprint,@"origin_result_fingerprint",
            originEvidenceRef,@"origin_evidence_ref",avenueCode,@"avenue_code",suggestedTools,@"suggested_tools",
            disposition,@"disposition",linkedSuccessor,@"linked_successor_gap_id",originGapID,@"origin_gap_id",
            relatedParentGapID,@"related_parent_gap_id",
            gapFrameworkDimensionIDs,@"framework_dimension_ids",gapHypothesisIDs,@"hypothesis_ids",
            canonicalPredictions,@"hypothesis_predictions",nil];
        if (resolvedLocalCanonicalised) {   /* C08-03: keep the model's explicit judgement in the record */
            if ([[item objectForKey:@"material"] isKindOfClass:[NSNumber class]]) [normal setObject:[item objectForKey:@"material"] forKey:@"material"];
            if ([[item objectForKey:@"locally_resolvable"] isKindOfClass:[NSNumber class]]) [normal setObject:[item objectForKey:@"locally_resolvable"] forKey:@"locally_resolvable"];
        }
        [normal addEntriesFromDictionary:retainedIdentityNotes];   /* A3 R3: differing re-typed prose, as information */
        if ([predictionRevisions count]>0U) [normal setObject:predictionRevisions forKey:@"prediction_revisions"];   /* SO-02 / C16 */
        if ([disposition isEqualToString:@"ACQUISITION_CAPABILITY_EXHAUSTED"] && PCEONonEmptyString(exhaustionEvidenceBinding))
            [normal setObject:exhaustionEvidenceBinding forKey:@"acquisition_capability_exhaustion_evidence_ref"];   /* Rev6 V9 AQ-05 */
        /* G5C14b R-C4 / R-C5, Rev6 V9 (AQ-07, AQ-07-GAPPATH): materiality demotion of a retained unresolved material gap
         * (derived or ordinary) submitted with material=false.  It is the model's materiality call and happens with or without a
         * demotion_basis (Charter: "mandatory verification bases" are removed; records are accepted with A1/A2 checks only).
         * Before, without a basis the submitted material=false was silently ignored and the gap kept MATERIAL, and a basis
         * supplied with no demotion was refused; the frontier and source-class paths did neither.  One rule now serves all three
         * paths (PCEIDemotionBasisDispositionFor): a supplied basis is recorded, carried (append-only), noted, or refused when it
         * would cite this demotion and is not admissible (A1/A2).  The gap stays in breadth (DEMOTED, not deleted) with its
         * status unchanged.  A derived gap demoted earlier stays demoted (its Pantheon-owned material=true default applies
         * only until the model demotes it) unless the model re-promotes it with material=true. */
        {
            NSDictionary *priorGapDemotion=([[priorGap objectForKey:@"demotion_basis"] isKindOfClass:[NSDictionary class]]
                ? [priorGap objectForKey:@"demotion_basis"] : nil);
            id submittedGapDemotion=PCEOSuppliedDemotionBasis([item objectForKey:@"demotion_basis"]);
            id submittedGapMaterial=[item objectForKey:@"material"];
            BOOL submittedNonMaterial=([submittedGapMaterial isKindOfClass:[NSNumber class]] && ![submittedGapMaterial boolValue]);
            BOOL submittedMaterial=([submittedGapMaterial isKindOfClass:[NSNumber class]] && [submittedGapMaterial boolValue]);
            BOOL gapDemoting=(priorGap!=nil && priorMaterial && submittedNonMaterial &&
                (![priorStatus isEqualToString:@"RESOLVED"] || reopenResolvedRequested || withdrawnReopenRequested ||
                 withdrawnReacquisitionRequested || withdrawnStatusChangeRequested || abandonResolvedRequested || pendingResolvedRequested) &&
                ![priorStatus isEqualToString:@"ABANDONED"] &&
                ![status isEqualToString:@"RESOLVED"]);
            NSDictionary *gapDemotionBasis=((gapDemoting && priorGapDemotion==nil && submittedGapDemotion!=nil)
                ? [self validatedDemotionBasis:submittedGapDemotion] : nil);
            unsigned int gapBasisDisposition=PCEIDemotionBasisDispositionFor(gapDemoting?1:0, priorGapDemotion!=nil?1:0,
                submittedGapDemotion!=nil?1:0, gapDemotionBasis!=nil?1:0,
                (priorGapDemotion!=nil && [priorGapDemotion isEqual:submittedGapDemotion])?1:0);
            if ((gapBasisDisposition & PCEI_DEMOTION_BASIS_REFUSE)!=0U)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"demotion_basis needs a reason and at least one evidence reference, every one current (or omit it: demoting a material gap with material=false does not need one).");
            if ((gapBasisDisposition & PCEI_DEMOTION_BASIS_NOTE)!=0U)
                [normal setObject:PCEODemotionBasisNoteValue(submittedGapDemotion) forKey:@"submitted_demotion_basis_note"];
            if ((gapBasisDisposition & PCEI_DEMOTION_BASIS_CARRY)!=0U)
                [normal setObject:priorGapDemotion forKey:@"demotion_basis"];
            else if ((gapBasisDisposition & PCEI_DEMOTION_BASIS_RECORD)!=0U)
                [normal setObject:gapDemotionBasis forKey:@"demotion_basis"];
            if (gapDemoting || (derived && priorGap!=nil && !priorMaterial && !submittedMaterial))
                [normal setObject:[NSNumber numberWithBool:NO] forKey:@"material"];
        }
        {
            NSMutableArray *withdrawnBases=[NSMutableArray arrayWithArray:
                ([[priorGap objectForKey:@"withdrawn_resolution_bases"] isKindOfClass:[NSArray class]] ? [priorGap objectForKey:@"withdrawn_resolution_bases"] : [NSArray array])];
            if ((withdrawnRequalificationRequested || withdrawnReopenRequested || withdrawnReacquisitionRequested || withdrawnStatusChangeRequested) && priorResolutionBasis!=nil)
                [withdrawnBases addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    priorResolutionBasis,@"resolution_basis",
                    (withdrawnReopenRequested ? @"REOPENED" : (withdrawnReacquisitionRequested ? @"RETURNED_TO_EXTERNAL_ACQUISITION" :
                     (withdrawnStatusChangeRequested ? @"STATUS_CHANGED" : @"REQUALIFIED"))),@"withdrawal_transition",nil]];
            if ([withdrawnBases count]>0U) [normal setObject:withdrawnBases forKey:@"withdrawn_resolution_bases"];
        }
        {   /* SO-02 / C9: the record states what changed.  Earlier reopenings are carried; this one is appended (the resolution it ended
             * stays whole in the prior revision). */
            NSMutableArray *reopened=[NSMutableArray arrayWithArray:
                ([[priorGap objectForKey:@"reopened_resolutions"] isKindOfClass:[NSArray class]] ? [priorGap objectForKey:@"reopened_resolutions"] : [NSArray array])];
            if (reopenResolvedRequested)
                [reopened addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"RESOLVED",@"previous_status",priorDisposition,@"previous_disposition",
                    (priorResolutionBasis!=nil ? (id)priorResolutionBasis : (id)[NSDictionary dictionary]),@"previous_resolution_basis",nil]];
            if ([reopened count]>0U) [normal setObject:reopened forKey:@"reopened_resolutions"];
        }
        /* Host-owned successor environment provenance: set once at mint by the
         * manager and carried forward unchanged. */
        {
            NSString *environmentAuthority=nil;
            if (priorGap!=nil)
                environmentAuthority=([[priorGap objectForKey:@"environment_authority"] isKindOfClass:[NSString class]] ? [priorGap objectForKey:@"environment_authority"] : nil);
            else if (PCEONonEmptyString(originGapID) && [[item objectForKey:@"environment_authority"] isKindOfClass:[NSString class]])
                environmentAuthority=[item objectForKey:@"environment_authority"];
            if (PCEONonEmptyString(environmentAuthority)) [normal setObject:environmentAuthority forKey:@"environment_authority"];
        }
        if (resolutionBasis != nil) [normal setObject:resolutionBasis forKey:@"resolution_basis"];
        /* MATERIAL_AVENUE_GAP_BINDING.  A task-contract material
         * avenue is represented in breadth by a retained material GAP.  GAP questions are immutable, so the avenue is bound by identity rather than by comparing its closure_question to the GAP question.  material_avenue_ids is an explicit, typed,
         * append-only binding: it records representation only, never
         * resolution, and does not enter scientific/progress fingerprints. */
        {
            NSMutableArray *avenueIDs=[NSMutableArray array];
            id priorAvenueIDs=[priorGap objectForKey:@"material_avenue_ids"];
            if ([priorAvenueIDs isKindOfClass:[NSArray class]]) [avenueIDs addObjectsFromArray:priorAvenueIDs];
            id submittedAvenueIDs=[item objectForKey:@"material_avenue_ids"];
            if (submittedAvenueIDs!=nil) {
                if (![submittedAvenueIDs isKindOfClass:[NSArray class]] || [(NSArray *)submittedAvenueIDs count]>16U)
                    return PCEOModelRefusal(@"MATERIAL_AVENUE_BINDING_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"material_avenue_ids must be an array of at most 16 exact task-contract material avenue ids.");
                /* A3 R3 (G3): an avenue binding on a non-material gap is stored as given (was the retired "material avenue binding requires material gap" refusal) */
                NSEnumerator *avenueEnumerator=[(NSArray *)submittedAvenueIDs objectEnumerator];
                id avenueID=nil;
                while ((avenueID=[avenueEnumerator nextObject])!=nil) {
                    if (!PCEOMaterialAvenueIdentifierValid(avenueID))
                        return PCEOModelRefusal(@"MATERIAL_AVENUE_BINDING_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"each material_avenue_ids entry must be an exact avenue id (1-64 characters of A-Z, a-z, 0-9, '.', '_' or '-'), not prose.");
                    if (![avenueIDs containsObject:avenueID]) [avenueIDs addObject:avenueID];
                }
            }
            if ([avenueIDs count]>0U) {
                [avenueIDs sortUsingSelector:@selector(compare:)];
                [normal setObject:avenueIDs forKey:@"material_avenue_ids"];
            }
        }
        [normalGaps addObject:normal];
    }

    /* Historical derived origins are not current gaps merely because a
     * later, unrelated breadth delta is submitted. Already materialized gaps
     * remain in prior breadth and are carried by the normal history rule. */

    /* RETAINED_BREADTH_GAP_OMISSION_CANONICAL_CARRY_FORWARD
     * Omission is not a model-authored deletion operation. Every retained
     * GAP-* not explicitly updated is carried forward byte-for-byte into the
     * successor authoritative breadth. Material terminal-looking state
     * must first possess current unified resolution authority or fail closed. */
    NSEnumerator *priorCarryEnumerator=[priorGaps objectEnumerator];
    NSDictionary *priorCarryGap=nil;
    while ((priorCarryGap=[priorCarryEnumerator nextObject])!=nil) {
        NSString *priorCarryID=[priorCarryGap objectForKey:@"id"];
        if (!PCEONonEmptyString(priorCarryID)) continue;
        BOOL alreadyPresent=NO;
        NSEnumerator *currentCarryLookup=[normalGaps objectEnumerator];
        NSDictionary *currentCarryCandidate=nil;
        while ((currentCarryCandidate=[currentCarryLookup nextObject])!=nil) {
            if ([[currentCarryCandidate objectForKey:@"id"] isEqualToString:priorCarryID]) { alreadyPresent=YES; break; }
        }
        if (alreadyPresent) continue;
        /* An absent basis remains unknown; a present malformed value is
         * still a damaged retained record and must not be carried as valid. */
        if ([[priorCarryGap objectForKey:@"material"] boolValue] && PCEpistemicGapHasNoncanonicalTerminalRecord(priorCarryGap) &&
            [priorCarryGap objectForKey:@"resolution_basis"]!=nil)
            return PCEOHostFault(@"GAP_RESOLUTION_RECORD_NONCANONICAL", @"GAP_RESOLUTION_RECORD_NONCANONICAL_HOLDS", PCEOFacts(@"BREADTH_GAP_RESOLUTION_RECORD", nil, nil), @"A retained material gap has a malformed resolution record.");
        [normalGaps addObject:priorCarryGap];
    }

    /* — mixed avenue coexistence. A model may propose a
       materially distinct external sibling beside an OPEN capability-bounded
       local parent, but request_capability evidence never grants this state.
       Pantheon validates the exact retained parent/request/fact/environment
       relationship here, inside the sole breadth-authority transition. */
    NSEnumerator *relatedEnumerator=[normalGaps objectEnumerator];
    NSDictionary *relatedGap=nil;
    while((relatedGap=[relatedEnumerator nextObject])!=nil) {
        NSString *relatedParentID=[relatedGap objectForKey:@"related_parent_gap_id"];
        if (!PCEONonEmptyString(relatedParentID)) continue;
        /* RELATED_SIBLING_ACQUISITION_EXHAUSTION
         * related_parent_gap_id cannot coexist with successor lineage or
         * scientific terminal disposition authority.  The machine-bound
         * ACQUISITION_CAPABILITY_EXHAUSTED label is different: it leaves the
         * sibling scientifically unresolved and only records that this exact
         * acquisition route is unavailable. */

        NSDictionary *parent=nil;
        NSEnumerator *parentEnumerator=[normalGaps objectEnumerator]; NSDictionary *candidateParent=nil;
        while((candidateParent=[parentEnumerator nextObject])!=nil)
            if ([[candidateParent objectForKey:@"id"] isEqualToString:relatedParentID]) { parent=candidateParent; break; }
        /* DESIGN-02: object identity is KEPT though the sibling lineage gating was removed (CUT-WORKLIST: KEEP object-identity).
         * related_parent_gap_id is a cross-reference and must name a gap in this breadth record, exactly as origin_gap_id and
         * linked_successor_gap_id are checked below; a dangling/malformed id must not become valid merely because its old
         * refusal code was retired. (void)parent is used only for this identity check; the removed capability-bounded-parent
         * lineage authority is intentionally not restored. */
        if (parent==nil) parent=[self retainedEvidenceGapWithIdentifier:relatedParentID currentBreadth:prior];   /* A3 R3 (G3): any GAP-* ever issued */
        if (parent==nil)
            return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"related_parent_gap_id %@ was never issued in this investigation.",relatedParentID]);

        /* DESIGN-02 (CUT-WORKLIST: breadth successor/sibling/substate lineage = PROCEDURAL, removed): the sibling↔CAPABILITY_REQUEST
         * coexistence-authority derivation that used to run here was retired. It is NOT re-introduced: Pantheon does not gate a
         * related sibling on the parent's capability-request lineage. Object identity (the parent names a gap in this record) is
         * kept above; the sibling's scientific disposition is qualified in the unified material-resolution gate. (A dead
         * coexistenceCapabilityRequestID computation that survived the cut — assigned and never read — was removed here; it had no
         * effect and misread as enforcement.) */
    }

    /* — external escalation is represented uniformly as a
       resolved local source gap plus a distinct bounded external successor.
       Never weaken the two local-material externalization fences. */
    NSEnumerator *linkEnumerator=[normalGaps objectEnumerator];
    NSDictionary *linkGap=nil;
    while((linkGap=[linkEnumerator nextObject])!=nil) {
        NSString *linkedID=[linkGap objectForKey:@"linked_successor_gap_id"];
        if (PCEONonEmptyString(linkedID)) {
            NSDictionary *successor=nil;
            NSEnumerator *se=[normalGaps objectEnumerator]; NSDictionary *g=nil;
            while((g=[se nextObject])!=nil)
                if ([[g objectForKey:@"id"] isEqualToString:linkedID]) { successor=g; break; }
            /* DESIGN-02: a supplied linked_successor_gap_id is an identity-typed cross-reference in every disposition, not
             * only EXTERNAL_INPUT_REQUIRED. Validate it even when it is informational (e.g. NONDISCRIMINATING_EVIDENCE). */
            if (PCEONonEmptyString(linkedID) && successor==nil) successor=[self retainedEvidenceGapWithIdentifier:linkedID currentBreadth:prior];   /* A3 R3 (G3) */
            if (PCEONonEmptyString(linkedID) && successor==nil)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    [NSString stringWithFormat:@"linked_successor_gap_id %@ was never issued in this investigation.",linkedID]);
        }
        NSString *sourceID=[linkGap objectForKey:@"origin_gap_id"];
        if (PCEONonEmptyString(sourceID)) {
            NSDictionary *source=nil;
            NSEnumerator *oe=[normalGaps objectEnumerator]; NSDictionary *g=nil;
            while((g=[oe nextObject])!=nil)
                if ([[g objectForKey:@"id"] isEqualToString:sourceID]) { source=g; break; }
            if (source==nil) source=[self retainedEvidenceGapWithIdentifier:sourceID currentBreadth:prior];   /* A3 R3 (G3): any GAP-* ever issued */
            if (source==nil)   /* DESIGN-02: identity only; reciprocal lineage is not required */
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                    [NSString stringWithFormat:@"origin_gap_id %@ was never issued in this investigation.",sourceID]);
        }
    }

    /* G5C16 S5 (SP3 sequencing): this validator now runs BEFORE the route-exhaustion qualification below, as that block's own rule requires ("mint whole-route
     * authority only after every ordinary validator has accepted").  It used to follow it, so a refused statement left a retained ACQUISITION_ROUTE_EXHAUSTION evidence
     * record behind under a NONE refusal.  Nothing here reads what the route block adds (the gaps' evidence_refs). */
    /* G5C14b R-C1: hypothesis/source-class disposition statements.  A model statement, append-only: every retained statement
     * is carried forward unchanged and new ones are appended with a Pantheon DST-* identity.  A hypothesis statement records
     * the material gaps bound to it at recording as retained context.
     * Statements never resolve anything: COMPLETED accounting ignores them (P4). */
    NSMutableArray *normalStatements=[NSMutableArray array];
    {
        NSArray *priorStatements=([[prior objectForKey:@"dispositionStatements"] isKindOfClass:[NSArray class]]
            ? [prior objectForKey:@"dispositionStatements"] : [NSArray array]);
        [normalStatements addObjectsFromArray:priorStatements];
        if (dispositionStatements!=nil && ![dispositionStatements isKindOfClass:[NSArray class]])
            return PCRefusalWithDeficiency(PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"disposition_statements must be an array of objects."), @"TYPE", @"disposition_statements", @"array of objects", nil);
        NSArray *hypothesisDispositions=[NSArray arrayWithObjects:@"UNTESTABLE_IN_SCOPE",@"AWAITING_EXTERNAL",@"NOT_DISCRIMINATED",nil];
        NSEnumerator *dse=[dispositionStatements objectEnumerator]; NSDictionary *submittedStatement=nil;
        while ((submittedStatement=[dse nextObject])!=nil) {
            if (![submittedStatement isKindOfClass:[NSDictionary class]])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"each disposition statement must be an object.");
            NSString *subjectKind=([[submittedStatement objectForKey:@"subject_kind"] isKindOfClass:[NSString class]] ? [[submittedStatement objectForKey:@"subject_kind"] uppercaseString] : @"");
            NSString *subjectID=([[submittedStatement objectForKey:@"subject_id"] isKindOfClass:[NSString class]] ? [submittedStatement objectForKey:@"subject_id"] : @"");
            NSString *statementDisposition=([[submittedStatement objectForKey:@"disposition"] isKindOfClass:[NSString class]] ? [[submittedStatement objectForKey:@"disposition"] uppercaseString] : @"");
            NSString *statementReason=([[submittedStatement objectForKey:@"reason"] isKindOfClass:[NSString class]] ? [submittedStatement objectForKey:@"reason"] : @"");
            NSArray *statementRefs=PCEONormalisedStringArray([submittedStatement objectForKey:@"evidence_refs"]);
            NSArray *statementGapIDs=([submittedStatement objectForKey:@"gap_ids"]!=nil ? PCEONormalisedStringArray([submittedStatement objectForKey:@"gap_ids"]) : [NSArray array]);
            /* A3 R3 (G3): evidence_refs may be empty (a statement is the model's; cited refs are validated, A2) */
            if (!PCEONonEmptyString(subjectID) || !PCEONonEmptyString(statementReason) || statementRefs==nil || statementGapIDs==nil)
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"a disposition statement needs subject_kind, subject_id, disposition, reason, an evidence_refs array and (optionally) a gap_ids array.");
            if (![self evidenceReferencesAllCurrent:statementRefs])
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"every evidence reference of a disposition statement must be retained, current evidence.");
            NSMutableArray *boundAtStatement=[NSMutableArray array];
            if ([subjectKind isEqualToString:@"HYPOTHESIS"]) {
                if (![hypothesisDispositions containsObject:statementDisposition])
                    return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"a hypothesis disposition statement is UNTESTABLE_IN_SCOPE, AWAITING_EXTERNAL or NOT_DISCRIMINATED.");
                if ([self latestHypothesisRecord:subjectID]==nil)
                    return ([self authorityReadFailure]!=nil ? [self authorityReadFailureResult] : PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ is not a retained hypothesis.",subjectID]));
                /* A3 R3 (G3): NOT_DISCRIMINATED need not name gaps (was refused without gap_ids) */
                NSEnumerator *bge=[normalGaps objectEnumerator]; NSDictionary *bg=nil;
                while ((bg=[bge nextObject])!=nil)
                    if ([[bg objectForKey:@"material"] boolValue] && [PCEONormalisedStringArray([bg objectForKey:@"hypothesis_ids"]) containsObject:subjectID] &&
                        PCEONonEmptyString([bg objectForKey:@"id"])) [boundAtStatement addObject:[bg objectForKey:@"id"]];
            } else if ([subjectKind isEqualToString:@"SOURCE_CLASS"]) {
                if (![statementDisposition isEqualToString:@"UNAVAILABLE_IN_SCOPE"])
                    return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"a source-class disposition statement is UNAVAILABLE_IN_SCOPE.");
                /* A3 R3 (G3): the source class need not first be recorded NOT_AVAILABLE in source coverage (was refused) */
            } else {
                return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"subject_kind is HYPOTHESIS or SOURCE_CLASS.");
            }
            NSEnumerator *sge=[statementGapIDs objectEnumerator]; NSString *sgid=nil;
            while ((sgid=[sge nextObject])!=nil) {
                BOOL known=NO; NSEnumerator *nge=[normalGaps objectEnumerator]; NSDictionary *ng=nil;
                while ((ng=[nge nextObject])!=nil) if ([[ng objectForKey:@"id"] isEqualToString:sgid]) { known=YES; break; }
                if (!known && [self retainedEvidenceGapWithIdentifier:sgid currentBreadth:prior]!=nil) known=YES;   /* A3 R3 (G3): any GAP-* ever issued (A1) */
                if (!known) return PCEOModelRefusal(@"EPISTEMIC_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"gap_ids names %@, which was never issued in this investigation.",sgid]);
            }
            [boundAtStatement sortUsingSelector:@selector(compare:)];
            NSString *statementID=PCEOIdentifier(@"DST",_investigationPath);
            if (statementID==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_DST", @"kind", @"DST"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
            [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"DST",statementID)];
            [normalStatements addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                statementID,@"id",subjectKind,@"subject_kind",subjectID,@"subject_id",statementDisposition,@"disposition",
                statementReason,@"reason",statementRefs,@"evidence_refs",statementGapIDs,@"gap_ids",boundAtStatement,@"bound_gap_ids_at_statement",nil]];
        }
    }

    /* DESIGN-02: an acquisition-route note on a gap is the model's assessment; no route-exhaustion evidence is minted from it. */

    NSString *identifier = nil;
    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"",@"breadthReconciliationIdentifier",normalCoverage,@"sourceCoverage",normalGaps,@"evidenceGaps",
        strategicFrontierIdentifierAtReconciliation,@"strategicFrontierIdentifierAtReconciliation",
        reason,@"reason",(creator != nil ? creator : @"unknown"),@"creator",[NSDate date],@"createdAt",nil];
    if ([normalStatements count]>0U) [record setObject:normalStatements forKey:@"dispositionStatements"];   /* G5C14b R-C1 */
    /* COMMITTED_BREADTH_HISTORY: exact committed predecessor. */
    [record setObject:(PCEONonEmptyString([prior objectForKey:@"breadthReconciliationIdentifier"])
            ? [prior objectForKey:@"breadthReconciliationIdentifier"] : @"")
               forKey:@"priorBreadthReconciliationIdentifier"];
    NSString *priorStrategicBasis=([prior objectForKey:@"strategicFrontierIdentifierAtReconciliation"]!=nil
        ? [prior objectForKey:@"strategicFrontierIdentifierAtReconciliation"] : @"");
    if (prior!=nil && ![priorStrategicBasis isEqualToString:@"NO_STRATEGIC_FRONTIER"])
        return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"BREADTH_STRATEGIC_BASIS_READABLE",
            PCEOFacts(@"BREADTH_RETRY_BASIS", @"strategic_id", priorStrategicBasis), @"The prior breadth has an unsupported strategic basis.");
    BOOL sameStrategicBasisAsPrior=(prior!=nil && [priorStrategicBasis isEqualToString:strategicFrontierIdentifierAtReconciliation]);
    /* MATERIAL_AVENUE_GAP_BINDING: a binding-only delta is a real
       (non-scientific) authority change and must be committed. */
    BOOL sameBindingAsPrior=(prior!=nil &&
        [PCEOMaterialAvenueBindingFingerprintForRecord(record) isEqualToString:PCEOMaterialAvenueBindingFingerprintForRecord(prior)]);
    /* Authored content and material/strategic bindings define an exact retry. */
    BOOL sameAuthoredContent=(prior!=nil && [PCEOCanonicalAuthoredContent(record) isEqual:PCEOCanonicalAuthoredContent(prior)]);
    changedWitness=PCEOChangedNamedWitness(witnesses);
    if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
        [self noteAuthorityReadFailureAtPath:(changedWitness!=nil ? changedWitness : [self controlPath]) what:@"breadth authority changed before publication"];
        if ([claimPaths count]>0U) return PCEOHostFaultWithMutation(@"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE", [NSDictionary dictionaryWithObjectsAndKeys:@"BREADTH_PRIOR_AUTHORITY_CHANGED",@"stage",claimPaths,@"known_identity_claim_paths",[self authorityReadFailure],@"authority_read_failure",nil], PC_MUT_UNKNOWN, nil, @"Breadth authority changed; identity claims remain reserved.");
        return [self authorityReadFailureResult];
    }
    NSArray *priorPosition=(prior!=nil ? PCEOBreadthPositionParts(prior) : nil), *position=PCEOBreadthPositionParts(record);
    if (!PCEOPositionPartsValid(position) || (prior!=nil && !PCEOPositionPartsValid(priorPosition)))
        return PCEOPositionComparisonUnavailable(@"BREADTH_POSITION_COMPARISON",claimPaths);
    if (prior!=nil && sameBindingAsPrior && sameAuthoredContent && sameStrategicBasisAsPrior) {
        NSMutableDictionary *noChange=[NSMutableDictionary dictionaryWithDictionary:prior];
        [noChange setObject:[NSNumber numberWithBool:YES] forKey:@"no_change"];
        [noChange setObject:@"SAME" forKey:@"gap_resolution_development"];
        return PCEOResult(@"reconcile_investigation_breadth",PCEOWithPositionChange(noChange,PCEC_POSITION_UNCHANGED));
    }
    pcec_position_change breadthPosition=PCEOPositionChangeForParts([prior isKindOfClass:[NSDictionary class]],NO,priorPosition,position);
    if (breadthPosition==PCEC_POSITION_UNKNOWN)
        return PCEOPositionComparisonUnavailable(@"BREADTH_POSITION_COMPARISON",claimPaths);
    identifier = PCEOIdentifier(@"BREADTH",_investigationPath);
    if (identifier==nil) return PCEOHostFault(@"IDENTITY_RESERVATION_FAILED", @"IDENTITY_RESERVED", PCEOFacts(@"MINT_BREADTH", @"kind", @"BREADTH"), @"The Orchestrator could not reserve a canonical identifier in its durable namespace.");
    [claimPaths addObject:PCEOIdentityClaimPath(_investigationPath,@"BREADTH",identifier)];
    [record setObject:identifier forKey:@"breadthReconciliationIdentifier"];
    if (![self writeRecord:record identifier:identifier root:[self rootNamed:@"BreadthReconciliations"]]) {
        NSArray *failedRecords=nil;
        int failedMutation=[self mutationAfterFailedRecord:identifier root:[self rootNamed:@"BreadthReconciliations"] prior:nil records:&failedRecords];   /* computed before the call: argument order is unspecified */
        return PCEOHostFaultWithMutation(@"EPISTEMIC_HOST_OPERATION_FAILED", @"INVESTIGATION_BREADTH_RECONCILIATION_DURABLE", PCEOFacts(@"BREADTH_RECORD", @"breadth_reconciliation_id", identifier),
            failedMutation, failedRecords, @"Could not retain investigation breadth reconciliation.");
    }
    changedWitness=PCEOChangedNamedWitness(witnesses);
    if (changedWitness!=nil || pc_df_confirm_parent_directory([[self controlPath] fileSystemRepresentation])!=0 || ![controlBytes isEqualToData:PCEOReadBoundRegularFile([self controlPath])]) {
        return PCRefusalWithExtras(PCEOHostFaultWithMutation(@"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED", @"CURRENT_AUTHORITY_POINTER_DURABLE", [NSDictionary dictionaryWithObjectsAndKeys:@"BREADTH_CONTROL_CHANGED",@"stage",identifier,@"retained_identifier",claimPaths,@"known_identity_claim_paths",nil], PC_MUT_UNKNOWN, nil, @"The current authority changed or could not be confirmed; the written record and identity claims are retained for reconciliation."), [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"retry_safe",identifier,@"retained_identifier",nil]);
    }
    NSMutableDictionary *control = [NSMutableDictionary dictionaryWithDictionary:initialControl];
    [control setObject:identifier forKey:@"currentBreadthReconciliationIdentifier"];
    /* RC582 SCIENTIFIC_POSITION: this record against the breadth in force before the call (RC583 P3: counted in this write) */
    { NSDictionary *failure = [self commitPointerControl:control identifier:identifier root:[self rootNamed:@"BreadthReconciliations"] stage:@"BREADTH_CONTROL_PERSISTENCE_FAILED"];
      if (failure != nil) return failure; }
    NSString *gapDevelopment=@"SAME";
    {
        for (NSDictionary *gap in normalGaps) {
            if (![[gap objectForKey:@"status"] isEqual:@"RESOLVED"]) continue;
            NSString *gapID=[gap objectForKey:@"id"];
            for (NSDictionary *previous in priorGaps) {
                if ([[previous objectForKey:@"id"] isEqual:gapID] && ![[previous objectForKey:@"status"] isEqual:@"RESOLVED"]) {
                    if (PCEpistemicGapResolutionUncited(gap)) break;
                    if ([self gapResolutionAuthorityCurrent:gap]) gapDevelopment=@"NEW";
                    else gapDevelopment=@"UNKNOWN";
                    break;
                }
            }
            if ([gapDevelopment isEqual:@"UNKNOWN"]) break;
        }
    }
    NSMutableDictionary *outcome=[NSMutableDictionary dictionaryWithDictionary:PCEOWithPositionChange(record,breadthPosition)];
    [outcome setObject:gapDevelopment forKey:@"gap_resolution_development"];
    return PCEOResult(@"reconcile_investigation_breadth",outcome);
}

/* Retained model-authored breadth entry, including declared partial commits. */
- (NSDictionary *)reconcileInvestigationBreadthForOrigin:(PCEOSubmissionOrigin)origin
                                         sourceCoverage:(NSArray *)sourceCoverage
                                           evidenceGaps:(NSArray *)evidenceGaps
                                                 reason:(NSString *)reason
                                                creator:(NSString *)creator
{
    unsigned int ledgerBefore=[[_ledger declaredScientificCommitsSnapshot] count];
    unsigned int ownBefore=[_declaredScientificCommits count];
    NSDictionary *result=[self reconcileInvestigationBreadthWithSourceCoverage:sourceCoverage evidenceGaps:evidenceGaps
        reason:reason creator:creator];
    NSMutableArray *committed;
    NSArray *ledgerNow;
    int provenance;
    (void)origin;
    if ([[result objectForKey:@"ok"] boolValue]) {
        NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:result];
        NSDictionary *payload=[result objectForKey:@"result"];
        if ([payload isKindOfClass:[NSDictionary class]]) [view setObject:[self breadthRecordWithLoaderAttributionWarnings:payload] forKey:@"result"];
        return view;
    }
    provenance=PCRefusalProvenanceOf(result);
    committed=[NSMutableArray array];
    ledgerNow=[_ledger declaredScientificCommitsSnapshot];
    if ([ledgerNow count]>ledgerBefore) [committed addObjectsFromArray:[ledgerNow subarrayWithRange:NSMakeRange(ledgerBefore,[ledgerNow count]-ledgerBefore)]];
    if ([_declaredScientificCommits count]>ownBefore)
        [committed addObjectsFromArray:[_declaredScientificCommits subarrayWithRange:NSMakeRange(ownBefore,[_declaredScientificCommits count]-ownBefore)]];
    if (provenance==PC_PROV_HOST) {
        if ([committed count]==0U || PCRefusalMutationOf(result)!=PC_MUT_NONE) return result;
        return PCRefusalHostWithMutation([result objectForKey:@"emitter"], [result objectForKey:@"code"], [result objectForKey:@"invariant"],
            [result objectForKey:@"host_facts"], PC_MUT_DECLARED, committed, PCEOMessageOf(result));
    }
    if ([committed count]>0U && PCRefusalMutationOf(result)==PC_MUT_NONE) {
        /* A.3: the model refusal follows durable route-exhaustion authority minted earlier in this call */
        return PCRefusalWithExtras(PCEODeclaredRefusal([result objectForKey:@"code"], provenance, PCRefusalDispositionOf(result), committed,
                PCEOMessageOf(result)), result);
    }
    return result;
}

- (void)setPendingBreadthDispositionStatements:(NSArray *)dispositionStatements
{
    if (dispositionStatements == _pendingBreadthDispositionStatements) return;
    [_pendingBreadthDispositionStatements release];
    _pendingBreadthDispositionStatements = [dispositionStatements retain];
}

/* Conservative fence. It captures only monotonic ledger mutation
 * ordinals/status, never mtime/updatedAt. This intentionally permits a false
 * REVALIDATE for unrelated ledger change rather than a false TRUSTED while
 * per-edge relevance invalidation is still being qualified. */
- (NSArray *)unresolvedMaterialGapIdentifiersForTestContract:(NSString *)testContractIdentifier
{
    NSMutableArray *out=[NSMutableArray array]; NSMutableDictionary *named=[NSMutableDictionary dictionary];
    if ([testContractIdentifier isKindOfClass:[NSString class]] && [testContractIdentifier length]==0U && [self authorityReadFailure]==nil) return out;
    NSDictionary *test=(PCEONonEmptyString(testContractIdentifier) ? [self testRecord:testContractIdentifier] : nil);
    id raw=[test objectForKey:@"hypothesisIdentifiers"];
    NSArray *hypotheses=([raw isKindOfClass:[NSArray class]] ? PCEONormalisedStringArray(raw) : nil);
    if (![test isKindOfClass:[NSDictionary class]] || hypotheses==nil || [self authorityReadFailure]!=nil) {
        if ([self authorityReadFailure]==nil) [self noteAuthorityReadFailureAtPath:[self rootNamed:@"TestContracts"] what:@"user-test contract or its hypothesis association is unavailable"];
        return nil;
    }
    for (NSString *identifier in hypotheses) if ([self latestHypothesisRecord:identifier]==nil || [self authorityReadFailure]!=nil) {
        if ([self authorityReadFailure]==nil) [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"] what:@"user-test associated hypothesis is unavailable"];
        return nil;
    }
    if ([self loadControlWithRecords:named witnesses:nil reconciliationBytes:NULL controlBytes:NULL]==nil || [self authorityReadFailure]!=nil) return nil;
    NSDictionary *breadth=[named objectForKey:@"currentBreadthReconciliationIdentifier"];
    NSArray *gaps=(breadth!=nil ? [breadth objectForKey:@"evidenceGaps"] : [NSArray array]);
    if (![gaps isKindOfClass:[NSArray class]]) { [self noteAuthorityReadFailureAtPath:[self rootNamed:@"BreadthReconciliations"] what:@"user-test gap authority is malformed"]; return nil; }
    for (NSDictionary *gap in gaps) {
        if (![gap isKindOfClass:[NSDictionary class]]) { [self noteAuthorityReadFailureAtPath:[self rootNamed:@"BreadthReconciliations"] what:@"user-test gap authority is malformed"]; return nil; }
        if (![[gap objectForKey:@"material"] boolValue]) continue;
        NSArray *bound=PCEONormalisedStringArray([gap objectForKey:@"hypothesis_ids"]); BOOL intersects=NO;
        if (bound==nil) { [self noteAuthorityReadFailureAtPath:[self rootNamed:@"BreadthReconciliations"] what:@"user-test gap association is malformed"]; return nil; }
        for (NSString *identifier in hypotheses) if ([bound containsObject:identifier]) { intersects=YES; break; }
        if (!intersects || [[[[gap objectForKey:@"status"] description] uppercaseString] isEqual:@"ABANDONED"]) continue;
        BOOL current=[self gapResolutionAuthorityCurrent:gap];
        if ([self authorityReadFailure]!=nil) return nil;
        if (current) continue;
        if (!PCEONonEmptyString([gap objectForKey:@"id"])) { [self noteAuthorityReadFailureAtPath:[self rootNamed:@"BreadthReconciliations"] what:@"user-test gap identity is malformed"]; return nil; }
        [out addObject:[gap objectForKey:@"id"]];
    }
    [out sortUsingSelector:@selector(compare:)];
    return out;
}

/* G5C14b R-C4: a materiality demotion basis {reason, evidence_refs}: a reason and at least one evidence reference, every
 * one current (PCEIDemotionBasisAdmissible).  Returns the canonical basis or nil. */
- (NSDictionary *)validatedDemotionBasis:(id)raw
{
    if (![raw isKindOfClass:[NSDictionary class]]) return nil;
    NSString *reason=([[raw objectForKey:@"reason"] isKindOfClass:[NSString class]] ? [raw objectForKey:@"reason"] : nil);
    NSArray *refs=PCEONormalisedStringArray([raw objectForKey:@"evidence_refs"]);
    BOOL allCurrent=(refs!=nil && [refs count]>0U && [self evidenceReferencesAllCurrent:refs]);
    if (!PCEIDemotionBasisAdmissible(PCEONonEmptyString(reason)?1:0, (unsigned int)(refs!=nil?[refs count]:0U), allCurrent?1:0))
        return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:reason,@"reason",refs,@"evidence_refs",nil];
}

/* G5C14b R-C4: every recorded demotion (source classes and gaps), for the closure record. */
- (NSArray *)materialityDemotionsInBreadth:(NSDictionary *)breadth
{
    NSMutableArray *out=[NSMutableArray array];
    NSArray *coverage=[breadth objectForKey:@"sourceCoverage"];
    NSEnumerator *e=([coverage isKindOfClass:[NSArray class]] ? [coverage objectEnumerator] : nil); NSDictionary *item=nil;
    while ((item=[e nextObject])!=nil)
        if ([[item objectForKey:@"demotion_basis"] isKindOfClass:[NSDictionary class]])
            [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"SOURCE_CLASS",@"subject_kind",
                ([item objectForKey:@"source_class"]?:@""),@"subject_id",([[item objectForKey:@"material"] boolValue]?@"REPROMOTED":@"DEMOTED"),@"state",[item objectForKey:@"demotion_basis"],@"demotion_basis",nil]];
    NSArray *gaps=[breadth objectForKey:@"evidenceGaps"];
    e=([gaps isKindOfClass:[NSArray class]] ? [gaps objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil)
        if ([[item objectForKey:@"demotion_basis"] isKindOfClass:[NSDictionary class]])
            [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"GAP",@"subject_kind",
                ([item objectForKey:@"id"]?:@""),@"subject_id",([[item objectForKey:@"material"] boolValue]?@"REPROMOTED":@"DEMOTED"),@"state",[item objectForKey:@"demotion_basis"],@"demotion_basis",nil]];
    NSArray *frontier=[[self currentEpistemicReconciliationRecord] objectForKey:@"nextFrontierEntries"];
    e=([frontier isKindOfClass:[NSArray class]] ? [frontier objectEnumerator] : nil);
    while ((item=[e nextObject])!=nil)
        if ([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"demotionBasis"] isKindOfClass:[NSDictionary class]])
            [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"NEXT_FRONTIER",@"subject_kind",
                ([item objectForKey:@"frontierEntryIdentifier"]?:@""),@"subject_id",@"DEMOTED",@"state",[item objectForKey:@"demotionBasis"],@"demotion_basis",nil]];
    return out;
}

/* Show evidence currency alongside authored dispositions; currency does not reopen a hypothesis. */
- (NSArray *)withdrawnBasisListingForBreadth:(NSDictionary *)breadth
{
    NSMutableArray *out=[NSMutableArray array];
    NSArray *gaps=[breadth objectForKey:@"evidenceGaps"];
    NSEnumerator *e=([gaps isKindOfClass:[NSArray class]] ? [gaps objectEnumerator] : nil); NSDictionary *gap=nil;
    while ((gap=[e nextObject])!=nil)
        if ([gap isKindOfClass:[NSDictionary class]] && [[gap objectForKey:@"material"] boolValue] &&
            [self gapResolutionAuthorityWithdrawn:gap])
            [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"RESOLUTION_BASIS_WITHDRAWN",@"kind",
                ([gap objectForKey:@"id"]?:@""),@"identifier",
                @"binary_lab_qualify_verification_basis,binary_lab_reconcile_investigation_breadth",@"satisfiers",nil]];
    NSMutableSet *hypothesisIDs=[NSMutableSet set];
    for (NSDictionary *item in [self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]]) {
        id hid=[item objectForKey:@"hypothesisIdentifier"];
        if (PCEONonEmptyString(hid)) [hypothesisIDs addObject:hid];
    }
    for (NSString *hid in [[hypothesisIDs allObjects] sortedArrayUsingSelector:@selector(compare:)]) {
        NSDictionary *latest=[self latestHypothesisRecord:hid];
        NSString *maturity=[[[latest objectForKey:@"maturity"] description] uppercaseString];
        if ([maturity isEqualToString:@"SUPERSEDED"] || [maturity isEqualToString:@"DISPROVED"]) {
            NSArray *refs=PCEONormalisedStringArray([latest objectForKey:@"evidenceReferences"]);
            NSMutableArray *unestablished=[NSMutableArray array];
            for (NSString *ref in refs) if (![_ledger evidenceIdentifierHasCurrentDerivedAuthority:ref]) [unestablished addObject:ref];
            if (refs==nil || [unestablished count]>0U)
                [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"HYPOTHESIS_RETIREMENT_EVIDENCE_UNESTABLISHED",@"kind",hid,@"identifier",
                    maturity,@"retired_maturity",(refs?:[NSArray array]),@"evidence_references",unestablished,@"unestablished_evidence_references",
                    [NSNumber numberWithBool:refs!=nil],@"evidence_references_readable",nil]];
        }
    }
    return out;
}

/* =========================================================================
 * G5C7 CONSEQUENCE_PROPAGATION.  Host readers that gather deterministic facts
 * for PCEpistemicConsequenceCore.  No rule is decided here.
 * ========================================================================= */
- (void)invalidateInterpretationView
{
    [_interpretationView release]; _interpretationView=nil; _interpretationViewCount=0U;
}

- (void)advanceInterpretationViewWithRecord:(NSDictionary *)record identifier:(NSString *)identifier root:(NSString *)root
{
    if (_interpretationView==nil) return;
    NSArray *files=PCEORecordDirectoryListing(root); unsigned int count=0U;
    for (NSString *file in files) if (PCEOIsAuthorityRecordName(file)) count++;
    NSString *path=PCEOExistingRetainedPlistPath(root,identifier);
    NSDictionary *actual=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
    NSString *scope=[actual objectForKey:@"frameworkIdentifier"], *evidence=[actual objectForKey:@"evidenceIdentifier"];
    NSDictionary *prior=([scope isKindOfClass:[NSString class]] && PCEONonEmptyString(evidence) ? [[_interpretationView objectForKey:scope] objectForKey:evidence] : nil);
    unsigned int ordinal=0U, previous=0U;
    BOOL sameFields=(actual!=nil);
    for (NSString *key in [NSArray arrayWithObjects:@"interpretationIdentifier",@"frameworkIdentifier",@"evidenceIdentifier",@"interpretationOrdinal",@"effect",@"relevance",nil]) { id a=[actual objectForKey:key], b=[record objectForKey:key]; if (!((a==nil && b==nil) || [a isEqual:b])) { sameFields=NO; break; } }
    BOOL valid=(files!=nil && count==_interpretationViewCount+1U && sameFields && [[actual objectForKey:@"interpretationIdentifier"] isEqual:identifier] && [scope isKindOfClass:[NSString class]] && PCEONonEmptyString(evidence) && PCEOPositiveOrdinal([actual objectForKey:@"interpretationOrdinal"],&ordinal) && (prior==nil || PCEOPositiveOrdinal([prior objectForKey:@"interpretationOrdinal"],&previous)) && ordinal==previous+1U);
    if (!valid) { [self invalidateInterpretationView]; return; }
    NSMutableDictionary *next=[NSMutableDictionary dictionaryWithDictionary:_interpretationView];
    NSMutableDictionary *scopeNext=[NSMutableDictionary dictionaryWithDictionary:([next objectForKey:scope]?:[NSDictionary dictionary])], *fields=[NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"interpretationIdentifier",@"frameworkIdentifier",@"evidenceIdentifier",@"interpretationOrdinal",@"effect",@"relevance",nil]) { id value=[actual objectForKey:key]; if(value!=nil) [fields setObject:value forKey:key]; }
    [scopeNext setObject:fields forKey:evidence]; [next setObject:scopeNext forKey:scope];
    [_interpretationView release]; _interpretationView=[next copy]; _interpretationViewCount=count;
}

/* Projection fields alone; evidence authority is evaluated on each call. */
- (NSDictionary *)contradictionInterpretationViewWithReason:(NSString **)reason
{
    if (reason!=NULL) *reason=nil;
    NSString *root=[self rootNamed:@"EvidenceInterpretations"];
    NSArray *files=PCEORecordDirectoryListing(root);
    if (files==nil) { [self noteAuthorityReadFailureAtPath:root what:@"record directory is present but unreadable"]; if(reason)*reason=@"OWNER_READ_FAILURE_LATCHED"; return nil; }
    unsigned int count=0U; for (NSString *file in files) if (PCEOIsAuthorityRecordName(file)) count++;
    if (_interpretationView!=nil && count!=_interpretationViewCount) [self invalidateInterpretationView];
    if (_interpretationView!=nil) {
        BOOL changed=NO;
        for (NSDictionary *scope in [_interpretationView allValues]) {
            for (NSDictionary *known in [scope allValues]) {
                NSString *identifier=[known objectForKey:@"interpretationIdentifier"];
                NSString *path=PCEOExistingRetainedPlistPath(root,identifier);
                NSDictionary *actual=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
                for (NSString *key in [NSArray arrayWithObjects:@"interpretationIdentifier",@"frameworkIdentifier",@"evidenceIdentifier",@"interpretationOrdinal",@"effect",@"relevance",nil]) {
                    id a=[actual objectForKey:key], b=[known objectForKey:key];
                    if (actual==nil || !((a==nil && b==nil) || [a isEqual:b])) { changed=YES; break; }
                }
                if (changed) break;
            }
            if (changed) break;
        }
        if (changed) [self invalidateInterpretationView];
    }
    if (_interpretationView==nil) {
        NSArray *records=[self plistRecordsAtRoot:root];
        NSMutableDictionary *grouped=[NSMutableDictionary dictionary], *latest=[NSMutableDictionary dictionary];
        for (NSDictionary *record in records) {
            id scope=[record objectForKey:@"frameworkIdentifier"];
            if (![scope isKindOfClass:[NSString class]]) { if(reason)*reason=@"INTERPRETATION_FRAMEWORK_MALFORMED"; return nil; }
            NSMutableArray *group=[grouped objectForKey:scope];
            if (group==nil) { group=[NSMutableArray array]; [grouped setObject:group forKey:scope]; }
            [group addObject:record];
        }
        if ([self authorityReadFailure]!=nil) { if(reason)*reason=@"OWNER_READ_FAILURE_LATCHED"; return nil; }
        for (NSString *scope in [[grouped allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
            BOOL ambiguous=NO;
            NSDictionary *selected=[self latestInterpretationsForFramework:scope records:[grouped objectForKey:scope] ambiguous:&ambiguous ambiguousEvidence:nil];
            if (ambiguous || selected==nil) { if(reason)*reason=@"INTERPRETATION_LATEST_AMBIGUOUS"; return nil; }
            NSMutableDictionary *projection=[NSMutableDictionary dictionary];
            for (NSString *evidence in selected) {
                NSDictionary *record=[selected objectForKey:evidence];
                if (!PCEONonEmptyString([record objectForKey:@"interpretationIdentifier"])) { if(reason)*reason=@"INTERPRETATION_WITHOUT_IDENTIFIER"; return nil; }
                NSMutableDictionary *fields=[NSMutableDictionary dictionary];
                for (NSString *key in [NSArray arrayWithObjects:@"interpretationIdentifier",@"frameworkIdentifier",@"evidenceIdentifier",@"interpretationOrdinal",@"effect",@"relevance",nil]) { id value=[record objectForKey:key]; if(value!=nil) [fields setObject:value forKey:key]; }
                [projection setObject:fields forKey:evidence];
            }
            [latest setObject:projection forKey:scope];
        }
        _interpretationView=[latest copy]; _interpretationViewCount=count;
    }
    return _interpretationView;
}

- (NSDictionary *)interpretationRecordForProjectionIdentifier:(NSString *)identifier
{
    NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"EvidenceInterpretations"],identifier);
    NSDictionary *record=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
    return ([[record objectForKey:@"interpretationIdentifier"] isEqual:identifier] ? record : nil);
}

- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence
{
    return [self latestInterpretationsForFramework:frameworkIdentifier records:[self plistRecordsAtRoot:[self rootNamed:@"EvidenceInterpretations"]] ambiguous:ambiguous ambiguousEvidence:ambiguousEvidence];
}

- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier records:(NSArray *)records ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence
{
    NSMutableDictionary *grouped=[NSMutableDictionary dictionary];
    NSMutableDictionary *latest=[NSMutableDictionary dictionary];
    if (ambiguous!=NULL) *ambiguous=NO;
    if (![frameworkIdentifier isKindOfClass:[NSString class]]) frameworkIdentifier=@"";   /* SO-01 / C3: "" reads the framework-less interpretations */
    NSEnumerator *e=[records objectEnumerator]; NSDictionary *r=nil;
    while((r=[e nextObject])!=nil) {
        if (![[r objectForKey:@"frameworkIdentifier"] isEqualToString:frameworkIdentifier]) continue;
        NSString *evidenceIdentifier=[r objectForKey:@"evidenceIdentifier"];
        if (!PCEONonEmptyString(evidenceIdentifier)) continue;
        NSMutableArray *group=[grouped objectForKey:evidenceIdentifier];
        if (group==nil) { group=[NSMutableArray array]; [grouped setObject:group forKey:evidenceIdentifier]; }
        [group addObject:r];
    }
    NSEnumerator *ge=[grouped keyEnumerator]; NSString *evidenceIdentifier=nil;
    while((evidenceIdentifier=[ge nextObject])!=nil) {
        NSArray *group=[grouped objectForKey:evidenceIdentifier];
        unsigned int count=(unsigned int)[group count], i=0U;
        BOOL failAllocation=PC_FAULT_FAILS("EPISTEMIC.INTERPRETATION_ORDER_ALLOC");
        unsigned int *ordinals=(failAllocation ? NULL : (unsigned int *)calloc((size_t)count,sizeof(unsigned int)));
        int *present=(failAllocation ? NULL : (int *)calloc((size_t)count,sizeof(int)));
        int groupAmbiguous=0, index=-1;
        if (ordinals!=NULL && present!=NULL) {
            for (i=0U; i<count; i++) {
                id ordinal=[[group objectAtIndex:i] objectForKey:@"interpretationOrdinal"];
                present[i]=(PCEOPositiveOrdinal(ordinal,&ordinals[i]) ? 1 : 0);
            }
            index=PCEISelectLatestOrdinal(ordinals,present,count,&groupAmbiguous);
        } else {
            groupAmbiguous=1;
        }
        free(ordinals); free(present);
        if (index<0) { if (ambiguous!=NULL) *ambiguous=YES; [ambiguousEvidence addObject:evidenceIdentifier]; continue; }
        [latest setObject:[group objectAtIndex:(unsigned int)index] forKey:evidenceIdentifier];
    }
    return latest;
}

- (NSString *)resolvedVerdictNameForGap:(NSDictionary *)gap
{
    /* The host verdict of a material gap: only a current typed resolution
     * settles a proposition; NONDISCRIMINATING and non-verdict dispositions
     * settle nothing. */
    if (![gap isKindOfClass:[NSDictionary class]] || ![[gap objectForKey:@"material"] boolValue]) return @"NONE";
    if (![self gapResolutionAuthorityCurrent:gap]) return @"NONE";
    NSDictionary *basis=([[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
    NSString *disposition=([[basis objectForKey:@"disposition"] isKindOfClass:[NSString class]] ? [[basis objectForKey:@"disposition"] uppercaseString] : @"");
    pcei_verdict assertion=PCEI_VERDICT_NONE;
    if ([disposition isEqualToString:@"DISPOSITIVE_EVIDENCE"]) {
        BOOL conflicting=NO;
        NSEnumerator *re=[PCEONormalisedStringArray([basis objectForKey:@"evidence_refs"]) objectEnumerator]; NSString *ref=nil;
        while((ref=[re nextObject])!=nil) {
            NSDictionary *evidence=[_ledger evidenceForIdentifier:ref];
            NSDictionary *details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [evidence objectForKey:@"details"] : nil);
            if (![[[evidence objectForKey:@"kind"] description] isEqualToString:@"VERIFICATION_BASIS"] ||
                ![[details objectForKey:@"origin_gap_id"] isEqual:[gap objectForKey:@"id"]]) continue;
            NSString *asserted=[[[details objectForKey:@"authority_resolution_assertion"] description] uppercaseString];
            pcei_verdict v=([asserted isEqualToString:@"AFFIRM_PROPOSITION"] ? PCEI_VERDICT_AFFIRM :
                ([asserted isEqualToString:@"FALSIFY_PROPOSITION"] ? PCEI_VERDICT_FALSIFY : PCEI_VERDICT_NONE));
            if (v==PCEI_VERDICT_NONE) continue;
            if (assertion!=PCEI_VERDICT_NONE && assertion!=v) conflicting=YES;
            assertion=v;
        }
        if (conflicting) return @"CONFLICT";
    }
    return [NSString stringWithUTF8String:PCEIVerdictName(PCEIResolvedVerdictForDisposition([disposition UTF8String],assertion))];
}

- (NSDictionary *)reprojectHypothesisRevision:(NSString *)revisionIdentifier hypothesis:(NSString *)hypothesisIdentifier
{
    NSDictionary *record=[self retainedHypothesisRevision:revisionIdentifier hypothesis:hypothesisIdentifier];
    NSDictionary *latest=[self latestHypothesisRecord:hypothesisIdentifier];
    if (![record isKindOfClass:[NSDictionary class]] || ![[latest objectForKey:@"revisionIdentifier"] isEqual:revisionIdentifier] || ![record isEqual:latest])
        return PCEOAuthorityCommittedError(@"The retained hypothesis revision could not be confirmed as the current projection owner.", @"HYPOTHESIS_LEDGER_PROJECTION_ILLEGAL", revisionIdentifier);
    return [self projectHypothesisRecordIntoLedger:record successorHypothesisIdentifier:[record objectForKey:@"successorHypothesisIdentifier"] creator:[record objectForKey:@"creator"]];
}

- (NSDictionary *)projectHypothesisRecordIntoLedger:(NSDictionary *)record
                      successorHypothesisIdentifier:(NSString *)successorHypothesisIdentifier
                                            creator:(NSString *)creator
{
    /* D1: apply PCECLedgerProjectionStep; a failure leaves the retained HREV
     * authoritative and is returned as an authority-committed error (Rev6 V6 EP-03: no closure check reports the divergence; the
     * 33-obligation closure is retired, so the message names only what is true). */
    BOOL known=NO; PCEHypothesisMaturity m=PCEOMaturityValue([record objectForKey:@"maturity"],&known);
    NSString *stateID=[record objectForKey:@"ledgerStateItemIdentifier"];
    NSString *revisionID=[record objectForKey:@"revisionIdentifier"];
    NSUInteger recordsBefore=[[_ledger declaredScientificCommitsSnapshot] count], pathsBefore=[[_ledger declaredDerivedPathsSnapshot] count];
    NSDictionary *state=(PCEONonEmptyString(stateID) ? [_ledger stateItemForIdentifier:stateID] : nil);
    NSDictionary *metadata=[state objectForKey:@"claimMetadata"];
    if (![[metadata objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"] ||
        ![[metadata objectForKey:@"hypothesis_identifier"] isEqual:[record objectForKey:@"hypothesisIdentifier"]] ||
        ![[state objectForKey:@"claim"] isEqual:[record objectForKey:@"claim"]])
        return PCEOProjectionFailureWithEffects(_ledger,nil,revisionID,recordsBefore,pathsBefore);
    NSString *ledgerStatus=[_ledger currentStatusForStateItemIdentifier:stateID];
    int publication=(ledgerStatus==nil ? [_ledger stateItemPublication:stateID] : 1);
    if (ledgerStatus==nil && publication==1) ledgerStatus=[_ledger currentStatusForStateItemIdentifier:stateID];
    const char *projected=(known ? PCECLedgerStatusForMaturity(m) : NULL);
    if (publication<0) return PCEOProjectionFailureWithEffects(_ledger,nil,revisionID,recordsBefore,pathsBefore);
    if (known && ledgerStatus==nil && publication==0) {
        NSArray *evidence=PCEONormalisedStringArray([record objectForKey:@"evidenceReferences"]);
        NSArray *origins=PCEONormalisedStringArray([record objectForKey:@"originEvidenceReferences"]);
        if ([[metadata objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"] &&
            [[metadata objectForKey:@"hypothesis_identifier"] isEqual:[record objectForKey:@"hypothesisIdentifier"]] &&
            [[state objectForKey:@"claim"] isEqual:[record objectForKey:@"claim"]] && evidence!=nil && origins!=nil) {
            NSMutableArray *refs=[NSMutableArray arrayWithArray:evidence];
            for (NSString *ref in origins)
                if (![refs containsObject:ref]) [refs addObject:ref];
            NSDictionary *initial=[_ledger publishInitialTransitionForStateItem:stateID status:@"HYPOTHESIS" evidenceReferences:refs creator:creator reason:[record objectForKey:@"reason"] error:NULL];
            if (![[initial objectForKey:@"ok"] boolValue]) return PCEOProjectionFailureWithEffects(_ledger,initial,revisionID,recordsBefore,pathsBefore);
            ledgerStatus=[_ledger currentStatusForStateItemIdentifier:stateID];
            PC_FAULT_POINT("M09.Q2.PROJECTION_BETWEEN_TRANSITIONS");
        }
    }
    pcec_projection_step step=((known && ledgerStatus!=nil) ? PCECLedgerProjectionStep([ledgerStatus UTF8String],projected) : PCEC_PROJECTION_ILLEGAL);
    NSString *successorState=nil;
    if (m==PCE_HYPOTHESIS_SUPERSEDED)
        successorState=[[self latestHypothesisRecord:successorHypothesisIdentifier] objectForKey:@"ledgerStateItemIdentifier"];
    /* Audit LEDGER-W2-01: a consistent status is not enough; the revision's evidence and successor must be the ledger's too. */
    if (step==PCEC_PROJECTION_CONSISTENT && [self hypothesisLedgerFactsForState:stateID matchRecord:record successorState:successorState]) return nil;
    /* The status already agrees (a compatible SUPPORTED or VERIFIED strength stays as it is): only the facts are written, under the
     * ledger's own current status. */
    NSString *factsOnlyStatus=nil;
    if (step==PCEC_PROJECTION_CONSISTENT) { factsOnlyStatus=ledgerStatus; step=PCEC_PROJECTION_TRANSITION; }
    if (!known || ledgerStatus==nil || (m==PCE_HYPOTHESIS_SUPERSEDED && !PCEONonEmptyString(successorState)))
        return PCEOProjectionFailureWithEffects(_ledger,nil,revisionID,recordsBefore,pathsBefore);
    /* The retained revision owns the target; a retired ledger projection must
     * first reopen, including when a direct ledger transition caused divergence. */
    if (([ledgerStatus isEqualToString:@"DISPROVED"] || [ledgerStatus isEqualToString:@"SUPERSEDED"]) &&
        PCECLedgerProjectionStep("REOPENED",projected)!=PCEC_PROJECTION_TRANSITION) {
        NSDictionary *reopen=[_ledger transitionStateItem:stateID toStatus:@"REOPENED"
            reason:[NSString stringWithFormat:@"Implicit reopening recorded by Pantheon: %@",([record objectForKey:@"reason"]?:@"")]
            evidenceReferences:[record objectForKey:@"evidenceReferences"] creator:creator successorIdentifier:nil error:NULL];
        if (![[reopen objectForKey:@"ok"] boolValue])
            return PCEOProjectionFailureWithEffects(_ledger,reopen,revisionID,recordsBefore,pathsBefore);
        ledgerStatus=[_ledger currentStatusForStateItemIdentifier:stateID];
        step=(ledgerStatus!=nil ? PCECLedgerProjectionStep([ledgerStatus UTF8String],projected) : PCEC_PROJECTION_ILLEGAL);
    } else if (([ledgerStatus isEqualToString:@"DISPROVED"] || [ledgerStatus isEqualToString:@"SUPERSEDED"]) &&
               PCECLedgerProjectionStep("REOPENED",projected)==PCEC_PROJECTION_TRANSITION) step=PCEC_PROJECTION_TRANSITION;
    if (step==PCEC_PROJECTION_CONSISTENT) return nil;
    if (step==PCEC_PROJECTION_ILLEGAL)
        return PCEOProjectionFailureWithEffects(_ledger,nil,revisionID,recordsBefore,pathsBefore);
    [_ledger setRecordsSameStatusProjectionChanges:YES];
    NSDictionary *transition=[_ledger transitionStateItem:stateID toStatus:(factsOnlyStatus!=nil ? factsOnlyStatus : [NSString stringWithUTF8String:projected])
        reason:[record objectForKey:@"reason"] evidenceReferences:[record objectForKey:@"evidenceReferences"]
        creator:creator successorIdentifier:successorState error:NULL];
    [_ledger setRecordsSameStatusProjectionChanges:NO];
    if (![[transition objectForKey:@"ok"] boolValue])
        return PCEOProjectionFailureWithEffects(_ledger,transition,revisionID,recordsBefore,pathsBefore);
    return nil;
}

- (int)hypothesisProjectionComplete:(NSString *)hypothesisIdentifier
{
    if (![self hypothesisMarkHolds:NO present:NULL]) return -1;
    NSDictionary *latest=[self latestHypothesisRecord:hypothesisIdentifier];
    if (latest==nil) return ([self authorityReadFailure]!=nil ? -1 : 0);
    NSDictionary *validated=[self retainedHypothesisRevision:[latest objectForKey:@"revisionIdentifier"] hypothesis:hypothesisIdentifier];
    if (validated==nil || ![validated isEqual:latest]) return -1;
    BOOL known=NO;
    PCEHypothesisMaturity maturity=PCEOMaturityValue([latest objectForKey:@"maturity"],&known);
    NSString *stateID=[latest objectForKey:@"ledgerStateItemIdentifier"];
    if (!known || !PCEONonEmptyString(stateID)) return -1;
    NSDictionary *state=[_ledger stateItemForIdentifier:stateID];
    NSDictionary *metadata=[state objectForKey:@"claimMetadata"];
    if (![[metadata objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"] ||
        ![[metadata objectForKey:@"hypothesis_identifier"] isEqual:hypothesisIdentifier] ||
        ![[state objectForKey:@"claim"] isEqual:[latest objectForKey:@"claim"]]) return -1;
    NSDictionary *snapshot=[_ledger readOnlyTransitionAuthoritySnapshot];
    if (snapshot==nil) return -1;
    NSString *status=[[[snapshot objectForKey:@"current"] objectForKey:stateID] objectForKey:@"status"];
    if (status==nil) return 0;
    if (PCECLedgerProjectionStep([status UTF8String],PCECLedgerStatusForMaturity(maturity))!=PCEC_PROJECTION_CONSISTENT) return 0;
    {   /* audit LEDGER-W2-01: the revision's evidence and successor are projected too */
        NSString *successorState=nil;
        if (maturity==PCE_HYPOTHESIS_SUPERSEDED)
            successorState=[[self latestHypothesisRecord:[latest objectForKey:@"successorHypothesisIdentifier"]] objectForKey:@"ledgerStateItemIdentifier"];
        return ([self hypothesisLedgerFactsForState:stateID matchRecord:latest successorState:successorState] ? 1 : 0);
    }
}

/* Audit LEDGER-W2-01: the ledger's current entry cites exactly the revision's evidence references (the initial projection also
 * carries the revision's origin references, so that exact union is accepted too) and, for SUPERSEDED, its resolved successor. */
- (BOOL)hypothesisLedgerFactsForState:(NSString *)stateID matchRecord:(NSDictionary *)record successorState:(NSString *)successorState
{
    NSDictionary *snapshot=[_ledger readOnlyTransitionAuthoritySnapshot];
    NSDictionary *entry=[[snapshot objectForKey:@"current"] objectForKey:stateID];
    NSArray *cited=PCEONormalisedStringArray([record objectForKey:@"evidenceReferences"]), *held=PCEONormalisedStringArray([entry objectForKey:@"evidenceReferences"]);
    if (![entry isKindOfClass:[NSDictionary class]] || cited==nil || held==nil) return NO;
    {
        NSArray *origins=PCEONormalisedStringArray([record objectForKey:@"originEvidenceReferences"]);
        NSMutableSet *withOrigins=[NSMutableSet setWithArray:cited];
        if (origins!=nil) [withOrigins addObjectsFromArray:origins];
        if (![[NSSet setWithArray:held] isEqualToSet:[NSSet setWithArray:cited]] && ![[NSSet setWithArray:held] isEqualToSet:withOrigins]) return NO;
    }
    if (PCEONonEmptyString(successorState) && ![[entry objectForKey:@"successorStateItemIdentifier"] isEqual:successorState]) return NO;
    return YES;
}

- (NSArray *)evidenceConflictInformationForEvidenceIdentifiers:(NSArray *)evidenceIdentifiers complete:(BOOL *)complete
{
    NSMutableArray *facts=[NSMutableArray array];
    NSArray *cited=PCEONormalisedStringArray(evidenceIdentifiers);
    if (complete!=NULL) *complete=YES;
    if ([cited count]==0U) { if (complete!=NULL && [self authorityReadFailure]!=nil) *complete=NO; return facts; }
    [_ledger beginAuthorityReadScope];
    @try {
        NSString *framework=[[self loadControl] objectForKey:@"currentFrameworkIdentifier"];
        NSMutableSet *ambiguousEvidence=[NSMutableSet set];
        /* This census is advisory. Decode with the same bound reader as authority
         * history, but report missing/unreadable rows locally instead of latching
         * an unrelated conclusion's mandatory authority. */
        NSString *root=[self rootNamed:@"EvidenceInterpretations"];
        struct stat st;
        NSArray *files=(lstat([root fileSystemRepresentation],&st)==0 && S_ISDIR(st.st_mode) ? PCEORecordDirectoryListing(root) : nil);
        NSMutableArray *records=[NSMutableArray array];
        if (files==nil) { if (complete!=NULL) *complete=NO; }
        for (NSString *file in [files sortedArrayUsingSelector:@selector(compare:)]) {
            if (!PCEOIsAuthorityRecordName(file)) continue;
            NSDictionary *record=PCEOReadBoundDictionaryPropertyList([root stringByAppendingPathComponent:file]);
            NSString *identifier=[record objectForKey:@"interpretationIdentifier"];
            NSString *effect=[record objectForKey:@"effect"];
            NSString *relevance=[record objectForKey:@"relevance"];
            if (record!=nil && [identifier isKindOfClass:[NSString class]] &&
                [identifier isEqualToString:[file stringByDeletingPathExtension]] &&
                [[record objectForKey:@"frameworkIdentifier"] isKindOfClass:[NSString class]] &&
                PCEONonEmptyString([record objectForKey:@"evidenceIdentifier"]) &&
                [effect isKindOfClass:[NSString class]] && PCECInterpretationEffectValid([effect UTF8String]) &&
                [relevance isKindOfClass:[NSString class]] && PCECInterpretationRelevanceValid([relevance UTF8String]) &&
                PCEOSortedUniqueSemanticStrings([record objectForKey:@"affectedHypothesisIdentifiers"])!=nil)
                [records addObject:record];
            else if (complete!=NULL) *complete=NO;
        }
        if (files!=nil) {
            struct stat after;
            if (lstat([root fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) ||
                st.st_dev!=after.st_dev || st.st_ino!=after.st_ino) {
                if (complete!=NULL) *complete=NO;
                [records removeAllObjects];
            }
        }
        NSDictionary *latest=[self latestInterpretationsForFramework:framework records:records ambiguous:NULL ambiguousEvidence:ambiguousEvidence];
        NSArray *gaps=[[self currentBreadthReconciliationRecord] objectForKey:@"evidenceGaps"];
        NSEnumerator *ce=[cited objectEnumerator]; NSString *evidenceID=nil;
        while ((evidenceID=[ce nextObject])!=nil) {
            if (complete!=NULL && [ambiguousEvidence containsObject:evidenceID]) *complete=NO;
            NSDictionary *interpretation=[latest objectForKey:evidenceID];
            if ([[[[interpretation objectForKey:@"effect"] description] uppercaseString] isEqualToString:@"CONTRADICTS"])
                [facts addObject:[NSDictionary dictionaryWithObjectsAndKeys:evidenceID,@"evidence_id",@"YOUR_INTERPRETATION_CONTRADICTS",@"kind",
                    ([interpretation objectForKey:@"interpretationIdentifier"]?:@""),@"interpretation_id",
                    (PCEONormalisedStringArray([interpretation objectForKey:@"affectedHypothesisIdentifiers"])?:[NSArray array]),@"hypothesis_ids",nil]];
            if (![gaps isKindOfClass:[NSArray class]]) continue;
            NSEnumerator *ge=[gaps objectEnumerator]; NSDictionary *gap=nil;
            while ((gap=[ge nextObject])!=nil) {
                if (![gap isKindOfClass:[NSDictionary class]]) continue;
                NSDictionary *basis=([[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
                if (![PCEONormalisedStringArray([basis objectForKey:@"evidence_refs"]) containsObject:evidenceID]) continue;
                if ([[self resolvedVerdictNameForGap:gap] isEqualToString:@"CONFLICT"])
                    [facts addObject:[NSDictionary dictionaryWithObjectsAndKeys:evidenceID,@"evidence_id",@"GAP_VERDICT_CONFLICT",@"kind",
                        ([gap objectForKey:@"id"]?:@""),@"gap_id",nil]];
            }
        }
    }
    @finally {
        [_ledger endAuthorityReadScope];
    }
    if (complete!=NULL && [self authorityReadFailure]!=nil) *complete=NO;
    return facts;
}

- (NSDictionary *)causalClosureStatus
{
    if ([self authorityReadFailure]!=nil) return [self authorityReadFailureResult];
    /* AUTHORITY_READ_SCOPE: one synchronous derivation shares one
       mechanically-invalidated authority memo (see PCEpistemicLedger.h). */
    NSDictionary *result=nil;
    [_ledger beginAuthorityReadScope];
    @try {
        result=[self causalClosureStatusWithinAuthorityReadScope];
    }
    @finally {
        [_ledger endAuthorityReadScope];
    }
    if ([self authorityReadFailure] != nil) return [self authorityReadFailureResult];   /* IR1 D-04 */
    return result;
}

- (NSDictionary *)causalClosureStatusWithinAuthorityReadScope
{
    /* DESIGN-02 (Management Charter): there is no closure computation.  Nothing is owed before a conclusion, so this reports facts
     * only: the model's current breadth records, which gap resolutions lost their basis (a fact about evidence), and
     * recorded materiality demotions.  No readiness verdict, closure obligation or terminal-route accounting is computed; the
     * outcome is decided by the model's recorded conclusion (STA). */
    NSDictionary *breadth = [self currentBreadthReconciliationRecord];
    NSMutableArray *withdrawnResolutionGapIdentifiers=[NSMutableArray array];
    NSEnumerator *ge=[[breadth objectForKey:@"evidenceGaps"] objectEnumerator]; NSDictionary *gap=nil;
    while ((gap=[ge nextObject])!=nil)
        if ([gap isKindOfClass:[NSDictionary class]] && PCEONonEmptyString([gap objectForKey:@"id"]) &&
            [self gapResolutionAuthorityWithdrawn:gap])
            [withdrawnResolutionGapIdentifiers addObject:[gap objectForKey:@"id"]];
    return PCEOResult(@"causal_closure_status",[NSDictionary dictionaryWithObjectsAndKeys:
        withdrawnResolutionGapIdentifiers,@"withdrawnResolutionGapIdentifiers",
        [self materialityDemotionsInBreadth:breadth],@"materialityDemotions",
        [self withdrawnBasisListingForBreadth:breadth],@"withdrawnAuthority",
        (breadth != nil ? [self breadthRecordWithLoaderAttributionWarnings:breadth] : [NSDictionary dictionary]),@"breadthReconciliation",nil]);
}

- (NSDictionary *)investigationFrontier
{
    /* AUTHORITY_READ_SCOPE: one synchronous derivation shares one
       mechanically-invalidated authority memo (see PCEpistemicLedger.h). */
    NSDictionary *result=nil;
    [_ledger beginAuthorityReadScope];
    @try {
        result=[self investigationFrontierWithinAuthorityReadScope];
    }
    @finally {
        [_ledger endAuthorityReadScope];
    }
    if ([self authorityReadFailure] != nil) return [self authorityReadFailureResult];   /* IR1 D-04 */
    return result;
}

- (NSDictionary *)investigationFrontierWithinAuthorityReadScope
{
    NSMutableDictionary *control=[self loadControl]; NSString *framework=[control objectForKey:@"currentFrameworkIdentifier"];
    NSMutableArray *reviewIssues=[NSMutableArray array];
    NSArray *stale=[self derivedStaleTestIdentifiersForFramework:framework issues:reviewIssues];
    unsigned int hypothesisCount=[self currentLiveHypothesisCount];
    BOOL centralComplete=YES;
    unsigned int central=[self currentCentralUnexplainedCountForFramework:framework complete:&centralComplete];
    NSDictionary *latest=[self currentEpistemicReconciliationRecord]; NSArray *next=[latest objectForKey:@"nextFrontier"];
    NSDictionary *breadth=[self currentBreadthReconciliationRecord];
    NSArray *declaredBlockers=([[control objectForKey:@"criticalBlockers"] isKindOfClass:[NSArray class]] ? [control objectForKey:@"criticalBlockers"] : [NSArray array]);
    NSDictionary *closure=[self causalClosureStatus];
    if (![[closure objectForKey:@"ok"] boolValue]) return closure;
    NSDictionary *closurePayload=[closure objectForKey:@"result"];
    return PCEOResult(@"investigation_frontier",[NSDictionary dictionaryWithObjectsAndKeys:
        (framework!=nil?framework:@""),@"currentFrameworkIdentifier", [NSNumber numberWithUnsignedInt:hypothesisCount],@"hypothesisCount",
        [NSNumber numberWithUnsignedInt:central],@"centralUnexplainedCount", [NSNumber numberWithBool:centralComplete],@"centralUnexplainedCountComplete", stale,@"staleTestIdentifiers", @"STALE_PENDING_REVALIDATION",@"staleTestDerivedStatus",
        [NSDictionary dictionaryWithObjectsAndKeys:([reviewIssues count]?@"UNAVAILABLE":@"AVAILABLE"),@"state",reviewIssues,@"unavailableReviews",nil],@"optionalTestReviewAvailability",
        (next!=nil?next:[NSArray array]),@"modelAuthoredNextFrontier",
        ([[latest objectForKey:@"nextFrontierEntries"] isKindOfClass:[NSArray class]]?[latest objectForKey:@"nextFrontierEntries"]:[NSArray array]),@"modelAuthoredNextFrontierEntries",
        declaredBlockers,@"criticalBlockers",   /* the model's own declaration, as recorded; no currency state is computed over it */
        (breadth!=nil?[self breadthRecordWithLoaderAttributionWarnings:breadth]:[NSDictionary dictionary]),@"breadthReconciliation",
        closurePayload,@"causalClosure",nil]);
}

- (NSDictionary *)referenceResolutionSnapshot
{
    return [self referenceResolutionSnapshotWithFailure:NULL];
}

/* G5C16 closures O4 / amend-provenance §1.1: the orchestrator's cause of a nil snapshot. */
- (NSDictionary *)questionDictionariesForLatest:(NSDictionary *)latestByHypothesis preserveMalformed:(BOOL)preserveMalformed
{
    NSMutableDictionary *openQuestionByID=[NSMutableDictionary dictionary];
    NSMutableDictionary *latestRevisionByHypothesis=[NSMutableDictionary dictionary];
    NSEnumerator *hypothesisEnumerator=[latestByHypothesis keyEnumerator];
    NSString *hypothesis=nil;
    while((hypothesis=[hypothesisEnumerator nextObject])!=nil) {
        NSDictionary *latest=[latestByHypothesis objectForKey:hypothesis];
        NSString *revision=[latest objectForKey:@"revisionIdentifier"];
        if (PCEONonEmptyString(revision)) [latestRevisionByHypothesis setObject:revision forKey:hypothesis];
        NSArray *entries=([[latest objectForKey:@"openQuestionEntries"] isKindOfClass:[NSArray class]]
            ? [latest objectForKey:@"openQuestionEntries"] : [NSArray array]);
        NSEnumerator *entryEnumerator=[entries objectEnumerator];
        id entry=nil;
        while((entry=[entryEnumerator nextObject])!=nil) {
            if (preserveMalformed && ![entry isKindOfClass:[NSDictionary class]]) continue;
            NSString *identifier=[entry objectForKey:@"openQuestionIdentifier"];
            NSString *question=[entry objectForKey:@"question"];
            if (!PCEONonEmptyString(identifier) || !PCEONonEmptyString(question)) continue;
            NSMutableDictionary *projected=[NSMutableDictionary dictionaryWithDictionary:entry];
            [projected setObject:hypothesis forKey:@"hypothesisIdentifier"];
            [openQuestionByID setObject:projected forKey:identifier];
        }
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:openQuestionByID,@"openQuestionsByIdentifier",latestRevisionByHypothesis,@"latestRevisionByHypothesisIdentifier",latestByHypothesis,@"latestHypothesisRecordsByIdentifier",nil];
}

- (void)invalidateQuestionView
{
    [_questionLatestByHypothesis release]; _questionLatestByHypothesis=nil; _questionViewRecordCount=0U;
}

- (NSDictionary *)questionReferenceSnapshotWithFailure:(NSString **)cause
{
    if (cause!=NULL) *cause=nil;
    if ([self authorityReadFailure]!=nil) { if(cause!=NULL)*cause=@"ORCHESTRATOR_UNAVAILABLE"; return nil; }
    if (![self loadControl]) { if(cause!=NULL)*cause=@"CONTROL_UNREADABLE"; return nil; }
    unsigned int present=0U;
    if (![self hypothesisMarkHolds:NO present:&present]) { if(cause!=NULL)*cause=@"ORCHESTRATOR_UNAVAILABLE"; return nil; }
    if (_questionLatestByHypothesis!=nil && present!=_questionViewRecordCount) [self invalidateQuestionView];
    if (_questionLatestByHypothesis!=nil) {
        BOOL changed=NO;
        for (NSString *hypothesis in _questionLatestByHypothesis) {
            NSDictionary *known=[_questionLatestByHypothesis objectForKey:hypothesis]; NSString *revision=[known objectForKey:@"revisionIdentifier"];
            NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"EpistemicHypotheses"],revision);
            NSDictionary *actual=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
            id a=[actual objectForKey:@"openQuestionEntries"], b=[known objectForKey:@"openQuestionEntries"];
            if (![actual isKindOfClass:[NSDictionary class]] || ![[actual objectForKey:@"hypothesisIdentifier"] isEqual:hypothesis] || ![[actual objectForKey:@"revisionIdentifier"] isEqual:revision] || ![[actual objectForKey:@"revisionOrdinal"] isEqual:[known objectForKey:@"revisionOrdinal"]] || !((a==nil && b==nil) || [a isEqual:b])) { changed=YES; break; }
        }
        if (changed) [self invalidateQuestionView];
    }
    if (_questionLatestByHypothesis==nil) {
        NSArray *records=[self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
        NSMutableDictionary *latest=[NSMutableDictionary dictionary];
        for (NSDictionary *record in records) {
            NSString *hypothesis=[record objectForKey:@"hypothesisIdentifier"]; if (!PCEONonEmptyString(hypothesis)) continue;
            NSDictionary *prior=[latest objectForKey:hypothesis];
            if (prior==nil || [[record objectForKey:@"revisionOrdinal"] unsignedIntValue]>[[prior objectForKey:@"revisionOrdinal"] unsignedIntValue]) {
                NSMutableDictionary *projection=[NSMutableDictionary dictionary];
                for (NSString *key in [NSArray arrayWithObjects:@"revisionIdentifier",@"revisionOrdinal",@"openQuestionEntries",nil]) { id value=[record objectForKey:key]; if(value!=nil) [projection setObject:value forKey:key]; }
                [latest setObject:[NSDictionary dictionaryWithDictionary:projection] forKey:hypothesis];
            }
        }
        if ([self authorityReadFailure]!=nil) { if(cause!=NULL)*cause=@"ORCHESTRATOR_UNAVAILABLE"; return nil; }
        _questionLatestByHypothesis=[latest copy]; _questionViewRecordCount=present;
    }
    NSDictionary *result=[self questionDictionariesForLatest:_questionLatestByHypothesis preserveMalformed:YES];
    if ([self authorityReadFailure]!=nil) { [self invalidateQuestionView]; if(cause!=NULL)*cause=@"ORCHESTRATOR_UNAVAILABLE"; return nil; }
    return result;
}

- (NSDictionary *)referenceResolutionSnapshotWithFailure:(NSString **)cause
{
    NSMutableDictionary *control=[self loadControl];
    if (cause!=NULL) *cause=nil;
    if (![control isKindOfClass:[NSDictionary class]]) {
        if (cause!=NULL) *cause=@"CONTROL_UNREADABLE";
        return nil;
    }

    NSString *framework=[control objectForKey:@"currentFrameworkIdentifier"];
    NSDictionary *breadth=[self currentBreadthReconciliationRecord];
    NSArray *gaps=([[breadth objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]]
        ? [breadth objectForKey:@"evidenceGaps"] : [NSArray array]);
    NSDictionary *reconciliation=[self currentEpistemicReconciliationRecord];
    NSArray *frontierEntries=([[reconciliation objectForKey:@"nextFrontierEntries"] isKindOfClass:[NSArray class]]
        ? [reconciliation objectForKey:@"nextFrontierEntries"] : [NSArray array]);
    NSArray *currentReconciliationTriggers=([[reconciliation objectForKey:@"triggerIdentifiers"] isKindOfClass:[NSArray class]]
        ? [reconciliation objectForKey:@"triggerIdentifiers"] : [NSArray array]);

    NSMutableDictionary *frontierByID=[NSMutableDictionary dictionary];
    NSEnumerator *frontierEnumerator=[frontierEntries objectEnumerator];
    NSDictionary *frontierEntry=nil;
    while((frontierEntry=[frontierEnumerator nextObject])!=nil) {
        NSString *identifier=[frontierEntry objectForKey:@"frontierEntryIdentifier"];
        if (PCEONonEmptyString(identifier)) [frontierByID setObject:frontierEntry forKey:identifier];
    }

    NSArray *records=[self plistRecordsAtRoot:[self rootNamed:@"EpistemicHypotheses"]];
    NSMutableDictionary *latestByHypothesis=[NSMutableDictionary dictionary];
    NSEnumerator *recordEnumerator=[records objectEnumerator];
    NSDictionary *record=nil;
    while((record=[recordEnumerator nextObject])!=nil) {
        NSString *hypothesis=[record objectForKey:@"hypothesisIdentifier"];
        if (!PCEONonEmptyString(hypothesis)) continue;
        NSDictionary *prior=[latestByHypothesis objectForKey:hypothesis];
        unsigned int ordinal=[[record objectForKey:@"revisionOrdinal"] unsignedIntValue];
        unsigned int priorOrdinal=[[prior objectForKey:@"revisionOrdinal"] unsignedIntValue];
        if (prior!=nil && ordinal==priorOrdinal)   /* G5C9 CD-19: duplicate revision = damage */
            [self noteAuthorityReadFailureAtPath:[self rootNamed:@"EpistemicHypotheses"]
                                            what:[NSString stringWithFormat:@"hypothesis %@ has two revisions numbered %u", hypothesis, ordinal]];
        if (prior==nil || ordinal>priorOrdinal) [latestByHypothesis setObject:record forKey:hypothesis];
    }

    NSDictionary *questionDictionaries=[self questionDictionariesForLatest:latestByHypothesis preserveMalformed:NO];
    NSDictionary *openQuestionByID=[questionDictionaries objectForKey:@"openQuestionsByIdentifier"];
    NSDictionary *latestRevisionByHypothesis=[questionDictionaries objectForKey:@"latestRevisionByHypothesisIdentifier"];

    /* A3 R3 (G4): every GAP-* ever issued in this investigation (latest retained revision of each), so a citation of a resolved,
     * superseded or dropped gap resolves as traceability; only a never-issued id is unknown (A1). */
    NSMutableArray *retainedGaps=[NSMutableArray arrayWithArray:gaps];
    {
        NSMutableSet *seen=[NSMutableSet set];
        NSEnumerator *cge=[gaps objectEnumerator]; NSDictionary *cg=nil;
        while ((cg=[cge nextObject])!=nil) if ([cg isKindOfClass:[NSDictionary class]] && [cg objectForKey:@"id"]!=nil) [seen addObject:[cg objectForKey:@"id"]];
        NSArray *history=[self committedBreadthHistoryRecords];
        NSUInteger hn=[history count], hi;
        for (hi=1U; hi<=hn; hi++) {   /* chain newest-first, the root last (see retainedEvidenceGapWithIdentifier:) */
            NSDictionary *hb=[history objectAtIndex:(hi<hn ? hi : 0U)];
            NSArray *hgaps=([[hb objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]] ? [hb objectForKey:@"evidenceGaps"] : [NSArray array]);
            NSEnumerator *hge=[hgaps objectEnumerator]; NSDictionary *hg=nil;
            while ((hg=[hge nextObject])!=nil) {
                id hid=([hg isKindOfClass:[NSDictionary class]] ? [hg objectForKey:@"id"] : nil);
                if (hid==nil || [seen containsObject:hid]) continue;
                [seen addObject:hid]; [retainedGaps addObject:hg];
            }
        }
    }

    NSMutableDictionary *snapshot=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        (PCEONonEmptyString(framework)?framework:@""),@"currentFrameworkIdentifier",
        currentReconciliationTriggers,@"currentReconciliationTriggerIdentifiers",
        gaps,@"evidenceGaps",
        retainedGaps,@"retainedEvidenceGaps",
        frontierByID,@"frontierEntriesByIdentifier",
        openQuestionByID,@"openQuestionsByIdentifier",
        latestRevisionByHypothesis,@"latestRevisionByHypothesisIdentifier",
        latestByHypothesis,@"latestHypothesisRecordsByIdentifier",nil];
    if ([self authorityReadFailure]!=nil) {
        if (cause!=NULL) *cause=@"ORCHESTRATOR_UNAVAILABLE";
        return nil;
    }
    return snapshot;
}

- (NSDictionary *)epistemicStatus
{
    /* AUTHORITY_READ_SCOPE: one synchronous derivation shares one
       mechanically-invalidated authority memo (see PCEpistemicLedger.h). */
    NSDictionary *result=nil;
    [_ledger beginAuthorityReadScope];
    @try {
        result=[self epistemicStatusWithinAuthorityReadScope];
    }
    @finally {
        [_ledger endAuthorityReadScope];
    }
    if ([self authorityReadFailure] != nil) return [self authorityReadFailureResult];   /* IR1 D-04 */
    return result;
}

/* Historical origins are suggestions, not current gaps or scientific conclusions.  This read-only listing makes their retained
 * identities discoverable without turning their absence or damage into an authority to refuse scientific work. */
- (NSDictionary *)historicalDerivedGapOriginProjection
{
    NSString *root=[self rootNamed:@"DerivedGapOrigins"];
    struct stat st;
    NSArray *names=nil;
    NSMutableArray *records=[NSMutableArray array];
    NSMutableSet *originIDs=[NSMutableSet set];
    BOOL partial=NO;
    if (!PCEONonEmptyString(root) || lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode) ||
        (names=PCEORecordDirectoryListing(root))==nil)
        return [NSDictionary dictionaryWithObjectsAndKeys:@"UNKNOWN",@"state",records,@"records",nil];
    for (NSString *name in [names sortedArrayUsingSelector:@selector(compare:)]) {
        NSString *identifier=nil;
        NSDictionary *origin=nil;
        if (![name hasPrefix:@"GAP-AUTO-"]) continue;
        if (!PCEOIsAuthorityRecordName(name)) { partial=YES; continue; }
        identifier=[name stringByDeletingPathExtension];
        if (!PCEOValidRetainedIdentifier(identifier) || [identifier length]!=73U) { partial=YES; continue; }
        origin=[self derivedGapOriginRecordForIdentifier:identifier];
        if (origin==nil) {
            partial=YES; continue;
        }
        [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"gapIdentifier",
            [origin objectForKey:@"question"],@"question",[origin objectForKey:@"originEvidenceRef"],@"originEvidenceRef",nil]];
        [originIDs addObject:identifier];
    }
    /* Inspect only the committed breadth chain, without latching a read
     * failure into this observational projection. Orphan files are not proof. */
    NSDictionary *control=[self loadControl];
    id cursor=[control objectForKey:@"currentBreadthReconciliationIdentifier"];
    NSMutableSet *visited=[NSMutableSet set];
    if (control==nil || (cursor!=nil && ![cursor isKindOfClass:[NSString class]])) partial=YES;
    while (PCEONonEmptyString(cursor)) {
        if (!PCEOValidRetainedIdentifier(cursor) || [visited containsObject:cursor]) { partial=YES; break; }
        [visited addObject:cursor];
        NSString *path=PCEOExistingRetainedPlistPath([self rootNamed:@"BreadthReconciliations"],cursor);
        NSDictionary *breadth=(path!=nil ? PCEOReadBoundDictionaryPropertyList(path) : nil);
        if (!PCEOValidBreadthRecord(breadth,cursor)) { partial=YES; break; }
        for (NSDictionary *gap in [breadth objectForKey:@"evidenceGaps"]) {
            if (![gap isKindOfClass:[NSDictionary class]]) { partial=YES; continue; }
            id identifier=[gap objectForKey:@"id"];
            if ([identifier isKindOfClass:[NSString class]] && [identifier hasPrefix:@"GAP-AUTO-"] && ![originIDs containsObject:identifier]) partial=YES;
        }
        cursor=[breadth objectForKey:@"priorBreadthReconciliationIdentifier"];
        if (![cursor isKindOfClass:[NSString class]]) { partial=YES; break; }
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:(partial?@"PARTIAL":@"AVAILABLE"),@"state",records,@"records",
        @"Historical suggestions observed during this scan; these are not current gaps or conclusions.",@"description",nil];
}

- (NSDictionary *)epistemicStatusWithinAuthorityReadScope
{
    NSMutableDictionary *control=[self loadControl]; NSString *framework=[control objectForKey:@"currentFrameworkIdentifier"];
    if (control==nil) return [self authorityReadFailureResult];
    NSDictionary *frontier=[self investigationFrontier];
    if (![[frontier objectForKey:@"ok"] boolValue]) return frontier;
    NSDictionary *frontierPayload=[frontier objectForKey:@"result"];
    if (![frontierPayload isKindOfClass:[NSDictionary class]] || ![[frontierPayload objectForKey:@"criticalBlockers"] isKindOfClass:[NSArray class]])
        return PCEOHostFault(@"EPISTEMIC_RETAINED_STATE_INVALID", @"CURRENT_FRONTIER_VALID", PCEOFacts(@"EPISTEMIC_STATUS",nil,nil), @"The current frontier is unavailable or malformed.");
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:control];
    [payload setObject:[self historicalDerivedGapOriginProjection] forKey:@"historicalDerivedGapOrigins"];
    /* Legacy management keys an old on-disk control may still carry (required-flags, arm/resolve epochs, pending trigger set, reasons,
     * growth counters, the clear-basis currency fields): kept on disk as history (Charter migration rule 7), never shown as a status. */
    [payload removeObjectsForKeys:[NSArray arrayWithObjects:@"pendingReconciliation",@"reconciliationState",@"reconciliationReason",
        @"reconciliationTriggerIdentifiers",@"reconciliationArmEpoch",@"reconciliationResolvedEpoch",@"strategicBootstrapRequired",
        @"strategicRefreshRequired",@"strategicArmEpoch",@"strategicResolvedEpoch",@"strategicRefreshReason",@"breadthBootstrapRequired",
        @"breadthRefreshRequired",@"breadthArmEpoch",@"breadthResolvedEpoch",@"breadthRefreshReason",@"priorHypothesisCount",
        @"consecutiveGrowthCheckpoints",nil]];
    NSDictionary *frameworkRecord=(PCEONonEmptyString(framework) ? [self frameworkRecord:framework] : nil);
    if (PCEONonEmptyString(framework) && frameworkRecord==nil) return [self authorityReadFailureResult];
    [payload setObject:(frameworkRecord!=nil?frameworkRecord:[NSDictionary dictionary]) forKey:@"currentFramework"];
    [payload setObject:frontierPayload forKey:@"frontier"];
    [payload setObject:[frontierPayload objectForKey:@"criticalBlockers"] forKey:@"criticalBlockers"];
    {   /* advisories: facts about retained records (presentation only; nothing here gates anything) */
        unsigned int uninterpreted=[self uninterpretedRetainedObservationCount];
        NSMutableArray *advisories=[NSMutableArray array];
        [payload setObject:[NSNumber numberWithUnsignedInt:uninterpreted] forKey:@"uninterpretedObservationCount"];
        if (uninterpreted>0U)
            [advisories addObject:[NSString stringWithFormat:@"%u retained observation%@ not yet interpreted. A formal interpretation record is optional; the scientific meaning of the observation is the model’s judgment.",
                uninterpreted,(uninterpreted==1U?@" is":@"s are")]];
        {   /* G5C14b R-C6: transitive withdrawal and resurrection, listed (the scientific rule is unchanged). */
            NSArray *withdrawn=[self withdrawnBasisListingForBreadth:[self currentBreadthReconciliationRecord]];
            [payload setObject:withdrawn forKey:@"withdrawnAuthority"];
            NSEnumerator *we=[withdrawn objectEnumerator]; NSDictionary *w=nil;
            while ((w=[we nextObject])!=nil) {
                if ([[w objectForKey:@"kind"] isEqualToString:@"RESOLUTION_BASIS_WITHDRAWN"])
                    [advisories addObject:[NSString stringWithFormat:@"Resolution basis of %@ was withdrawn (evidence it cites lost currency). Requalify it (binary_lab_qualify_verification_basis, then a RESOLVED breadth delta) or reopen it.",[w objectForKey:@"identifier"]]];
                else
                    [advisories addObject:[NSString stringWithFormat:@"%@ remains recorded as %@; the current authority of some cited retirement evidence could not be established.",[w objectForKey:@"identifier"],[w objectForKey:@"retired_maturity"]]];
            }
        }
        [payload setObject:advisories forKey:@"advisories"];
    }
    return PCEOResult(@"epistemic_status",payload);
}

- (BOOL)userTestPromotionReadyForTestIdentifier:(NSString *)testIdentifier reason:(NSString **)reason failureCode:(NSString **)failureCode
{
    /* DESIGN-02 split: asking the user to run a test is the model's decision.  The only condition is object identity: a cited test
     * contract must exist.  (Pending reconciliation, framework adequacy, staleness, critical blockers and revalidation status no
     * longer gate it; they are information in the test contract's own record.) */
    if (failureCode!=NULL) *failureCode=nil;
    if (PCEONonEmptyString(testIdentifier) && [self testRecord:testIdentifier]==nil) {
        if (reason!=NULL) *reason=@"The referenced epistemic test contract does not exist.";
        if (failureCode!=NULL) *failureCode=@"TEST_CONTRACT_NOT_FOUND";
        return NO;
    }
    return YES;
}

- (void)dealloc
{
    [self invalidateInterpretationView];
    [self invalidateQuestionView];
    [_reconciliationOwnerTransaction release];
    [_revisionOwnerTransaction release];
    [_authorityReadFailure release];
    [_authorityReadFailureFacts release];
    [_pendingBreadthDispositionStatements release];   /* G5C14b R-C1 */
    [_declaredScientificCommits release];
    [_investigationPath release];
    [_ledger release];
    [super dealloc];
}

/* Neutral read-only authority projection (see header). */
- (NSDictionary *)authorityControlProjection
{
    NSMutableDictionary *control=[self loadControl];
    if (![control isKindOfClass:[NSDictionary class]]) return nil;
    /* Gate 1 (Stage 2d): project record pointers only. */
    NSArray *keys=[NSArray arrayWithObjects:
        @"currentFrameworkIdentifier",@"frameworkGeneration",@"currentStrategicFrontierIdentifier",@"currentBreadthReconciliationIdentifier",@"lastReconciliationIdentifier",nil];
    NSMutableDictionary *projection=[NSMutableDictionary dictionary];
    NSEnumerator *e=[keys objectEnumerator]; NSString *key=nil;
    while ((key=[e nextObject])!=nil) {
        id value=[control objectForKey:key];
        if (value!=nil) [projection setObject:value forKey:key];
    }
    return [NSDictionary dictionaryWithDictionary:projection];
}

@end
