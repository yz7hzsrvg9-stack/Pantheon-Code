#import "PCBinaryLabReconstructionPrivate.h"
#import "../Stage16/PCReconstructionRecordPolicy.h"
#import "../Stage16/PCIdentityBridge.h"
#import "PCBinaryLabManager.h"
#import "PCBinaryLabProcessRunner.h"
#import "PCBinaryLabStaticEvidenceManager.h"
#import "../Epistemic/PCEpistemicLedger.h"
#import "../Epistemic/PCEpistemicRecordStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include "../Stage16/PCFaultPoint.h"   /* G5C16 amend-contract §8.2 row 60: Debug-only; compiled out of Release */
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include "../Stage16/PCMutationJournal.h"
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#import "PCToolExecutor.h"              /* G5C16 R6: PCCheckedUnsignedLongLong, the one checked parser */


/* Compiled as its own translation unit.  Project membership is authoritative;
 * no implementation file is textually imported by another source file. */

static NSString * const PCRCDependencySchema = @"RECONSTRUCTION_DEPENDENCY_BINDING_V2";
static NSString * const PCRCCapabilitySchema = @"RECONSTRUCTION_CAPABILITY_BUILD_V1";
static NSString * const PCRCCapabilityGeneration = @"EVIDENCE_BOUND_USER_SPACE_RECONSTRUCTION_V1";
static NSString * const PCRCStaticProfile = @"RECONSTRUCTION_STATIC_QUALIFICATION_V1";
static NSString * const PCRCSourceProfile = @"LEOPARD_GCC40_C_OBJC_V1";
static NSString * const PCRCLinkMapProfile = @"DARWIN_LD_GENERATED_OBJECT_SYMBOL_BINDING_V1";
static const unsigned long PCRCMaxSourceBytesPerTransformation = 64UL * 1024UL;
static const unsigned int PCRCMaxSourceLinesPerTransformation = 1500U;

@interface PCBinaryLabManager (PCReconstructionHostPrivate)
- (NSDictionary *)reconstructionAuthorityContextForGapIdentifier:(NSString *)gapIdentifier;
/* G5C16 rule RCX (amend-provenance §4.4.5; owner BL-MAIN): nil with *failure = @"GAP_NOT_CURRENT" (the model's gap id is
 * not a current reconstruction-eligible gap) or @"INVESTIGATION_UNAVAILABLE" (the I2 helper is not ACTIVE). */
- (NSDictionary *)reconstructionAuthorityContextForGapIdentifier:(NSString *)gapIdentifier failure:(NSString **)failure;
- (PCEpistemicLedger *)reconstructionEpistemicLedger;
- (NSString *)reconstructionRetainedRootCreateIfMissing:(BOOL)createIfMissing;
- (NSString *)reconstructionCreator;
- (void)declareScientificCommitRecord:(NSString *)recordIdentifier;
@end

/* G5C16 A.3: the qualification body, wrapped by -qualifyCandidateIdentifier:... (declares this call's committed records). */
@interface PCBinaryLabReconstructionManager (PCRCQualifyBody)
- (NSDictionary *)recordNamed:(NSString *)identifier inDirectory:(NSString *)directory availability:(int *)availability;
- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier directory:(NSString *)directory footprint:(NSMutableArray *)footprint verified:(NSDictionary **)verified;
- (NSDictionary *)dependencyBindingForStage:(NSString *)stage context:(NSDictionary *)context plan:(NSDictionary *)plan specification:(NSDictionary *)spec candidate:(NSDictionary *)candidate build:(NSDictionary *)build staticEvidence:(NSArray *)staticEvidence failure:(PCRCBindingFailure *)failure authorityFailure:(NSDictionary **)authorityFailure;
- (NSDictionary *)qualifyCandidateBodyIdentifier:(NSString *)candidateIdentifier
                        staticEvidenceReferences:(NSArray *)staticEvidenceReferences
                                      outputKind:(NSString *)outputKind
                                         sdkPath:(NSString *)sdkPath
                                minimumOSVersion:(NSString *)minimumOSVersion
                                      frameworks:(NSArray *)frameworks
                                       libraries:(NSArray *)libraries
                                  writtenRecords:(NSMutableArray *)writtenRecords;
@end

static BOOL PCRCNonEmptyString(id value)
{
    return [value isKindOfClass:[NSString class]] && [(NSString *)value length] > 0U;
}

static BOOL PCRCSafeIdentifier(id value)
{
    if (!PCRCNonEmptyString(value)) return NO;
    NSString *s=(NSString *)value;
    return ![s hasPrefix:@"."] && [[s lastPathComponent] isEqualToString:s] &&
        ![s isEqualToString:@"."] && ![s isEqualToString:@".."];
}

/* Candidate namespace is conservative across HFS+ and other volumes: names
 * equivalent after Unicode canonical composition and case folding do not
 * identify different candidates. This may refuse distinct names on some
 * case-sensitive volumes; it never selects
 * an ordinary candidate merely because a retained reconstruction spelling
 * differs.  This single predicate is used at creation and at UTEST lookup. */
static BOOL PCRCStringsMayAlias(NSString *lhs, NSString *rhs)
{
    NSString *a=[lhs precomposedStringWithCanonicalMapping];
    NSString *b=[rhs precomposedStringWithCanonicalMapping];
    return [a compare:b options:(NSCaseInsensitiveSearch)]==NSOrderedSame;
}

static BOOL PCRCCandidateNamesMayAlias(id lhs, id rhs)
{
    if (!PCRCSafeIdentifier(lhs) || !PCRCSafeIdentifier(rhs)) return NO;
    return PCRCStringsMayAlias(lhs,rhs);
}

static BOOL PCRCRecordStateIsAllowed(NSString *recordType, NSDictionary *record)
{
    id state=[record objectForKey:@"state"];
    if (!PCRCNonEmptyString(state) || !PCRCNonEmptyString(recordType)) return NO;
    return pc_rc_record_state_valid([recordType UTF8String],[(NSString *)state UTF8String])!=0;
}

static BOOL PCRCSafeRelativeSourcePath(id value)
{
    if (!PCRCNonEmptyString(value)) return NO;
    NSString *original=(NSString *)value; NSString *s=[original stringByStandardizingPath];
    if (![s isEqualToString:original] || [s isAbsolutePath] || [s isEqualToString:@"."] || [s isEqualToString:@".."] || [s hasPrefix:@"../"] || [s hasPrefix:@"."]) return NO;
    NSArray *parts=[s pathComponents];
    NSEnumerator *e=[parts objectEnumerator]; NSString *part=nil;
    while ((part=[e nextObject])!=nil)
        if ([part isEqualToString:@".."] || [part isEqualToString:@"."] || [part length]==0U) return NO;
    NSString *ext=[[s pathExtension] lowercaseString];
    return [ext isEqualToString:@"c"] || [ext isEqualToString:@"m"];
}

static NSData *PCRCReadBoundRegularFile(NSString *path, unsigned long long maximumBytes)
{
    struct stat before,opened,after,named;
    int fd;
    unsigned long long total=0ULL,target=0ULL;
    NSMutableData *data;
    unsigned char buffer[64U*1024U];
    if (!PCRCNonEmptyString(path) || lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return nil;
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return nil;
    if (fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino || opened.st_size<0) { close(fd); return nil; }
    target=(unsigned long long)opened.st_size;
    if (maximumBytes>0ULL && target>maximumBytes) { close(fd); return nil; }
    if (target>(unsigned long long)NSUIntegerMax) { close(fd); return nil; }
    data=[NSMutableData dataWithCapacity:(NSUInteger)target];
    while (total<target) {
        size_t wanted=sizeof(buffer); unsigned long long remaining=target-total;
        if (remaining<(unsigned long long)wanted) wanted=(size_t)remaining;
        ssize_t count=read(fd,buffer,wanted);
        if (count>0) { [data appendBytes:buffer length:(NSUInteger)count]; total+=(unsigned long long)count; continue; }
        if (count<0 && errno==EINTR) continue;
        close(fd); return nil;
    }
    if (fstat(fd,&after)!=0 || lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size || total!=target ||
        after.st_dev!=named.st_dev || after.st_ino!=named.st_ino || after.st_size!=named.st_size ||
        opened.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        opened.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        after.st_mtimespec.tv_sec!=named.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec!=named.st_mtimespec.tv_nsec ||
        after.st_ctimespec.tv_sec!=named.st_ctimespec.tv_sec || after.st_ctimespec.tv_nsec!=named.st_ctimespec.tv_nsec) { close(fd); return nil; }
    if (close(fd)!=0) return nil;
    return [NSData dataWithData:data];
}

/* RC584 WO-18: the first `count` bytes of a regular file (fewer when the file is shorter), with the same open-by-identity discipline as
 * PCRCReadBoundRegularFile (lstat regular, open, same device/inode, unchanged identity afterwards) but NO whole-file size cap.  The size
 * cap of PCRCReadBoundRegularFile is deliberately unchanged for its other callers (I-18.2). */
static NSData *PCRCReadRegularFilePrefix(NSString *path, NSUInteger count)
{
    struct stat before,opened,after,named;
    int fd;
    NSMutableData *data;
    unsigned char buffer[4096];
    NSUInteger total=0U;
    if (!PCRCNonEmptyString(path) || count==0U || count>sizeof(buffer) || lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return nil;
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return nil;
    if (fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino || opened.st_size<0) { close(fd); return nil; }
    data=[NSMutableData dataWithCapacity:count];
    while (total<count) {
        ssize_t got=read(fd,buffer,(size_t)(count-total));
        if (got>0) { [data appendBytes:buffer length:(NSUInteger)got]; total+=(NSUInteger)got; continue; }
        if (got<0 && errno==EINTR) continue;
        if (got<0) { close(fd); return nil; }
        break;                                    /* end of file: the file is shorter than the prefix */
    }
    if (fstat(fd,&after)!=0 || lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size ||
        after.st_dev!=named.st_dev || after.st_ino!=named.st_ino || after.st_size!=named.st_size ||
        opened.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        opened.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        after.st_mtimespec.tv_sec!=named.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec!=named.st_mtimespec.tv_nsec ||
        after.st_ctimespec.tv_sec!=named.st_ctimespec.tv_sec || after.st_ctimespec.tv_nsec!=named.st_ctimespec.tv_nsec) { close(fd); return nil; }
    if (close(fd)!=0) return nil;
    return [NSData dataWithData:data];
}

static NSString *PCRCSHA256Data(NSData *data)
{
    if (data==nil) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH*2)+1]; unsigned int i;
    CC_SHA256([data bytes],(CC_LONG)[data length],digest);
    for (i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) sprintf(hex+(i*2U),"%02x",digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH*2]='\0';
    return [NSString stringWithUTF8String:hex];
}

/* Zero means ENOENT under a verified readable parent; otherwise nil reads are unavailable. */
static int PCRCPathAvailability(NSString *path)
{
    struct stat before,after,item; NSString *parent; NSError *listingError=nil;
    if (!PCRCNonEmptyString(path) || ![path isAbsolutePath]) return -1;
    parent=[path stringByDeletingLastPathComponent];
    if (lstat([parent fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode)) return -1;
    if (lstat([path fileSystemRepresentation],&item)==0) return 1;
    if (errno!=ENOENT || [[NSFileManager defaultManager] contentsOfDirectoryAtPath:parent error:&listingError]==nil ||
        lstat([parent fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        lstat([path fileSystemRepresentation],&item)==0 || errno!=ENOENT) return -1;
    return 0;
}

static NSString *PCRCSHA256File(NSString *path)
{
    NSData *data=PCRCReadBoundRegularFile(path,256ULL*1024ULL*1024ULL);
    return (data!=nil ? PCRCSHA256Data(data) : nil);
}

static void PCRCAppendCanonical(id value, NSMutableData *data)
{
    if (value==nil || value==[NSNull null]) { const char *s="N;"; [data appendBytes:s length:2U]; return; }
    if ([value isKindOfClass:[NSString class]]) {
        NSData *bytes=[(NSString *)value dataUsingEncoding:NSUTF8StringEncoding];
        NSString *prefix=[NSString stringWithFormat:@"S%u:",(unsigned int)[bytes length]];
        [data appendData:[prefix dataUsingEncoding:NSUTF8StringEncoding]]; [data appendData:bytes]; [data appendBytes:";" length:1U]; return;
    }
    if ([value isKindOfClass:[NSNumber class]]) {
        NSString *s=[NSString stringWithFormat:@"Q%@;",[(NSNumber *)value stringValue]];
        [data appendData:[s dataUsingEncoding:NSUTF8StringEncoding]]; return;
    }
    if ([value isKindOfClass:[NSDate class]]) {
        NSString *s=[NSString stringWithFormat:@"T%.6f;",[(NSDate *)value timeIntervalSinceReferenceDate]];
        [data appendData:[s dataUsingEncoding:NSUTF8StringEncoding]]; return;
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSString *p=[NSString stringWithFormat:@"A%u[",(unsigned int)[(NSArray *)value count]]; [data appendData:[p dataUsingEncoding:NSUTF8StringEncoding]];
        NSEnumerator *e=[(NSArray *)value objectEnumerator]; id item=nil; while((item=[e nextObject])!=nil) PCRCAppendCanonical(item,data);
        [data appendBytes:"]" length:1U]; return;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSArray *keys=[[(NSDictionary *)value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSString *p=[NSString stringWithFormat:@"D%u{",(unsigned int)[keys count]]; [data appendData:[p dataUsingEncoding:NSUTF8StringEncoding]];
        NSEnumerator *e=[keys objectEnumerator]; NSString *key=nil; while((key=[e nextObject])!=nil) { PCRCAppendCanonical(key,data); PCRCAppendCanonical([(NSDictionary *)value objectForKey:key],data); }
        [data appendBytes:"}" length:1U]; return;
    }
    PCRCAppendCanonical([value description],data);
}

static NSString *PCRCFingerprint(id value)
{
    NSMutableData *data=[NSMutableData data];
    PCRCAppendCanonical(value,data);
    return PCRCSHA256Data(data);
}

/* A3 R3 (G1, Charter "records are information"): the fields of a dependency binding that name scientific records -- the
 * framework id/generation current when it was made, and the GAP-* the reconstruction is for (its key, already fixed by the
 * plan) -- are carried for traceability only.  Currency compares every OTHER field: evidence premises, calibration, target
 * contract, reference architecture, interface delta, specification, source tree, build profile and the running product.  The
 * stored dependencyFingerprint (an integrity seal over the whole stored binding) is unchanged, so bindings written before this
 * change still verify and compare equal when only their scientific-record fields differ. */
static BOOL PCRCDependencyKeyIsRecordInformation(NSString *key)
{
    return [key isEqualToString:@"dependencyFingerprint"] || [key isEqualToString:@"frameworkIdentifier"] ||
           [key isEqualToString:@"frameworkGeneration"] || [key isEqualToString:@"gapIdentifier"];
}

static NSString *PCRCDependencyCurrencyFingerprint(NSDictionary *binding)
{
    NSMutableDictionary *m=nil; NSEnumerator *e=nil; NSString *k=nil;
    if(![binding isKindOfClass:[NSDictionary class]]) return nil;
    m=[NSMutableDictionary dictionary]; e=[binding keyEnumerator];
    while((k=[e nextObject])!=nil) if(!PCRCDependencyKeyIsRecordInformation(k)) [m setObject:[binding objectForKey:k] forKey:k];
    return PCRCFingerprint(m);
}

static BOOL PCRCDependencyBindingsAgree(NSDictionary *a, NSDictionary *b)
{
    NSString *fa=PCRCDependencyCurrencyFingerprint(a), *fb=PCRCDependencyCurrencyFingerprint(b);
    return fa!=nil && fb!=nil && [fa isEqualToString:fb];
}

static NSString *PCRCRecordFingerprint(NSDictionary *record)
{
    NSMutableDictionary *copy=[NSMutableDictionary dictionaryWithDictionary:record];
    [copy removeObjectForKey:@"recordFingerprint"];
    [copy removeObjectForKey:@"createdAt"];
    [copy removeObjectForKey:@"updatedAt"];
    return PCRCFingerprint(copy);
}

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the RECONSTRUCTION emitter family; the old untyped helper is deleted (G6). */
static NSDictionary *PCRCModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"RECONSTRUCTION", code, provenance, disposition, message);
}

static NSDictionary *PCRCEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"RECONSTRUCTION", code, disposition, message, facts);
}

static NSDictionary *PCRCHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"RECONSTRUCTION", code, invariant, facts, message);
}

/* G5C16 S5: a failed durable write does not prove nothing was written (the rename may have happened and only the
 * directory sync failed), so the host fault for a failed record write declares mutation UNKNOWN, not NONE. */
static NSDictionary *PCRCHostFaultUnknown(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHostWithMutation(@"RECONSTRUCTION", code, invariant, facts, PC_MUT_UNKNOWN, nil, message);
}

/* A host fault after this call committed the listed immutable records (A.1 / A.3: never NONE after a write). */
/* RC584 WO-03 (FAM-3): the immutable-record publisher (PCRCWriteImmutableRecord) writes a private temporary and syncs the record's directory
 * BESIDE the record itself; neither path contains the record id.  The publisher reports those two exact paths to the caller's own array
 * (`footprint`), and each caller names them in the declaration of the refusals that follow ITS OWN write.  Nothing is collected ambiently and
 * no refusal is widened: a site that does not pass an array and does not name the paths declares only what it lists. */
static void PCRCAddExact(NSMutableArray *list, NSString *path)
{
    if(list!=nil && PCRCNonEmptyString(path) && ![list containsObject:path]) [list addObject:path];
}
/* the record id plus the exact paths its publication wrote beside it */
static NSArray *PCRCRecordWithFootprint(NSString *identifier, NSArray *footprint)
{
    NSMutableArray *all=[NSMutableArray arrayWithObject:identifier];
    NSUInteger i;
    for(i=0U;footprint!=nil && i<[footprint count];i++) PCRCAddExact(all,[footprint objectAtIndex:i]);
    return all;
}
/* an evidence item committed by this call: its id and the two ledger files every evidence commit updates */
static void PCRCNoteEvidenceCommit(NSMutableArray *written, NSString *evidenceIdentifier, PCEpistemicLedger *ledger)
{
    NSArray *recs=(ledger!=nil ? [ledger mutationRecordsForEvidenceIdentifier:evidenceIdentifier] : [NSArray arrayWithObject:evidenceIdentifier]);
    NSUInteger i;
    for(i=0U;i<[recs count];i++) if(![written containsObject:[recs objectAtIndex:i]]) [written addObject:[recs objectAtIndex:i]];
}

static NSDictionary *PCRCHostFaultDeclared(NSString *code, NSString *invariant, NSDictionary *facts, NSArray *records, NSString *message)
{
    return PCRefusalHostWithMutation(@"RECONSTRUCTION", code, invariant, facts, PC_MUT_DECLARED, records, message);
}

/* A.3: a refusal by an emitter that intentionally committed the listed records first (the BUILD_FAILED record). */
static NSDictionary *PCRCDeclaredRefusal(NSString *code, int provenance, int disposition, NSArray *records, NSString *message)
{
    return PCRefusalDeclared(@"RECONSTRUCTION", code, provenance, disposition, records, message);
}

/* RC578 A2: a model or environment refusal that follows durable writes whose extent cannot be enumerated (the external
 * toolchain's outputs in an owned build workspace).  Mutation UNKNOWN, never NONE; code, provenance, disposition and every
 * extra key are kept.  HOST refusals use PCRCHostFaultUnknown. */
static NSDictionary *PCRCWithUnknownMutation(NSDictionary *refusal)
{
    NSString *code=[refusal objectForKey:@"code"], *error=[refusal objectForKey:@"error"], *message=error;
    int provenance=PCRefusalProvenanceOf(refusal), disposition=PCRefusalDispositionOf(refusal);
    if(provenance==PC_PROV_HOST || ![code isKindOfClass:[NSString class]] || ![error isKindOfClass:[NSString class]]) return refusal;
    if([error hasPrefix:[code stringByAppendingString:@": "]]) message=[error substringFromIndex:[code length]+2U];
    return PCRefusalWithExtras(PCRefusalRolledBack(@"RECONSTRUCTION", code, provenance, disposition, nil, nil, nil, nil, message), refusal);
}

/* A.3 / G4: the same declared refusal (code, provenance, disposition, invariant, host_facts and message unchanged) after
 * this call durably wrote `records`: mutation becomes DECLARED with those records.  Used where a site's own model, environment
 * or host refusal follows the call's own durable writes (the reconstruction candidate sources). */
static NSDictionary *PCRCWithDeclaredRecords(NSDictionary *refusal, NSArray *records)
{
    return PCRefusalAddingKnownEffects(refusal,records,NO);
}

/* Called only after an attempted candidate-tree removal. */
static NSDictionary *PCRCWithCleanupRecords(NSDictionary *refusal, NSArray *records, NSString *candidateRoot)
{
    NSMutableArray *surviving=[NSMutableArray array], *observedAbsent=[NSMutableArray array], *observedPresent=[NSMutableArray array], *unverified=[NSMutableArray array];
    BOOL uncertain=NO;
    if (![records isKindOfClass:[NSArray class]]) return PCRefusalAddingKnownEffects(refusal,records,YES);
    for (id record in records) {
        if ([record isKindOfClass:[NSString class]] && [candidateRoot isKindOfClass:[NSString class]] &&
            ([record isEqualToString:candidateRoot] || [record hasPrefix:[candidateRoot stringByAppendingString:@"/"]])) {
            struct stat st;
            if (lstat([record fileSystemRepresentation],&st)!=0) {
                uncertain=YES;
                if (errno==ENOENT) [observedAbsent addObject:record];
                else [unverified addObject:record];
                continue;
            }
            /* Presence alone does not bind this entry to the object written
             * earlier: it may have been replaced. Keep the observation, not
             * a claim that the original bytes survived. */
            uncertain=YES;
            [observedPresent addObject:record];
            continue;
        }
        [surviving addObject:record];
    }
    NSDictionary *folded=PCRefusalAddingKnownEffects(refusal,surviving,uncertain);
    NSMutableArray *reservations=[NSMutableArray array];
    for (id record in surviving) if ([record isKindOfClass:[NSString class]] && [record hasPrefix:@"RCAND-"]) [reservations addObject:record];
    if ([reservations count]>0U && [folded objectForKey:@"identity_reservations"]==nil)
        folded=PCRefusalWithExtras(folded,[NSDictionary dictionaryWithObject:reservations forKey:@"identity_reservations"]);
    if (([observedAbsent count]>0U || [observedPresent count]>0U || [unverified count]>0U) && [folded isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:folded];
        id prior=[result objectForKey:@"cleanup_observed_absent_paths"];
        if ([observedAbsent count]>0U && prior==nil) [result setObject:observedAbsent forKey:@"cleanup_observed_absent_paths"];
        else if ([observedAbsent count]>0U && [prior isKindOfClass:[NSArray class]]) {
            NSMutableArray *combined=[NSMutableArray arrayWithArray:prior];
            for (id path in observedAbsent) if (![combined containsObject:path]) [combined addObject:path];
            [result setObject:combined forKey:@"cleanup_observed_absent_paths"];
        }
        prior=[result objectForKey:@"cleanup_observed_present_paths"];
        if ([observedPresent count]>0U && prior==nil) [result setObject:observedPresent forKey:@"cleanup_observed_present_paths"];
        else if ([observedPresent count]>0U && [prior isKindOfClass:[NSArray class]]) {
            NSMutableArray *combined=[NSMutableArray arrayWithArray:prior];
            for (id path in observedPresent) if (![combined containsObject:path]) [combined addObject:path];
            [result setObject:combined forKey:@"cleanup_observed_present_paths"];
        }
        prior=[result objectForKey:@"cleanup_unverified_paths"];
        if ([unverified count]>0U && prior==nil) [result setObject:unverified forKey:@"cleanup_unverified_paths"];
        else if ([unverified count]>0U && [prior isKindOfClass:[NSArray class]]) {
            NSMutableArray *combined=[NSMutableArray arrayWithArray:prior];
            for (id path in unverified) if (![combined containsObject:path]) [combined addObject:path];
            [result setObject:combined forKey:@"cleanup_unverified_paths"];
        }
        return result;
    }
    return folded;
}

/* G5C16 I1 + R-PROP (BL-MAIN FYI; amend-contract §6.1): -recordAgentToolEvidence: returns a declared HOST refusal
 * (BINARY_LAB_EVIDENCE_RETENTION_FAILED or a BINARY_LAB_PARTIAL_COMMIT) on retention failure; a HOST result is returned
 * unchanged.  Anything else without an evidence id is this emitter's own retention fault. */
static NSDictionary *PCRCEvidenceRetentionRefusal(NSDictionary *recordResult, NSString *stage, NSString *message)
{
    if([recordResult isKindOfClass:[NSDictionary class]] && PCRefusalProvenanceOf(recordResult)==PC_PROV_HOST) return recordResult;
    return PCRCHostFault(@"STATIC_QUALIFICATION_EVIDENCE_COMMIT_FAILED", @"STATIC_QUALIFICATION_EVIDENCE_DURABLE",
        [NSDictionary dictionaryWithObjectsAndKeys:(stage!=nil?stage:@""),@"stage",
            ([[recordResult objectForKey:@"code"] isKindOfClass:[NSString class]]?[recordResult objectForKey:@"code"]:@""),@"inner_code",nil],
        message);
}

static NSDictionary *PCRCStage(NSString *stage)
{
    return [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
}


static NSDictionary *PCRCOk(NSString *action, NSDictionary *payload)
{
    if (![payload isKindOfClass:[NSDictionary class]]) return PCRefusalHost(@"BINARY_LAB", @"BINARY_LAB_HOST_OPERATION_FAILED", @"RECONSTRUCTION_OWNER_RECORD_READABLE", PCRCStage(action), @"A required reconstruction result is unavailable.");
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",(action?:@"binary_lab_reconstruction"),@"action",payload,@"result",nil];
}

static NSString *PCRCOwnedDirectoryChild(NSString *parent, NSString *name, BOOL create)
{
    if (!PCRCNonEmptyString(parent) || !PCRCSafeIdentifier(name)) return nil;
    NSFileManager *fm=[NSFileManager defaultManager];
    NSDictionary *pa=[fm fileAttributesAtPath:parent traverseLink:NO];
    if (![[pa objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *candidate=[parent stringByAppendingPathComponent:name]; BOOL isDir=NO;
    if (![fm fileExistsAtPath:candidate isDirectory:&isDir]) {
        if (!create || ![fm createDirectoryAtPath:candidate withIntermediateDirectories:NO attributes:nil error:NULL]) return nil;
    } else if (!isDir) return nil;
    NSDictionary *a=[fm fileAttributesAtPath:candidate traverseLink:NO];
    if (![[a objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *rp=[[parent stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *rc=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[rp hasSuffix:@"/"]?rp:[rp stringByAppendingString:@"/"];
    return [rc hasPrefix:prefix]?rc:nil;
}

static NSString *PCRCOwnedRecordPath(NSString *directory, NSString *identifier, BOOL allowMissing)
{
    if (!PCRCNonEmptyString(directory) || !PCRCSafeIdentifier(identifier)) return nil;
    NSString *path=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",identifier]];
    NSDictionary *a=[[NSFileManager defaultManager] fileAttributesAtPath:path traverseLink:NO];
    if (a==nil) return allowMissing?path:nil;
    return [[a objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]?path:nil;
}

static NSDictionary *PCRCReadRecord(NSString *path)
{
    NSData *data=PCRCReadBoundRegularFile(path,8ULL*1024ULL*1024ULL); if (data==nil) return nil;
    id p=[NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (![p isKindOfClass:[NSDictionary class]]) return nil;
    NSString *fp=[p objectForKey:@"recordFingerprint"];
    return (PCRCNonEmptyString(fp) && [fp isEqualToString:PCRCRecordFingerprint(p)])?p:nil;
}


/* -1 unavailable, 0 positively absent/invalid caller ID, 1 bound record. */
static NSDictionary *PCRCReadOwnedRecord(NSString *directory, NSString *identifier, int *availability)
{
    struct stat dirBefore, dirAfter, st; NSError *listingError=nil; NSString *path; NSDictionary *record;
    if (availability) *availability=-1;
    if (!PCRCSafeIdentifier(identifier)) { if (availability) *availability=0; return nil; }
    if (!PCRCNonEmptyString(directory) || lstat([directory fileSystemRepresentation],&dirBefore)!=0 || !S_ISDIR(dirBefore.st_mode)) return nil;
    path=[directory stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]];
    if (lstat([path fileSystemRepresentation],&st)!=0) {
        if (errno==ENOENT && [[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:&listingError]!=nil &&
            lstat([directory fileSystemRepresentation],&dirAfter)==0 && S_ISDIR(dirAfter.st_mode) &&
            dirBefore.st_dev==dirAfter.st_dev && dirBefore.st_ino==dirAfter.st_ino &&
            dirBefore.st_mtimespec.tv_sec==dirAfter.st_mtimespec.tv_sec && dirBefore.st_mtimespec.tv_nsec==dirAfter.st_mtimespec.tv_nsec &&
            dirBefore.st_ctimespec.tv_sec==dirAfter.st_ctimespec.tv_sec && dirBefore.st_ctimespec.tv_nsec==dirAfter.st_ctimespec.tv_nsec &&
            lstat([path fileSystemRepresentation],&st)!=0 && errno==ENOENT) { if (availability) *availability=0; }
        return nil;
    }
    if (!S_ISREG(st.st_mode)) return nil;
    record=PCRCReadRecord(path);
    if (record==nil) return nil;
    if (availability) *availability=1;
    return record;
}

static NSDictionary *PCRCRecordUnavailable(NSString *stage)
{
    return PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_OWNER_RECORD_READABLE",PCRCStage(stage),@"The required retained reconstruction record could not be read and verified.");
}

/* Applicability indexes are deliberately non-authoritative discovery pointers.
 * The immutable Epistemic Ledger record remains the authority and is reopened
 * and revalidated at point of use.  Replacing an index can therefore never
 * manufacture applicability; a failed/stale index merely leaves the prior
 * capability boundary current. */
typedef struct { NSString *path; NSString *temporary; BOOL linked; BOOL identityValid; struct stat identity; } PCRCImmutablePublish;
static BOOL PCRCImmutablePublishUnderLease(void *context)
{
    PCRCImmutablePublish *commit=(PCRCImmutablePublish *)context;
    struct stat named;
    commit->identityValid=(lstat([commit->temporary fileSystemRepresentation],&commit->identity)==0 && S_ISREG(commit->identity.st_mode));
    if(link((const char *)[commit->temporary fileSystemRepresentation],
            (const char *)[commit->path fileSystemRepresentation])!=0) return NO;
    commit->linked=YES;
    if (lstat([commit->path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        !commit->identityValid || named.st_dev!=commit->identity.st_dev || named.st_ino!=commit->identity.st_ino) commit->identityValid=NO;
    /* Link succeeded: a failed directory sync is an UNCERTAIN COMMIT, never
     * proof of absence. Preserve the linked record for host reconciliation;
     * callers must not grant authority on the FALSE return alone. The named
     * debug-only fault proves that this distinction survives real publication. */
    if(PC_FAULT_FAILS("RECONSTRUCTION.IMMUTABLE_PARENT_SYNC")) return NO;
    return (pc_df_sync_parent_directory((const char *)[commit->path fileSystemRepresentation])==0);
}

/* Confirm an already linked runtime outcome without issuing a second link. */
typedef struct {
    NSString *root, *path, *fingerprint;
    NSDictionary *verified;
    BOOL linked, identityValid;
    struct stat identity;
    int observed; /* 0 unavailable, 1 absent, 2 linked unreadable, 3 confirmed */
} PCRCRuntimeConfirmation;

static BOOL PCRCConfirmRuntimeOutcomeUnderLease(void *context)
{
    PCRCRuntimeConfirmation *c=(PCRCRuntimeConfirmation *)context;
    NSString *directory=PCRCOwnedDirectoryChild(c->root,@"RuntimeOutcomes",NO);
    struct stat before,after,parentBefore,parentAfter;
    NSDictionary *first,*last;
    if (directory==nil || ![[c->path stringByDeletingLastPathComponent] isEqual:directory]) return YES;
    if (lstat([directory fileSystemRepresentation],&parentBefore)!=0 || !S_ISDIR(parentBefore.st_mode)) return YES;
    if (lstat([c->path fileSystemRepresentation],&before)!=0) {
        if (!c->linked && errno==ENOENT && PCRCPathAvailability(c->path)==0) c->observed=1;
        return YES;
    }
    if (!c->linked || !c->identityValid || !S_ISREG(before.st_mode) || c->identity.st_dev!=before.st_dev || c->identity.st_ino!=before.st_ino) return YES;
    first=PCRCReadRecord(c->path);
    if (first==nil) {
        if (lstat([c->path fileSystemRepresentation],&after)==0 && S_ISREG(after.st_mode) &&
            before.st_dev==after.st_dev && before.st_ino==after.st_ino &&
            lstat([directory fileSystemRepresentation],&parentAfter)==0 && S_ISDIR(parentAfter.st_mode) &&
            parentBefore.st_dev==parentAfter.st_dev && parentBefore.st_ino==parentAfter.st_ino &&
            [PCRCOwnedDirectoryChild(c->root,@"RuntimeOutcomes",NO) isEqual:directory]) c->observed=2;
        return YES;
    }
    if (![[first objectForKey:@"recordFingerprint"] isEqual:c->fingerprint]) return YES;
    if (lstat([c->path fileSystemRepresentation],&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_size!=after.st_size ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) return YES;
    if (pc_df_sync_parent_directory([c->path fileSystemRepresentation])!=0) return YES;
    last=PCRCReadRecord(c->path);
    if (last==nil || ![[last objectForKey:@"recordFingerprint"] isEqual:c->fingerprint] ||
        lstat([c->path fileSystemRepresentation],&after)!=0 || !S_ISREG(after.st_mode) ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_size!=after.st_size ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        lstat([directory fileSystemRepresentation],&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) ||
        parentBefore.st_dev!=parentAfter.st_dev || parentBefore.st_ino!=parentAfter.st_ino ||
        ![PCRCOwnedDirectoryChild(c->root,@"RuntimeOutcomes",NO) isEqual:directory]) return YES;
    c->verified=last; c->observed=3;
    return YES;
}

static BOOL PCRCWriteImmutableRecord(NSDictionary *record, NSString *path, PCBinaryLabManager *manager, NSMutableArray *footprint, NSDictionary **verified, PCRCImmutablePublish *witness)
{
    struct stat st;
    NSData *data;
    NSString *temporary;
    BOOL ok;
    NSDictionary *retained;
    PCRCImmutablePublish commit;
    if (verified) *verified=nil;
    if (witness) memset(witness,0,sizeof(*witness));
    if (![manager scientificStoreWriteFenceHolds] || !PCRCNonEmptyString(path) ||
        lstat((const char *)[path fileSystemRepresentation],&st)==0 || errno!=ENOENT) return NO;
    NSMutableDictionary *out=[NSMutableDictionary dictionaryWithDictionary:record];
    [out setObject:PCRCRecordFingerprint(out) forKey:@"recordFingerprint"];
    /* G5C9 DH-13: published with link(2) after a durable write of a private temporary, so an existing immutable record is
     * never replaced even by a concurrent writer. */
    data=[NSPropertyListSerialization dataFromPropertyList:out format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    temporary=[[path stringByDeletingLastPathComponent] stringByAppendingPathComponent:
        [NSString stringWithFormat:@".immutable-%@",[[NSProcessInfo processInfo] globallyUniqueString]]];
    /* RC584 WO-03: the private temporary and the directory sync that follow are this call's own durable writes (exact paths), reported to the caller. */
    PCRCAddExact(footprint,temporary);
    PCRCAddExact(footprint,[path stringByDeletingLastPathComponent]);
    if (data==nil || !PCDurableWriteData(data, temporary)) { unlink((const char *)[temporary fileSystemRepresentation]); return NO; }
    /* The staged data are durable before this commit. Owner release and
     * publication cannot overlap within this host process; the flock fences
     * takeover by another process until the publication is durable. */
    memset(&commit,0,sizeof(commit)); commit.path=path; commit.temporary=temporary;
    ok=[manager performReconstructionPublication:PCRCImmutablePublishUnderLease context:&commit];
    if (witness) *witness=commit;
    unlink((const char *)[temporary fileSystemRepresentation]);
    if (!ok) return NO;
    retained=PCRCReadRecord(path);
    if (retained==nil || ![[retained objectForKey:@"recordFingerprint"] isEqual:[out objectForKey:@"recordFingerprint"]]) return NO;
    if (witness && (!commit.identityValid || lstat([path fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode) ||
        st.st_dev!=commit.identity.st_dev || st.st_ino!=commit.identity.st_ino)) return NO;
    if (verified) *verified=retained;
    return YES;
}

static NSArray *PCRCNormalisedStringArray(id value, BOOL allowEmpty)
{
    if (![value isKindOfClass:[NSArray class]]) return nil;
    NSMutableArray *result=[NSMutableArray array]; NSEnumerator *e=[value objectEnumerator]; id item=nil;
    while((item=[e nextObject])!=nil) {
        if (!PCRCNonEmptyString(item)) return nil;
        if (![result containsObject:item]) [result addObject:item];
    }
    if (!allowEmpty && [result count]==0U) return nil;
    [result sortUsingSelector:@selector(compare:)]; return result;
}

static BOOL PCRCQualificationReplayMatches(NSDictionary *qualification, NSDictionary *current, NSString *candidateIdentifier, NSArray *requestedRefs)
{
    NSArray *retainedRefs=PCRCNormalisedStringArray([qualification objectForKey:@"requestedStaticEvidenceReferences"],NO);
    return current!=nil && [[current objectForKey:@"reconstructionCandidateIdentifier"] isEqualToString:candidateIdentifier] &&
        [[current objectForKey:@"qualificationIdentifier"] isEqualToString:[qualification objectForKey:@"qualificationIdentifier"]] &&
        retainedRefs!=nil && [retainedRefs isEqualToArray:requestedRefs];
}

static BOOL PCRCRequestedProfileMatches(NSDictionary *build, NSString *outputKind, NSString *sdkPath, NSString *minimumOSVersion, NSArray *frameworks, NSArray *libraries)
{
    NSDictionary *profile=[build objectForKey:@"buildProfile"];
    NSArray *fw=PCRCNormalisedStringArray(frameworks,YES), *libs=PCRCNormalisedStringArray(libraries,YES);
    if (![profile isKindOfClass:[NSDictionary class]] || ![outputKind isKindOfClass:[NSString class]] ||
        ![sdkPath isKindOfClass:[NSString class]] || ![minimumOSVersion isKindOfClass:[NSString class]] || fw==nil || libs==nil) return NO;
    return [[outputKind uppercaseString] isEqualToString:[profile objectForKey:@"outputKind"]] &&
        [sdkPath isEqualToString:[profile objectForKey:@"sdkPath"]] &&
        [minimumOSVersion isEqualToString:[profile objectForKey:@"minimumOSVersion"]] &&
        [fw isEqualToArray:[profile objectForKey:@"frameworks"]] && [libs isEqualToArray:[profile objectForKey:@"libraries"]];
}

static NSSet *PCRCAllowedAdaptationClasses(void)
{
    static NSSet *s=nil; if (s==nil) s=[[NSSet alloc] initWithObjects:@"ABI_WRAPPER",@"PARAMETER_TRANSLATION",@"DISPATCH_BRIDGE",@"PROVIDER_SUBSTITUTION",@"CALLBACK_ADAPTER",@"STRUCTURAL_GLUE",@"BEHAVIOURAL_REIMPLEMENTATION",@"OTHER",nil]; return s;
}

static BOOL PCRCIdentifierCharacter(unichar c)
{
    return (BOOL)((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_');
}

static BOOL PCRCWhitespaceCharacter(unichar c)
{
    return (BOOL)(c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v');
}

/* W1-14-001, narrowed by the owner's review (Charter: refuse only what a genuine authority needs).  The structural-attribution
 * fence exists because candidate semantic coverage is derived from the normal Darwin compiler text sections: model-authored
 * source may not move generated material into another section (A1 well-formedness of the reconstruction, attribution integrity).
 * The literal ".section" was covered, but inline assembly could switch section with any other section directive (".const",
 * ".data", ".pushsection", ...).  The fence therefore covers exactly the section-switching directives inside inline assembly
 * (asm / __asm / __asm__ statements).  Every other directive -- data and layout such as ".long", ".byte", ".align", ".space",
 * ".ascii", symbol directives such as ".globl", ".set" -- emits into the current (text) section, stays inside the derivation, and
 * is not a safety or well-formedness concern, so it is allowed.  PPC record-form mnemonics ("add.", "stwcx.") are not directives. */
static BOOL PCRCSectionSwitchingDirective(NSString *name)
{
    static NSArray *exact = nil, *prefixes = nil;
    NSEnumerator *e; NSString *d;
    if (exact == nil)
        exact = [[NSArray arrayWithObjects:@"section", @"pushsection", @"popsection", @"previous", @"subsection",
            @"data", @"const", @"const_data", @"static_data", @"static_const", @"cstring", @"bss", @"zerofill", @"tbss", @"tdata",
            @"constructor", @"destructor", @"mod_init_func", @"mod_term_func", @"non_lazy_symbol_pointer", @"lazy_symbol_pointer",
            @"symbol_stub", @"picsymbol_stub", @"dyld", nil] retain];
    if (prefixes == nil)
        prefixes = [[NSArray arrayWithObjects:@"literal", @"objc_", @"fvmlib_", @"tlv", nil] retain];
    if ([exact containsObject:name]) return YES;
    e = [prefixes objectEnumerator];
    while ((d = [e nextObject]) != nil) if ([name hasPrefix:d]) return YES;
    return NO;
}

static BOOL PCRCInlineAssemblyHasDirective(NSString *source)
{
    NSString *s;
    NSUInteger n, i;
    if (![source isKindOfClass:[NSString class]]) return NO;
    s = [source lowercaseString];
    n = [s length];
    for (i = 0U; i + 3U <= n; i++) {
        NSUInteger k, depth;
        BOOL inString;
        if ([s characterAtIndex:i] != 'a' || [s characterAtIndex:i + 1U] != 's' || [s characterAtIndex:i + 2U] != 'm') continue;
        k = i;
        while (k > 0U && [s characterAtIndex:k - 1U] == '_') k--;
        if (k > 0U && PCRCIdentifierCharacter([s characterAtIndex:k - 1U])) continue;
        k = i + 3U;
        while (k < n && [s characterAtIndex:k] == '_') k++;
        if (k < n && PCRCIdentifierCharacter([s characterAtIndex:k])) continue;          /* e.g. "asmx": not the keyword */
        while (k < n && (PCRCWhitespaceCharacter([s characterAtIndex:k]) || PCRCIdentifierCharacter([s characterAtIndex:k]))) k++;   /* volatile, goto */
        if (k >= n || [s characterAtIndex:k] != '(') continue;
        depth = 0U; inString = NO;
        for (; k < n; k++) {
            unichar c = [s characterAtIndex:k];
            if (inString) {
                if (c == '\\' && k + 1U < n) { k++; continue; }
                if (c == '"') { inString = NO; continue; }
                if (c == '.' && k + 1U < n && [s characterAtIndex:k + 1U] >= 'a' && [s characterAtIndex:k + 1U] <= 'z') {
                    unichar p = [s characterAtIndex:k - 1U];
                    BOOL statementStart = (p == '"' || p == ';' || PCRCWhitespaceCharacter(p) ||
                        ((p == 'n' || p == 't') && k >= 2U && [s characterAtIndex:k - 2U] == '\\'));
                    if (statementStart) {
                        NSUInteger j = k + 1U;
                        while (j < n && PCRCIdentifierCharacter([s characterAtIndex:j])) j++;
                        if (PCRCSectionSwitchingDirective([s substringWithRange:NSMakeRange(k + 1U, j - k - 1U)])) return YES;
                    }
                }
                continue;
            }
            if (c == '"') { inString = YES; continue; }
            if (c == '(') depth++;
            else if (c == ')') { if (depth <= 1U) break; depth--; }
        }
    }
    return NO;
}

/* Rev6 V1 (W2-P5-note-1): the construct scan reads code, not prose.  Comment text and the contents of string and character literals
 * are blanked to spaces (delimiters, length and line breaks kept), so "@{" in a string or "^(" in a comment is not a construct. */
static NSString *PCRCSourceCodeText(NSString *source)
{
    NSUInteger n=[source length], i=0U;
    unichar *text=(unichar *)malloc((n>0U?n:1U)*sizeof(unichar));
    int state=0;   /* 0 code, 1 line comment, 2 block comment, 3 string literal, 4 character literal */
    NSString *result=nil;
    if (text==NULL) return source;
    [source getCharacters:text range:NSMakeRange(0U,n)];
    for(i=0U;i<n;i++) {
        unichar c=text[i];
        unichar next=(i+1U<n?text[i+1U]:0);
        if (state==0) {
            if (c=='/' && next=='/') { state=1; text[i]=' '; text[i+1U]=' '; i++; }
            else if (c=='/' && next=='*') { state=2; text[i]=' '; text[i+1U]=' '; i++; }
            else if (c=='"') state=3;
            else if (c=='\'') state=4;
        }
        else if (state==1) { if (c=='\n') state=0; else text[i]=' '; }
        else if (state==2) {
            if (c=='*' && next=='/') { state=0; text[i]=' '; text[i+1U]=' '; i++; }
            else if (c!='\n') text[i]=' ';
        }
        else {
            unichar quote=(state==3?'"':'\'');
            if (c=='\\' && i+1U<n) { text[i]=' '; if (text[i+1U]!='\n') text[i+1U]=' '; i++; }
            else if (c==quote || c=='\n') state=0;
            else text[i]=' ';
        }
    }
    result=[NSString stringWithCharacters:text length:n];
    free(text);
    return result;
}

/* Rev6 V1 (W2-P5-note-1): a block literal is '^' followed by '{', or '^' followed by '(' where an operand is expected: at the start,
 * after an operator or opening punctuation, or after `return`.  After an identifier, a number, ')' or ']' the '^' is the binary XOR operator
 * (a ^(b) and m[i] ^(k) are valid C), which the former substring test refused.  `code` is PCRCSourceCodeText output. */
static BOOL PCRCSourceHasBlockLiteral(NSString *code)
{
    NSUInteger n=[code length], i=0U;
    for(i=0U;i<n;i++) {
        NSUInteger j=i+1U, k=i;
        unichar after=0, before=0;
        if ([code characterAtIndex:i]!='^') continue;
        while (j<n && ([code characterAtIndex:j]==' ' || [code characterAtIndex:j]=='\t' || [code characterAtIndex:j]=='\n' || [code characterAtIndex:j]=='\r')) j++;
        if (j<n) after=[code characterAtIndex:j];
        if (after=='{') return YES;   /* "^ {" is never C: XOR cannot take a brace operand */
        if (after!='(') continue;
        while (k>0U) {
            unichar p=[code characterAtIndex:k-1U];
            if (p==' ' || p=='\t' || p=='\n' || p=='\r') { k--; continue; }
            before=p; break;
        }
        if (before==0) return YES;
        if (before==')' || before==']' || before=='_' || (before>='0' && before<='9') ||
            (before>='a' && before<='z') || (before>='A' && before<='Z')) {
            /* an identifier before the '^': XOR, unless the identifier is `return` */
            NSUInteger end=k, start=k;
            while (start>0U) {
                unichar p=[code characterAtIndex:start-1U];
                if (p=='_' || (p>='0' && p<='9') || (p>='a' && p<='z') || (p>='A' && p<='Z')) start--; else break;
            }
            if (end-start==6U && [[code substringWithRange:NSMakeRange(start,6U)] isEqualToString:@"return"]) return YES;
            continue;
        }
        return YES;
    }
    return NO;
}

static BOOL PCRCSourceUsesPostLeopardConstructs(NSString *source, NSString **reason)
{
    if (![source isKindOfClass:[NSString class]]) { if(reason)*reason=@"SOURCE_NOT_TEXT"; return YES; }
    NSString *code=PCRCSourceCodeText(source);   /* Rev6 V1 (W2-P5-note-1): constructs are looked for in code only */
    NSArray *tokens=[NSArray arrayWithObjects:@"@autoreleasepool",@"__bridge",@"__bridge_retained",@"__bridge_transfer",@"__weak",@"@{",@"@[",@"@YES",@"@NO",@"instancetype",nil];
    NSEnumerator *e=[tokens objectEnumerator]; NSString *t=nil; while((t=[e nextObject])!=nil) if ([code rangeOfString:t].location!=NSNotFound) { if(reason)*reason=[NSString stringWithFormat:@"POST_LEOPARD_CONSTRUCT:%@",t]; return YES; }
    if (PCRCSourceHasBlockLiteral(code)) { if(reason)*reason=@"BLOCK_LITERAL_NOT_ALLOWED"; return YES; }

    /* structural-attribution fence.  V1 derives candidate semantic
     * coverage from the normal Darwin compiler text sections.  Model-authored
     * source therefore may not redirect generated instructions into a custom
     * section and thereby create executable material outside that derivation. */
    NSMutableString *compact=[NSMutableString stringWithCapacity:[source length]];
    NSCharacterSet *whitespace=[NSCharacterSet whitespaceAndNewlineCharacterSet];
    unsigned int i=0U;
    for(i=0U;i<[source length];i++) {
        unichar c=[source characterAtIndex:i];
        if(![whitespace characterIsMember:c]) [compact appendFormat:@"%C",c];
    }
    NSString *lower=[compact lowercaseString];
    if([lower rangeOfString:@"__attribute__((section("].location!=NSNotFound ||
       [lower rangeOfString:@"__attribute__((__section__("].location!=NSNotFound ||
       [lower rangeOfString:@"#pragmasection"].location!=NSNotFound ||
       [lower rangeOfString:@".section"].location!=NSNotFound) {
        if(reason)*reason=@"CUSTOM_SECTION_PLACEMENT_NOT_ALLOWED";
        return YES;
    }
    if(PCRCInlineAssemblyHasDirective(source)) {   /* W1-14-001: a section switch inside inline assembly is the same placement */
        if(reason)*reason=@"CUSTOM_SECTION_PLACEMENT_NOT_ALLOWED";
        return YES;
    }
    return NO;
}

static BOOL PCRCObjectContainsExactString(id value, NSString *needle)
{
    if (!PCRCNonEmptyString(needle) || value==nil) return NO;
    if ([value isKindOfClass:[NSString class]]) return [(NSString *)value isEqualToString:needle];
    if ([value isKindOfClass:[NSArray class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsExactString(x,needle)) return YES; return NO; }
    if ([value isKindOfClass:[NSDictionary class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsExactString(x,needle)) return YES; return NO; }
    return NO;
}

static BOOL PCRCObjectContainsProviderReference(id value, NSString *needle)
{
    if (!PCRCNonEmptyString(needle) || value==nil) return NO;
    if ([value isKindOfClass:[NSString class]]) {
        NSString *s=(NSString *)value;
        return [s isEqualToString:needle] || [[s lastPathComponent] isEqualToString:needle];
    }
    if ([value isKindOfClass:[NSArray class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsProviderReference(x,needle)) return YES; return NO; }
    if ([value isKindOfClass:[NSDictionary class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsProviderReference(x,needle)) return YES; return NO; }
    return NO;
}

static NSString *PCRCProviderStem(NSString *value)
{
    if (!PCRCNonEmptyString(value)) return @"";
    NSString *leaf=[value lastPathComponent];
    if ([leaf hasSuffix:@".framework"]) leaf=[leaf stringByDeletingPathExtension];
    if ([leaf hasPrefix:@"lib"] && [leaf length]>3U) leaf=[leaf substringFromIndex:3U];
    NSRange dylib=[leaf rangeOfString:@".dylib"];
    if (dylib.location!=NSNotFound) leaf=[leaf substringToIndex:dylib.location];
    NSRange archive=[leaf rangeOfString:@".a"];
    if (archive.location!=NSNotFound) leaf=[leaf substringToIndex:archive.location];
    NSRange version=[leaf rangeOfString:@"."];
    if (version.location!=NSNotFound) leaf=[leaf substringToIndex:version.location];
    return leaf;
}

static BOOL PCRCProviderReferenceMatchesToken(NSString *reference, NSString *token)
{
    if (!PCRCNonEmptyString(reference) || !PCRCNonEmptyString(token)) return NO;
    if ([reference isEqualToString:token] || [[reference lastPathComponent] isEqualToString:token]) return YES;
    NSString *parent=[[reference stringByDeletingLastPathComponent] lastPathComponent];
    if ([parent isEqualToString:[NSString stringWithFormat:@"%@.framework",token]]) return YES;
    return [[PCRCProviderStem(reference) lowercaseString] isEqualToString:[PCRCProviderStem(token) lowercaseString]];
}

static BOOL PCRCObjectContainsBuildProviderToken(id value, NSString *token)
{
    if (!PCRCNonEmptyString(token) || value==nil) return NO;
    if ([value isKindOfClass:[NSString class]]) return PCRCProviderReferenceMatchesToken((NSString *)value,token);
    if ([value isKindOfClass:[NSArray class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsBuildProviderToken(x,token)) return YES; return NO; }
    if ([value isKindOfClass:[NSDictionary class]]) { NSEnumerator *e=[value objectEnumerator]; id x=nil; while((x=[e nextObject])!=nil) if(PCRCObjectContainsBuildProviderToken(x,token)) return YES; return NO; }
    return NO;
}

static BOOL PCRCSpecAuthorizesBuildProviderToken(NSDictionary *spec, NSDictionary *targetContract, NSString *token)
{
    if (![spec isKindOfClass:[NSDictionary class]] || ![targetContract isKindOfClass:[NSDictionary class]] || !PCRCNonEmptyString(token)) return NO;
    NSEnumerator *e=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *unit=nil;
    while((unit=[e nextObject])!=nil) {
        NSEnumerator *pe=[[unit objectForKey:@"requiredTargetProviders"] objectEnumerator]; NSString *provider=nil;
        while((provider=[pe nextObject])!=nil) {
            if (PCRCProviderReferenceMatchesToken(provider,token) && PCRCObjectContainsProviderReference([targetContract objectForKey:@"machineOwnedEvidenceSnapshots"],provider)) return YES;
        }
    }
    return NO;
}

static BOOL PCRCClosureContainsProviderReference(NSDictionary *closurePayload, NSString *provider)
{
    if (![closurePayload isKindOfClass:[NSDictionary class]] || !PCRCNonEmptyString(provider)) return NO;
    NSEnumerator *ie=[[closurePayload objectForKey:@"closureImages"] objectEnumerator]; NSDictionary *image=nil;
    while((image=[ie nextObject])!=nil) if(PCRCProviderReferenceMatchesToken([image objectForKey:@"path"],provider)) return YES;
    NSEnumerator *se=[[closurePayload objectForKey:@"symbolProviderRecords"] objectEnumerator]; NSDictionary *symbol=nil;
    while((symbol=[se nextObject])!=nil) {
        if(PCRCProviderReferenceMatchesToken([symbol objectForKey:@"providerPath"],provider) ||
           PCRCProviderReferenceMatchesToken([symbol objectForKey:@"providerEvidencePath"],provider)) return YES;
    }
    return NO;
}

static NSDictionary *PCRCCapabilityBuildRecord(void)
{
    NSString *exe=[[NSBundle mainBundle] executablePath]; NSString *hash=PCRCNonEmptyString(exe)?PCRCSHA256File(exe):nil;
    if (!PCRCNonEmptyString(hash)) return nil;
    NSMutableDictionary *d=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCRCCapabilitySchema,@"schema",hash,@"executableSHA256",PCRCCapabilityGeneration,@"capabilityGeneration",@"EVIDENCE_BOUND_USERSPACE_C_OBJC_WRAPPER_ADAPTER_SHIM_BRIDGE",@"supportedScope",PCRCStaticProfile,@"staticQualificationProfile",PCRCSourceProfile,@"languageProfile",nil];
    [d setObject:PCRCFingerprint(d) forKey:@"fingerprint"]; return d;
}

/* Falsification is a recorded runtime fact, not an applicability decision.
 * A broken or unreadable history is reported as UNKNOWN, never as falsification. */
static NSDictionary *PCRCPlanFalsificationFacts(NSString *root, NSString *planIdentifier)
{
    NSString *outcomes=(root!=nil ? PCRCOwnedDirectoryChild(root,@"RuntimeOutcomes",NO) : nil);
    NSString *candidates=(root!=nil ? PCRCOwnedDirectoryChild(root,@"Candidates",NO) : nil);
    NSString *specifications=(root!=nil ? PCRCOwnedDirectoryChild(root,@"Specifications",NO) : nil);
    NSString *plans=(root!=nil ? PCRCOwnedDirectoryChild(root,@"Plans",NO) : nil);
    NSDictionary *plan=(plans!=nil && PCRCSafeIdentifier(planIdentifier) ? PCRCReadRecord(PCRCOwnedRecordPath(plans,planIdentifier,NO)) : nil);
    NSString *delta=[plan objectForKey:@"interfaceDeltaFingerprint"];
    NSArray *files=(outcomes!=nil ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:outcomes error:NULL] : nil);
    BOOL falsified=NO, repeated=NO, unknown=NO, deltaUnknown=(!PCRCNonEmptyString(delta));
    NSEnumerator *fe=[files objectEnumerator]; NSString *file=nil;
    if (root==nil || !PCRCSafeIdentifier(planIdentifier) || plan==nil) unknown=YES;
    if (files==nil && root!=nil) {
        struct stat st; NSString *probe=[root stringByAppendingPathComponent:@"RuntimeOutcomes"];
        if (lstat([probe fileSystemRepresentation],&st)==0 || errno!=ENOENT) unknown=YES;
    }
    while((file=[fe nextObject])!=nil) {
        if ([file hasPrefix:@"."]) continue;
        if (![[file pathExtension] isEqualToString:@"plist"]) { unknown=YES; continue; }
        NSDictionary *outcome=PCRCReadRecord([outcomes stringByAppendingPathComponent:file]);
        NSString *state=[outcome objectForKey:@"state"];
        if (outcome==nil || ![[outcome objectForKey:@"recordType"] isEqualToString:@"RECONSTRUCTION_RUNTIME_OUTCOME_V1"] ||
            ![[outcome objectForKey:@"runtimeOutcomeIdentifier"] isEqualToString:[file stringByDeletingPathExtension]] ||
            !PCRCNonEmptyString(state) || [state UTF8String]==NULL ||
            strlen([state UTF8String]) != [state lengthOfBytesUsingEncoding:NSUTF8StringEncoding] ||
            !PCRCRecordStateIsAllowed(@"RECONSTRUCTION_RUNTIME_OUTCOME_V1",outcome)) { unknown=YES; continue; }
        if (![state isEqualToString:@"FALSIFIED"]) continue;
        NSString *candidateID=[outcome objectForKey:@"candidateIdentifier"];
        NSDictionary *candidate=(candidates!=nil && PCRCSafeIdentifier(candidateID) ? PCRCReadRecord(PCRCOwnedRecordPath(candidates,candidateID,NO)) : nil);
        NSString *specID=[candidate objectForKey:@"specificationIdentifier"];
        NSDictionary *spec=(specifications!=nil && PCRCSafeIdentifier(specID) ? PCRCReadRecord(PCRCOwnedRecordPath(specifications,specID,NO)) : nil);
        NSString *priorID=[spec objectForKey:@"planIdentifier"];
        NSDictionary *prior=(plans!=nil && PCRCSafeIdentifier(priorID) ? PCRCReadRecord(PCRCOwnedRecordPath(plans,priorID,NO)) : nil);
        if (candidate==nil || ![[candidate objectForKey:@"recordType"] isEqualToString:@"RECONSTRUCTION_CANDIDATE_V1"] || ![[candidate objectForKey:@"candidateIdentifier"] isEqualToString:candidateID] ||
            spec==nil || ![[spec objectForKey:@"recordType"] isEqualToString:@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1"] || ![[spec objectForKey:@"specificationIdentifier"] isEqualToString:specID] ||
            prior==nil || ![[prior objectForKey:@"recordType"] isEqualToString:@"RECONSTRUCTION_PLAN_V1"] || ![[prior objectForKey:@"planIdentifier"] isEqualToString:priorID]) { unknown=YES; continue; }
        NSDictionary *priorLineage=[prior objectForKey:@"lineage"], *candidateLineage=[candidate objectForKey:@"lineage"], *specLineage=[spec objectForKey:@"lineage"], *planLineage=[plan objectForKey:@"lineage"];
        NSArray *identityKeys=[NSArray arrayWithObjects:@"workspaceIncarnationIdentifier",@"investigationIdentifier",@"gapIdentifier",nil];
        if (![priorLineage isKindOfClass:[NSDictionary class]] || ![candidateLineage isKindOfClass:[NSDictionary class]] ||
            ![specLineage isKindOfClass:[NSDictionary class]] || ![planLineage isKindOfClass:[NSDictionary class]]) { unknown=YES; continue; }
        BOOL linked=YES, sameScope=YES;
        for (NSString *key in identityKeys) {
            id priorValue=[priorLineage objectForKey:key];
            if (![priorValue isKindOfClass:[NSString class]] || ![priorValue isEqual:[candidateLineage objectForKey:key]] || ![priorValue isEqual:[specLineage objectForKey:key]]) linked=NO;
            if (![priorValue isEqual:[planLineage objectForKey:key]]) sameScope=NO;
        }
        if (!linked) { unknown=YES; continue; }
        if ([[outcome objectForKey:@"outcomeScope"] isEqual:@"CANDIDATE_USER_TEST"] &&
            [outcome objectForKey:@"userTestEvidenceIdentifier"] == nil) { unknown=YES; continue; }
        if ([outcome objectForKey:@"userTestEvidenceIdentifier"] != nil) {
            if (!PCRCSafeIdentifier([outcome objectForKey:@"userTestEvidenceIdentifier"]) ||
                ![[outcome objectForKey:@"userTestOutcome"] isKindOfClass:[NSString class]] ||
                ![[outcome objectForKey:@"userTestOutcome"] isEqualToString:@"FAIL"]) { unknown=YES; continue; }
            continue;
        }
        if (!sameScope) continue;
        if ([priorID isEqualToString:planIdentifier]) falsified=YES;
        NSString *priorDelta=[prior objectForKey:@"interfaceDeltaFingerprint"];
        if (!PCRCNonEmptyString(priorDelta)) deltaUnknown=YES;
        else if (PCRCNonEmptyString(delta) && [priorDelta isEqualToString:delta]) repeated=YES;
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        (planIdentifier!=nil ? planIdentifier : @""),@"planIdentifier",
        (falsified ? @"FALSIFIED" : (unknown ? @"UNKNOWN" : @"NOT_RECORDED")),@"planOutcome",
        (repeated ? @"FALSIFIED_OUTCOME_RECORDED" : ((unknown || deltaUnknown) ? @"UNKNOWN" : @"NOT_RECORDED")),@"matchingDeltaOutcome",nil];
}

/* Read recorded plan outcomes independently of capability applicability. */
static NSDictionary *PCRCRecordedPlanOutcomes(NSString *root, NSDictionary *context, NSString *gapIdentifier)
{
    NSString *plans=(root!=nil ? PCRCOwnedDirectoryChild(root,@"Plans",NO) : nil);
    NSArray *files=(plans!=nil ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:plans error:NULL] : nil);
    NSMutableArray *facts=[NSMutableArray array]; BOOL unknown=(root==nil || plans==nil || files==nil);
    NSEnumerator *e=[files objectEnumerator]; NSString *file=nil;
    while((file=[e nextObject])!=nil) {
        if ([file hasPrefix:@"."]) continue;
        if (![[file pathExtension] isEqualToString:@"plist"]) { unknown=YES; continue; }
        NSDictionary *plan=PCRCReadRecord([plans stringByAppendingPathComponent:file]);
        NSString *identifier=[plan objectForKey:@"planIdentifier"];
        NSDictionary *lineage=([[plan objectForKey:@"lineage"] isKindOfClass:[NSDictionary class]] ? [plan objectForKey:@"lineage"] : nil);
        if (plan==nil || ![[plan objectForKey:@"recordType"] isEqualToString:@"RECONSTRUCTION_PLAN_V1"] ||
            !PCRCSafeIdentifier(identifier) || ![identifier isEqualToString:[file stringByDeletingPathExtension]] || lineage==nil) { unknown=YES; continue; }
        if (![[lineage objectForKey:@"workspaceIncarnationIdentifier"] isEqual:[context objectForKey:@"workspaceIncarnationIdentifier"]] ||
            ![[lineage objectForKey:@"investigationIdentifier"] isEqual:[context objectForKey:@"investigationIdentifier"]]) continue;
        if (PCRCNonEmptyString(gapIdentifier) && ![[lineage objectForKey:@"gapIdentifier"] isEqualToString:gapIdentifier]) continue;
        [facts addObject:PCRCPlanFalsificationFacts(root,identifier)];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:facts,@"plans",(unknown?@"UNKNOWN":@"COMPLETE"),@"planIndexState",nil];
}

static void PCRCCollectStaticQualificationClasses(PCEpistemicLedger *ledger, NSArray *refs, NSMutableSet *classes, NSMutableSet *visited)
{
    NSEnumerator *e=[refs objectEnumerator]; NSString *r=nil;
    while((r=[e nextObject])!=nil) {
        if([visited containsObject:r]) continue; [visited addObject:r];
        NSDictionary *ev=[ledger evidenceForIdentifier:r]; NSString *kind=[ev objectForKey:@"kind"];
        NSDictionary *d=([[ev objectForKey:@"details"] isKindOfClass:[NSDictionary class]]?[ev objectForKey:@"details"]:nil);
        if([kind isEqualToString:@"TOOL_RESULT"]) {
            NSString *tool=[d objectForKey:@"toolName"];
            if([tool isEqualToString:@"binary_lab_external_info"] || [tool isEqualToString:@"binary_lab_inventory_macho_tree"] || [tool isEqualToString:@"binary_lab_analyze_macho_symbols"] || [tool isEqualToString:@"binary_lab_analyze_macho_fixups"] || [tool isEqualToString:@"binary_lab_analyze_dyld_load_topology"] || [tool isEqualToString:@"binary_lab_compare_ppc_code_semantics"] || [tool isEqualToString:@"binary_lab_analyze_ppc_metadata_correspondence"] || [tool isEqualToString:@"binary_lab_analyze_ppc_standalone_correspondence"]) [classes addObject:@"MACHO_ARCHITECTURE"];
            if([tool isEqualToString:@"binary_lab_analyze_macho_symbols"] || [tool isEqualToString:@"binary_lab_analyze_macho_fixups"] || [tool isEqualToString:@"binary_lab_analyze_dyld_load_topology"] || [tool isEqualToString:@"binary_lab_compare_symbol_sets"] || [tool isEqualToString:@"binary_lab_analyze_kext_link_closure"] || [tool isEqualToString:@"binary_lab_analyze_kext_symbol_usage"]) [classes addObject:@"SYMBOL_PROVIDER_CLOSURE"];
            if([tool isEqualToString:@"binary_lab_compare_ppc_code_semantics"] || [tool isEqualToString:@"binary_lab_analyze_ppc_metadata_correspondence"] || [tool isEqualToString:@"binary_lab_analyze_ppc_standalone_correspondence"]) [classes addObject:@"PPC_SEMANTICS"];
        } else if([kind isEqualToString:@"VERIFICATION_BASIS"]) {
            NSArray *nested=([[d objectForKey:@"concrete_evidence_refs"] isKindOfClass:[NSArray class]]?[d objectForKey:@"concrete_evidence_refs"]:[NSArray array]);
            PCRCCollectStaticQualificationClasses(ledger,nested,classes,visited);
        }
    }
}

static NSSet *PCRCRequiredStaticQualificationClasses(NSDictionary *spec)
{
    NSMutableSet *required=[NSMutableSet set];
    NSEnumerator *e=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *u=nil;
    while((u=[e nextObject])!=nil) {
        NSString *ac=[u objectForKey:@"adaptationClass"];
        if([ac isEqualToString:@"ABI_WRAPPER"] || [ac isEqualToString:@"PARAMETER_TRANSLATION"] || [ac isEqualToString:@"DISPATCH_BRIDGE"] || [ac isEqualToString:@"PROVIDER_SUBSTITUTION"] || [ac isEqualToString:@"CALLBACK_ADAPTER"] || [ac isEqualToString:@"BEHAVIOURAL_REIMPLEMENTATION"] || [ac isEqualToString:@"OTHER"]) [required addObject:@"SYMBOL_PROVIDER_CLOSURE"];
        if([ac isEqualToString:@"BEHAVIOURAL_REIMPLEMENTATION"] || [ac isEqualToString:@"OTHER"]) [required addObject:@"PPC_SEMANTICS"];
    }
    return required;
}


static BOOL PCRCSpecRequiresCandidateSemanticEvidence(NSDictionary *spec)
{
    NSEnumerator *e=[[spec objectForKey:@"transformationUnits"] objectEnumerator];
    NSDictionary *unit=nil;
    while((unit=[e nextObject])!=nil) {
        NSString *adaptation=[unit objectForKey:@"adaptationClass"];
        if ([adaptation isEqualToString:@"BEHAVIOURAL_REIMPLEMENTATION"] ||
            [adaptation isEqualToString:@"OTHER"]) return YES;
    }
    return NO;
}

static NSString *PCRCResolvedRegularPath(NSString *path)
{
    if (!PCRCNonEmptyString(path)) return nil;
    NSString *standard=[path stringByStandardizingPath];
    BOOL isDir=NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:standard isDirectory:&isDir] || isDir) return nil;
    NSDictionary *attributes=[[NSFileManager defaultManager] fileAttributesAtPath:standard traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeRegular]) return nil;
    return [[standard stringByResolvingSymlinksInPath] stringByStandardizingPath];
}

static NSArray *PCRCStringsByAddingUniqueStrings(NSArray *base, NSArray *additional)
{
    NSMutableArray *out=[NSMutableArray array];
    NSEnumerator *e=[base objectEnumerator]; NSString *item=nil;
    while((item=[e nextObject])!=nil) if(PCRCNonEmptyString(item) && ![out containsObject:item]) [out addObject:item];
    e=[additional objectEnumerator];
    while((item=[e nextObject])!=nil) if(PCRCNonEmptyString(item) && ![out containsObject:item]) [out addObject:item];
    [out sortUsingSelector:@selector(compare:)];
    return out;
}

static NSString *PCRCEvidenceIdentifierFromToolRecordResult(NSDictionary *recordResult)
{
    if (![[recordResult objectForKey:@"ok"] boolValue]) return nil;
    NSDictionary *payload=([[recordResult objectForKey:@"result"] isKindOfClass:[NSDictionary class]]
        ? [recordResult objectForKey:@"result"] : nil);
    NSString *identifier=[payload objectForKey:@"evidenceIdentifier"];
    return PCRCNonEmptyString(identifier) ? identifier : nil;
}

static BOOL PCRCSemanticCount(id value, unsigned int *count)
{
    unsigned long long n;
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)value) || [value longLongValue]<0) return NO;
    n=[value unsignedLongLongValue];
    if (n>(unsigned long long)UINT_MAX) return NO;
    *count=(unsigned int)n;
    return YES;
}

static BOOL PCRCSemanticPayloadSupportsCandidateQualification(NSDictionary *payload)
{
    unsigned int comparable, exact, discriminating;
    if (![payload isKindOfClass:[NSDictionary class]]) return NO;
    if (![[payload objectForKey:@"complete"] boolValue] ||
        [[payload objectForKey:@"lowInformationRegion"] boolValue] ||
        [[payload objectForKey:@"unsupportedCount"] unsignedIntValue] != 0U ||
        !PCRCSemanticCount([payload objectForKey:@"comparableInstructionCount"],&comparable) || comparable==0U ||
        !PCRCSemanticCount([payload objectForKey:@"exactSemanticClassMatches"],&exact) || exact!=comparable ||
        !PCRCSemanticCount([payload objectForKey:@"discriminatingSemanticClassMatches"],&discriminating) || discriminating==0U ||
        [[payload objectForKey:@"discriminatingSignalCount"] unsignedIntValue] == 0U) return NO;
    if ([[payload objectForKey:@"criticalOrderingDifference"] boolValue] ||
        [[payload objectForKey:@"atomicProtocolDifference"] boolValue] ||
        [[payload objectForKey:@"memorySemanticDifference"] boolValue] ||
        [[payload objectForKey:@"conditionSemanticDifference"] boolValue] ||
        [[payload objectForKey:@"byteOrderSemanticDifference"] boolValue]) return NO;
    return YES;
}

static BOOL PCRCSemanticEvidenceConfigurationForProduct(PCEpistemicLedger *ledger,
    NSString *evidenceIdentifier,
    NSString *product,
    NSDictionary **argumentsOut)
{
    if (argumentsOut!=NULL) *argumentsOut=nil;
    if (ledger==nil || !PCRCNonEmptyString(evidenceIdentifier) || ![ledger evidenceIdentifierPassesCurrentIntegrity:evidenceIdentifier]) return NO;
    NSDictionary *evidence=[ledger evidenceForIdentifier:evidenceIdentifier];
    if (![[evidence objectForKey:@"kind"] isEqualToString:@"TOOL_RESULT"]) return NO;
    NSDictionary *details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [evidence objectForKey:@"details"] : nil);
    if (![[details objectForKey:@"toolName"] isEqualToString:@"binary_lab_compare_ppc_code_semantics"]) return NO;
    NSDictionary *arguments=([[details objectForKey:@"arguments"] isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"arguments"] : nil);
    NSDictionary *envelope=([[details objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [details objectForKey:@"result"] : nil);
    NSDictionary *payload=([[envelope objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [envelope objectForKey:@"result"] : nil);
    if (![[envelope objectForKey:@"ok"] boolValue] || !PCRCSemanticPayloadSupportsCandidateQualification(payload)) return NO;

    NSString *resolvedProduct=PCRCResolvedRegularPath(product);
    NSString *left=PCRCResolvedRegularPath([arguments objectForKey:@"left_path"]);
    NSString *right=PCRCResolvedRegularPath([arguments objectForKey:@"right_path"]);
    NSString *payloadLeft=PCRCResolvedRegularPath([payload objectForKey:@"leftPath"]);
    NSString *payloadRight=PCRCResolvedRegularPath([payload objectForKey:@"rightPath"]);
    BOOL productIsLeft=(resolvedProduct!=nil && [resolvedProduct isEqualToString:left] && [resolvedProduct isEqualToString:payloadLeft]);
    BOOL productIsRight=(resolvedProduct!=nil && [resolvedProduct isEqualToString:right] && [resolvedProduct isEqualToString:payloadRight]);
    if (!productIsLeft && !productIsRight) return NO;
    {
        NSString *otherArgument=(productIsLeft ? [arguments objectForKey:@"right_path"] : [arguments objectForKey:@"left_path"]);
        NSString *otherPayload=(productIsLeft ? [payload objectForKey:@"rightPath"] : [payload objectForKey:@"leftPath"]);
        NSString *otherResolved=(productIsLeft ? right : left), *payloadResolved=(productIsLeft ? payloadRight : payloadLeft);
        if (!PCRCNonEmptyString(otherArgument) || !PCRCNonEmptyString(otherPayload) ||
            (otherResolved!=nil && payloadResolved!=nil ? ![otherResolved isEqual:payloadResolved] :
             ![[otherArgument stringByStandardizingPath] isEqual:[otherPayload stringByStandardizingPath]])) return NO;
    }

    unsigned long long leftLength=[[arguments objectForKey:@"left_length"] unsignedLongLongValue];
    unsigned long long rightLength=[[arguments objectForKey:@"right_length"] unsignedLongLongValue];
    if (leftLength==0ULL || rightLength==0ULL || leftLength>0xffffffffULL || rightLength>0xffffffffULL ||
        (leftLength%4ULL)!=0ULL || (rightLength%4ULL)!=0ULL) return NO;
    if (argumentsOut!=NULL) *argumentsOut=arguments;
    return YES;
}

static void PCRCCollectCandidateSemanticConfigurations(PCEpistemicLedger *ledger,
    NSArray *references,
    NSString *product,
    NSMutableArray *configurations,
    NSMutableSet *visited)
{
    NSEnumerator *e=[references objectEnumerator]; NSString *identifier=nil;
    while((identifier=[e nextObject])!=nil) {
        if ([visited containsObject:identifier]) continue;
        [visited addObject:identifier];
        NSDictionary *arguments=nil;
        if (PCRCSemanticEvidenceConfigurationForProduct(ledger,identifier,product,&arguments)) {
            [configurations addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                identifier,@"evidenceIdentifier",arguments,@"arguments",nil]];
            continue;
        }
        NSDictionary *evidence=[ledger evidenceForIdentifier:identifier];
        if ([[evidence objectForKey:@"kind"] isEqualToString:@"VERIFICATION_BASIS"]) {
            NSDictionary *details=([[evidence objectForKey:@"details"] isKindOfClass:[NSDictionary class]] ? [evidence objectForKey:@"details"] : nil);
            NSArray *nested=([[details objectForKey:@"concrete_evidence_refs"] isKindOfClass:[NSArray class]] ? [details objectForKey:@"concrete_evidence_refs"] : nil);
            if (nested!=nil) PCRCCollectCandidateSemanticConfigurations(ledger,nested,product,configurations,visited);
        }
    }
}


static unsigned int PCRCSourceLineCount(NSString *source)
{
    if (![source isKindOfClass:[NSString class]] || [source length]==0U) return 0U;
    unsigned int lines=1U; NSUInteger i=0U,length=[source length];
    for(i=0U;i<length;i++) if([source characterAtIndex:i]=='\n') lines++;
    return lines;
}

static NSDictionary *PCRCTransformationUnitForIdentifier(NSDictionary *spec, NSString *identifier)
{
    NSEnumerator *e=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *unit=nil;
    while((unit=[e nextObject])!=nil)
        if([[unit objectForKey:@"transformationIdentifier"] isEqualToString:identifier]) return unit;
    return nil;
}

static NSString *PCRCTransformationIdentifierForSourcePath(NSDictionary *candidate, NSString *sourcePath)
{
    NSEnumerator *e=[[candidate objectForKey:@"sourceCoverage"] objectEnumerator]; NSDictionary *coverage=nil;
    while((coverage=[e nextObject])!=nil) {
        if(![[coverage objectForKey:@"path"] isEqualToString:sourcePath]) continue;
        NSArray *ids=[coverage objectForKey:@"transformationIdentifiers"];
        if([ids isKindOfClass:[NSArray class]] && [ids count]==1U && PCRCNonEmptyString([ids objectAtIndex:0U])) return [ids objectAtIndex:0U];
        return nil;
    }
    return nil;
}

static NSString *PCRCObjectLeafNameForSourcePath(NSString *sourcePath)
{
    NSString *fp=PCRCFingerprint(sourcePath);
    if(!PCRCNonEmptyString(fp) || [fp length]<24U) return nil;
    return [NSString stringWithFormat:@"unit-%@.o",[fp substringToIndex:24U]];
}

static PCBinaryLabProcessResult PCRCRunArguments(NSString *executable, NSArray *arguments, NSString *workingDirectory, NSString *stdoutPath, NSString *stderrPath)
{
    PCBinaryLabProcessResult result; memset(&result,0,sizeof(result)); result.exitStatus=-1;
    if(!PCRCNonEmptyString(executable) || ![arguments isKindOfClass:[NSArray class]] || [arguments count]==0U) return result;
    char **argv=(char **)calloc((size_t)[arguments count]+1U,sizeof(char *));
    if(argv==NULL) return result;
    unsigned int i=0U;
    for(i=0U;i<(unsigned int)[arguments count];i++) argv[i]=(char *)[[arguments objectAtIndex:i] fileSystemRepresentation];
    PCBinaryLabProcessLimits limits; PCBinaryLabProcessLimitsDefault(&limits);
    limits.wallClockSeconds=0U; limits.cpuSeconds=0U; limits.outputBytes=8UL*1024UL*1024UL;
    /* W1-14-017: the candidate build runs in the same rebuilt, scrubbed environment as every other Binary Lab child
     * (Autonomy, Static), not the app's process-wide environ: CPATH, LIBRARY_PATH, GCC_EXEC_PREFIX, SDKROOT, DYLD_* and any
     * credential in the app environment can neither steer the build nor leak into it, so the output is a function of the
     * declared sources and arguments only. */
    {
        char *envp[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/empty", "LANG=C", "LC_ALL=C", "TMPDIR=/tmp", NULL };
        result=PCBinaryLabRunProcess([executable fileSystemRepresentation],argv,envp,[workingDirectory fileSystemRepresentation],[stdoutPath fileSystemRepresentation],[stderrPath fileSystemRepresentation],&limits);
    }
    free(argv); return result;
}

/* An interrupted or incomplete process does not establish a source defect. */
static NSString *PCRCIncompleteProcessCode(const PCBinaryLabProcessResult *r)
{
    if (r->cancelled) return @"RECONSTRUCTION_BUILD_CANCELLED";
    if (r->terminationFailed || r->processGroupResidual || r->timedOut || r->outputLimitExceeded)
        return @"RECONSTRUCTION_BUILD_PROCESS_UNSETTLED";
    return @"RECONSTRUCTION_BUILD_EVIDENCE_INCOMPLETE";
}

static NSDictionary *PCRCProcessFacts(const PCBinaryLabProcessResult *r)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSString stringWithUTF8String:PCBinaryLabProcessEffectiveStatusName(r)], @"effectiveStatus",
        [NSNumber numberWithBool:r->launched], @"launched",
        [NSNumber numberWithBool:r->execFailed], @"execFailed",
        [NSNumber numberWithBool:r->limitSetupFailed], @"limitSetupFailed",
        [NSNumber numberWithInt:r->exitStatus], @"exitStatus",
        [NSNumber numberWithBool:r->captureComplete], @"captureComplete",
        [NSNumber numberWithBool:r->pipesAbandoned], @"pipesAbandoned",
        [NSNumber numberWithBool:r->processGroupResidual], @"processGroupResidual",
        [NSNumber numberWithBool:r->terminationFailed], @"terminationFailed",
        [NSNumber numberWithBool:r->waitFailed], @"waitFailed",
        [NSNumber numberWithBool:r->cancelled], @"cancelled",
        [NSNumber numberWithBool:r->timedOut], @"timedOut",
        [NSNumber numberWithBool:r->outputLimitExceeded], @"outputLimitExceeded",
        [NSNumber numberWithInt:r->signalNumber], @"signalNumber", nil];
}

static BOOL PCRCCleanProcessFacts(NSDictionary *facts)
{
    NSArray *keys=[NSArray arrayWithObjects:@"launched",@"execFailed",@"limitSetupFailed",@"exitStatus",@"captureComplete",@"pipesAbandoned",@"processGroupResidual",@"terminationFailed",@"waitFailed",@"cancelled",@"timedOut",@"outputLimitExceeded",@"signalNumber",nil];
    NSEnumerator *e; NSString *key;
    if (![facts isKindOfClass:[NSDictionary class]]) return NO;
    e=[keys objectEnumerator];
    while ((key=[e nextObject]) != nil)
        if (![[facts objectForKey:key] isKindOfClass:[NSNumber class]]) return NO;
    return [[facts objectForKey:@"effectiveStatus"] isKindOfClass:[NSString class]] &&
        [[facts objectForKey:@"effectiveStatus"] isEqualToString:@"COMPLETED_CLEAN"] &&
        [[facts objectForKey:@"launched"] boolValue] &&
        ![[facts objectForKey:@"execFailed"] boolValue] &&
        ![[facts objectForKey:@"limitSetupFailed"] boolValue] &&
        [[facts objectForKey:@"exitStatus"] isEqualToNumber:[NSNumber numberWithInt:0]] &&
        [[facts objectForKey:@"signalNumber"] isEqualToNumber:[NSNumber numberWithInt:0]] &&
        [[facts objectForKey:@"captureComplete"] boolValue] &&
        ![[facts objectForKey:@"pipesAbandoned"] boolValue] &&
        ![[facts objectForKey:@"processGroupResidual"] boolValue] &&
        ![[facts objectForKey:@"terminationFailed"] boolValue] &&
        ![[facts objectForKey:@"waitFailed"] boolValue] &&
        ![[facts objectForKey:@"cancelled"] boolValue] &&
        ![[facts objectForKey:@"timedOut"] boolValue] &&
        ![[facts objectForKey:@"outputLimitExceeded"] boolValue];
}

static BOOL PCRCBuildHasCleanPhases(NSDictionary *build)
{
    NSArray *objects=[build objectForKey:@"objectCompileRecords"];
    NSEnumerator *e; NSDictionary *object;
    if (!PCRCCleanProcessFacts([build objectForKey:@"syntaxProcessFacts"]) ||
        !PCRCCleanProcessFacts([build objectForKey:@"linkProcessFacts"]) ||
        ![objects isKindOfClass:[NSArray class]] || [objects count]==0) return NO;
    e=[objects objectEnumerator];
    while ((object=[e nextObject]) != nil)
        if (![object isKindOfClass:[NSDictionary class]] || !PCRCCleanProcessFacts([object objectForKey:@"processFacts"])) return NO;
    return YES;
}

static NSArray *PCRCParseMakeDependencyData(NSData *data)
{
    if(data==nil) return nil;
    NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if(text==nil) text=[[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    if(text==nil) return nil;

    /* GCC emits Makefile syntax.  Collapse escaped physical newlines first,
     * then parse the dependency side while honouring backslash escapes.  V1
     * does not accept malformed/ambiguous dependency syntax. */
    NSMutableString *logical=[NSMutableString stringWithString:text];
    [logical replaceOccurrencesOfString:@"\\\r\n" withString:@" " options:0 range:NSMakeRange(0,[logical length])];
    [logical replaceOccurrencesOfString:@"\\\n" withString:@" " options:0 range:NSMakeRange(0,[logical length])];
    NSUInteger colon=NSNotFound; BOOL escaped=NO; NSUInteger i=0U;
    for(i=0U;i<[logical length];i++) {
        unichar c=[logical characterAtIndex:i];
        if(escaped) { escaped=NO; continue; }
        if(c=='\\') { escaped=YES; continue; }
        if(c==':') { colon=i; break; }
    }
    if(colon==NSNotFound || colon+1U>=[logical length]) return nil;
    NSString *rhs=[logical substringFromIndex:colon+1U];
    NSMutableArray *tokens=[NSMutableArray array]; NSMutableString *token=[NSMutableString string]; escaped=NO;
    NSCharacterSet *ws=[NSCharacterSet whitespaceAndNewlineCharacterSet];
    for(i=0U;i<[rhs length];i++) {
        unichar c=[rhs characterAtIndex:i];
        if(escaped) { [token appendFormat:@"%C",c]; escaped=NO; continue; }
        if(c=='\\') { escaped=YES; continue; }
        if([ws characterIsMember:c]) {
            if([token length]>0U) { [tokens addObject:[NSString stringWithString:token]]; [token setString:@""]; }
            continue;
        }
        [token appendFormat:@"%C",c];
    }
    if(escaped) return nil;
    if([token length]>0U) [tokens addObject:[NSString stringWithString:token]];
    return [tokens count]>0U ? tokens : nil;
}

static BOOL PCRCDependencyPathAllowed(NSString *dependency, NSString *sourcePath, NSString *sdkPath)
{
    if(!PCRCNonEmptyString(dependency) || !PCRCNonEmptyString(sourcePath) || !PCRCNonEmptyString(sdkPath)) return NO;
    NSString *dep=[[dependency stringByStandardizingPath] stringByResolvingSymlinksInPath];
    NSString *source=[[sourcePath stringByStandardizingPath] stringByResolvingSymlinksInPath];
    NSString *sdk=[[sdkPath stringByStandardizingPath] stringByResolvingSymlinksInPath];
    if([dep isEqualToString:source]) return YES;
    NSString *sdkPrefix=[sdk hasSuffix:@"/"] ? sdk : [sdk stringByAppendingString:@"/"];
    if([dep hasPrefix:sdkPrefix]) return YES;

    /* GCC's compiler-owned intrinsic headers live outside -isysroot.  Permit
     * only the exact Developer GCC tree; arbitrary host-local include roots
     * remain outside the V1 build authority. */
    NSString *developerGCC=@"/Developer/usr/lib/gcc/";
    if([dep hasPrefix:developerGCC]) return YES;
    return NO;
}

static NSDictionary *PCRCValidateDependencyManifest(NSString *dependencyPath, NSString *sourcePath, NSString *sdkPath, int *availability)
{
    NSData *depData=PCRCReadBoundRegularFile(dependencyPath,4ULL*1024ULL*1024ULL);
    NSArray *raw=PCRCParseMakeDependencyData(depData);
    if(availability) *availability=-1;
    if(![raw isKindOfClass:[NSArray class]]) return nil;
    if(availability) *availability=1;
    NSMutableArray *normal=[NSMutableArray array];
    NSEnumerator *e=[raw objectEnumerator]; NSString *dep=nil;
    while((dep=[e nextObject])!=nil) {
        NSString *standard=[[dep stringByStandardizingPath] stringByResolvingSymlinksInPath];
        if(!PCRCNonEmptyString(standard) || !PCRCDependencyPathAllowed(standard,sourcePath,sdkPath)) return nil;
        if(![normal containsObject:standard]) [normal addObject:standard];
    }
    NSString *source=[[sourcePath stringByStandardizingPath] stringByResolvingSymlinksInPath];
    if(![normal containsObject:source]) return nil;
    [normal sortUsingSelector:@selector(compare:)];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"GCC40_MD_DEPENDENCY_FENCE_V1",@"profile",normal,@"dependencies",PCRCSHA256Data(depData),@"dependencyFileSHA256",nil];
}

static NSDictionary *PCRCParseGeneratedLinkMap(NSString *mapPath, NSArray *objectRecords)
{
    NSData *data=PCRCReadBoundRegularFile(mapPath,16ULL*1024ULL*1024ULL);
    if(data==nil) return nil;
    NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if(text==nil) text=[[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    if(text==nil) return nil;

    NSMutableDictionary *generatedByCanonicalPath=[NSMutableDictionary dictionary];
    NSMutableSet *expectedObjectPaths=[NSMutableSet set];
    NSEnumerator *ore=[objectRecords objectEnumerator]; NSDictionary *objectRecord=nil;
    while((objectRecord=[ore nextObject])!=nil) {
        NSString *objectPath=[objectRecord objectForKey:@"objectPath"];
        NSString *canonical=(PCRCNonEmptyString(objectPath) ? [[objectPath stringByStandardizingPath] stringByResolvingSymlinksInPath] : nil);
        if(!PCRCNonEmptyString(canonical) || [generatedByCanonicalPath objectForKey:canonical]!=nil || [expectedObjectPaths containsObject:canonical]) return nil;
        [generatedByCanonicalPath setObject:objectRecord forKey:canonical];
        [expectedObjectPaths addObject:canonical];
    }

    NSMutableDictionary *boundByIndex=[NSMutableDictionary dictionary];
    NSMutableSet *seenObjectIndices=[NSMutableSet set];
    NSMutableSet *boundGeneratedObjectPaths=[NSMutableSet set];
    NSMutableSet *generatedObjectsWithSymbols=[NSMutableSet set];
    NSMutableArray *symbols=[NSMutableArray array];
    BOOL inObjects=NO,inSymbols=NO,sawObjectHeader=NO,sawSymbolHeader=NO;
    NSArray *lines=[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSEnumerator *le=[lines objectEnumerator]; NSString *line=nil;
    while((line=[le nextObject])!=nil) {
        if([line hasPrefix:@"# Object files:"]) { inObjects=YES; inSymbols=NO; sawObjectHeader=YES; continue; }
        if([line hasPrefix:@"# Symbols:"]) { inObjects=NO; inSymbols=YES; sawSymbolHeader=YES; continue; }
        if([line hasPrefix:@"# Dead Stripped Symbols:"]) { inObjects=NO; inSymbols=NO; continue; }
        if([line hasPrefix:@"# Sections:"]) { inObjects=NO; inSymbols=NO; continue; }
        if([line hasPrefix:@"#"]) continue;
        if(inObjects) {
            NSRange open=[line rangeOfString:@"["]; NSRange close=[line rangeOfString:@"]"];
            if(open.location==NSNotFound || close.location==NSNotFound || close.location<=open.location) continue;
            NSString *indexText=[[line substringWithRange:NSMakeRange(open.location+1U,close.location-open.location-1U)] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSCharacterSet *asciiDigits=[NSCharacterSet characterSetWithCharactersInString:@"0123456789"];
            if(!PCRCNonEmptyString(indexText) || [indexText rangeOfCharacterFromSet:[asciiDigits invertedSet]].location!=NSNotFound) return nil;
            unsigned long long indexULL=strtoull([indexText UTF8String],NULL,10);
            if(indexULL>(unsigned long long)INT_MAX) return nil;
            NSNumber *indexKey=[NSNumber numberWithInt:(int)indexULL];
            if([seenObjectIndices containsObject:indexKey]) return nil;
            [seenObjectIndices addObject:indexKey];
            NSString *path=[[line substringFromIndex:close.location+1U] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSString *canonicalPath=(PCRCNonEmptyString(path) ? [[path stringByStandardizingPath] stringByResolvingSymlinksInPath] : nil);
            NSDictionary *generated=(PCRCNonEmptyString(canonicalPath) ? [generatedByCanonicalPath objectForKey:canonicalPath] : nil);
            if(generated!=nil) {
                NSString *objectPath=canonicalPath;
                /* Every expected generated object must have exactly one linker-map
                 * object identity.  Duplicate indices or duplicate aliases are an
                 * incomplete/ambiguous attribution, never a complete map. */
                if([boundByIndex objectForKey:indexKey]!=nil || [boundGeneratedObjectPaths containsObject:objectPath]) return nil;
                [boundByIndex setObject:generated forKey:indexKey];
                [boundGeneratedObjectPaths addObject:objectPath];
            }
            continue;
        }
        if(inSymbols) {
            const char *c=[line UTF8String]; unsigned long long address=0ULL,size=0ULL; int index=-1;
            if(c==NULL || sscanf(c,"%llx %llx [%d]",&address,&size,&index)!=3) continue;
            NSDictionary *generated=[boundByIndex objectForKey:[NSNumber numberWithInt:index]];
            if(generated==nil) continue;
            /* A generated symbol whose extent is zero or wraps cannot be
             * mechanically attributed to the final image.  Do not silently
             * discard it and later call the link map complete. */
            if(size==0ULL || address+size<address) return nil;
            NSRange close=[line rangeOfString:@"]"];
            if(close.location==NSNotFound) return nil;
            NSString *name=[[line substringFromIndex:close.location+1U] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            NSString *objectPath=[generated objectForKey:@"objectPath"];
            [symbols addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithUnsignedLongLong:address],@"address",[NSNumber numberWithUnsignedLongLong:size],@"size",
                (PCRCNonEmptyString(name)?name:@"<unnamed>"),@"symbolName",objectPath,@"objectPath",
                [generated objectForKey:@"sourcePath"],@"sourcePath",[generated objectForKey:@"transformationIdentifier"],@"transformationIdentifier",nil]];
            [generatedObjectsWithSymbols addObject:objectPath];
        }
    }
    if(!sawObjectHeader || !sawSymbolHeader || [boundByIndex count] != [objectRecords count] ||
       ![boundGeneratedObjectPaths isEqualToSet:expectedObjectPaths] ||
       ![generatedObjectsWithSymbols isEqualToSet:expectedObjectPaths]) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:
        PCRCLinkMapProfile,@"profile",PCRCSHA256Data(data),@"sha256",[NSNumber numberWithBool:YES],@"complete",
        objectRecords,@"objectBindings",symbols,@"generatedSymbols",nil];
}

static NSArray *PCRCBehaviouralTransformationIdentifiers(NSDictionary *spec)
{
    NSMutableArray *ids=[NSMutableArray array];
    NSEnumerator *e=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *unit=nil;
    while((unit=[e nextObject])!=nil) {
        NSString *adaptation=[unit objectForKey:@"adaptationClass"];
        if([adaptation isEqualToString:@"BEHAVIOURAL_REIMPLEMENTATION"] || [adaptation isEqualToString:@"OTHER"])
            [ids addObject:[unit objectForKey:@"transformationIdentifier"]];
    }
    [ids sortUsingSelector:@selector(compare:)]; return ids;
}

static unsigned long PCRCReadBigEndianUInt32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

static NSString *PCRCSectionIdentityKey(unsigned long long address, unsigned long long size, unsigned long long fileOffset)
{
    return [NSString stringWithFormat:@"%llu:%llu:%llu",address,size,fileOffset];
}

static NSSet *PCRCInstructionSectionKeysForProduct(NSString *product)
{
    /* Reconstruction-private executable-section classification.  Do not widen
     * the shared Binary Lab debug-material schema merely to support this gate.
     * The candidate is required elsewhere to be a single 32-bit PPC Mach-O;
     * anything else fails closed here and is then rejected by static qualification. */
    NSData *data=PCRCReadBoundRegularFile(product,64ULL*1024ULL*1024ULL);
    if(data==nil || [data length]<28U) return nil;
    const unsigned char *bytes=(const unsigned char *)[data bytes];
    unsigned long long length=(unsigned long long)[data length];
    if(PCRCReadBigEndianUInt32(bytes)!=0xfeedfaceUL || PCRCReadBigEndianUInt32(bytes+4U)!=18UL) return nil;
    unsigned long ncmds=PCRCReadBigEndianUInt32(bytes+16U);
    unsigned long sizeofcmds=PCRCReadBigEndianUInt32(bytes+20U);
    if(ncmds==0UL || ncmds>65535UL) return nil;
    unsigned long long loadEnd=28ULL+(unsigned long long)sizeofcmds;
    if(loadEnd<28ULL || loadEnd>length) return nil;

    NSMutableSet *instruction=[NSMutableSet set];
    unsigned long long offset=28ULL; unsigned long i=0UL;
    for(i=0UL;i<ncmds;i++) {
        if(offset+8ULL<offset || offset+8ULL>loadEnd) return nil;
        unsigned long cmd=PCRCReadBigEndianUInt32(bytes+(NSUInteger)offset);
        unsigned long cmdsize=PCRCReadBigEndianUInt32(bytes+(NSUInteger)offset+4U);
        if(cmdsize<8UL || offset+(unsigned long long)cmdsize<offset || offset+(unsigned long long)cmdsize>loadEnd) return nil;
        if(cmd==1UL) { /* LC_SEGMENT, 32-bit */
            if(cmdsize<56UL) return nil;
            unsigned long nsects=PCRCReadBigEndianUInt32(bytes+(NSUInteger)offset+48U);
            if(nsects>4096UL) return nil;
            unsigned long long needed=56ULL+(unsigned long long)nsects*68ULL;
            if(needed<56ULL || needed>(unsigned long long)cmdsize) return nil;
            unsigned long long sectionOffset=offset+56ULL; unsigned long j=0UL;
            for(j=0UL;j<nsects;j++,sectionOffset+=68ULL) {
                if(sectionOffset+68ULL<sectionOffset || sectionOffset+68ULL>offset+(unsigned long long)cmdsize) return nil;
                unsigned long address=PCRCReadBigEndianUInt32(bytes+(NSUInteger)sectionOffset+32U);
                unsigned long sectionSize=PCRCReadBigEndianUInt32(bytes+(NSUInteger)sectionOffset+36U);
                unsigned long fileOffset=PCRCReadBigEndianUInt32(bytes+(NSUInteger)sectionOffset+40U);
                unsigned long flags=PCRCReadBigEndianUInt32(bytes+(NSUInteger)sectionOffset+56U);
                if((flags & 0x80000000UL)!=0UL || (flags & 0x00000400UL)!=0UL)
                    [instruction addObject:PCRCSectionIdentityKey((unsigned long long)address,(unsigned long long)sectionSize,(unsigned long long)fileOffset)];
            }
        }
        offset+=(unsigned long long)cmdsize;
    }
    if(offset!=loadEnd || [instruction count]==0U) return nil;
    return instruction;
}

static NSArray *PCRCGeneratedCodeRanges(NSDictionary *candidateDebug, NSDictionary *build)
{
    NSDictionary *payload=([candidateDebug objectForKey:@"result"]); NSDictionary *macho=[payload objectForKey:@"machO"];
    NSArray *slices=[macho objectForKey:@"slices"];
    if(![slices isKindOfClass:[NSArray class]] || [slices count]!=1U) return nil;
    NSDictionary *slice=[slices objectAtIndex:0U]; NSArray *sections=[slice objectForKey:@"sections"];
    NSArray *symbols=[build objectForKey:@"linkMapGeneratedSymbols"];
    NSSet *instructionSections=PCRCInstructionSectionKeysForProduct([build objectForKey:@"outputExecutablePath"]);
    if(![sections isKindOfClass:[NSArray class]] || ![symbols isKindOfClass:[NSArray class]] || [symbols count]==0U || instructionSections==nil) return nil;
    NSMutableArray *ranges=[NSMutableArray array]; NSEnumerator *syme=[symbols objectEnumerator]; NSDictionary *symbol=nil;
    while((symbol=[syme nextObject])!=nil) {
        unsigned long long address=[[symbol objectForKey:@"address"] unsignedLongLongValue];
        unsigned long long size=[[symbol objectForKey:@"size"] unsignedLongLongValue];
        if(size==0ULL || address+size<address) return nil;

        NSDictionary *matchedSection=nil; unsigned int matches=0U;
        NSEnumerator *se=[sections objectEnumerator]; NSDictionary *section=nil;
        while((section=[se nextObject])!=nil) {
            unsigned long long sectionAddress=[[section objectForKey:@"address"] unsignedLongLongValue];
            unsigned long long sectionSize=[[section objectForKey:@"size"] unsignedLongLongValue];
            if(sectionSize==0ULL || sectionAddress+sectionSize<sectionAddress) continue;
            if(address<sectionAddress || address+size>sectionAddress+sectionSize) continue;
            matchedSection=section; matches++;
        }
        /* Every generated live symbol must resolve to exactly one final Mach-O
         * section.  Zero matches is unmapped generated material; multiple matches
         * is ambiguous attribution.  Both withhold static qualification. */
        if(matches!=1U || matchedSection==nil) return nil;

        NSString *sectionName=[[matchedSection objectForKey:@"sectionName"] description];
        unsigned long long sectionAddress=[[matchedSection objectForKey:@"address"] unsignedLongLongValue];
        unsigned long long sectionSize=[[matchedSection objectForKey:@"size"] unsignedLongLongValue];
        unsigned long long sectionFileOffset=[[matchedSection objectForKey:@"fileOffset"] unsignedLongLongValue];
        NSString *sectionKey=PCRCSectionIdentityKey(sectionAddress,sectionSize,sectionFileOffset);
        if([instructionSections containsObject:sectionKey]) {
            unsigned long long delta=address-sectionAddress;
            if(sectionFileOffset+delta<sectionFileOffset) return nil;
            unsigned long long fileOffset=sectionFileOffset+delta;
            if(fileOffset+size<fileOffset) return nil;
            NSMutableDictionary *range=[NSMutableDictionary dictionaryWithDictionary:symbol];
            [range setObject:[NSNumber numberWithUnsignedLongLong:fileOffset] forKey:@"fileOffset"];
            [range setObject:sectionName forKey:@"sectionName"];
            [ranges addObject:range];
        }
    }
    return ranges;
}

static BOOL PCRCCandidateRangeForSemanticArguments(NSDictionary *arguments, NSString *product, unsigned long long *offsetOut, unsigned long long *lengthOut)
{
    if(offsetOut!=NULL) *offsetOut=0ULL; if(lengthOut!=NULL) *lengthOut=0ULL;
    NSString *resolvedProduct=PCRCResolvedRegularPath(product);
    NSString *left=PCRCResolvedRegularPath([arguments objectForKey:@"left_path"]);
    NSString *right=PCRCResolvedRegularPath([arguments objectForKey:@"right_path"]);
    BOOL isLeft=(resolvedProduct!=nil && [resolvedProduct isEqualToString:left]);
    BOOL isRight=(resolvedProduct!=nil && [resolvedProduct isEqualToString:right]);
    if(isLeft==isRight) return NO;
    NSString *offsetKey=(isLeft ? @"left_offset" : @"right_offset");
    NSString *lengthKey=(isLeft ? @"left_length" : @"right_length");
    id offsetValue=[arguments objectForKey:offsetKey];
    id lengthValue=[arguments objectForKey:lengthKey];
    unsigned long long offset=0ULL, length=0ULL;
    if((offsetValue!=nil && !PCCheckedUnsignedLongLong(offsetValue,&offset)) ||
       (lengthValue!=nil && !PCCheckedUnsignedLongLong(lengthValue,&length))) return NO;
    if(length==0ULL || offset+length<offset) return NO;
    if(offsetOut!=NULL) *offsetOut=offset; if(lengthOut!=NULL) *lengthOut=length; return YES;
}

static NSArray *PCRCRequiredSemanticRangesForBehaviouralUnits(NSDictionary *spec, NSArray *generatedCodeRanges)
{
    NSArray *behavioural=PCRCBehaviouralTransformationIdentifiers(spec); NSMutableArray *required=[NSMutableArray array];
    NSEnumerator *be=[behavioural objectEnumerator]; NSString *tid=nil;
    while((tid=[be nextObject])!=nil) {
        BOOL any=NO; NSEnumerator *re=[generatedCodeRanges objectEnumerator]; NSDictionary *range=nil;
        while((range=[re nextObject])!=nil) {
            if(![[range objectForKey:@"transformationIdentifier"] isEqualToString:tid]) continue;
            any=YES; unsigned long long size=[[range objectForKey:@"size"] unsignedLongLongValue];
            if(size==0ULL || (size%4ULL)!=0ULL) return nil;
            [required addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                tid,@"transformationIdentifier",[range objectForKey:@"fileOffset"],@"candidateOffset",[range objectForKey:@"size"],@"candidateLength",
                [range objectForKey:@"symbolName"],@"symbolName",[range objectForKey:@"sourcePath"],@"sourcePath",nil]];
        }
        if(!any) return nil;
    }
    return required;
}

/* The retained reference citation, not the comparison record, binds the opposite side. */
static NSString *PCRCSemanticAssignedTransformation(unsigned long long start, unsigned long long length, NSArray *allRanges)
{
    unsigned long long end=start+length;
    NSMutableSet *ids=[NSMutableSet set];
    NSEnumerator *e; NSDictionary *range;
    if(end<start) return nil;
    e=[allRanges objectEnumerator];
    while((range=[e nextObject])!=nil) {
        unsigned long long a=[[range objectForKey:@"fileOffset"] unsignedLongLongValue], n=[[range objectForKey:@"size"] unsignedLongLongValue];
        if(a+n<a) return nil;
        if(start<a+n && a<end && PCRCNonEmptyString([range objectForKey:@"transformationIdentifier"])) [ids addObject:[range objectForKey:@"transformationIdentifier"]];
    }
    return [ids count]==1U ? [[ids allObjects] objectAtIndex:0U] : nil;
}

/* 1 means proved, 0 is measured mismatch or insufficient scope, -1 is unavailable. */
static int PCRCSemanticReferenceMatches(PCEpistemicLedger *ledger, NSDictionary *spec, NSDictionary *arguments, NSString *product, NSString *transformation, NSString **proof)
{
    NSString *resolved=PCRCResolvedRegularPath(product), *left=PCRCResolvedRegularPath([arguments objectForKey:@"left_path"]), *right=PCRCResolvedRegularPath([arguments objectForKey:@"right_path"]);
    NSString *other, *offsetKey, *lengthKey, *hash;
    NSData *bytes;
    struct stat candidateStat,otherStat;
    unsigned long long offset=0ULL,length=0ULL;
    NSEnumerator *ue; NSDictionary *unit=nil;
    BOOL candidateLeft, candidateRight;
    if(proof) *proof=nil;
    if(!PCRCNonEmptyString(transformation)) return 0;
    if(resolved==nil) return -1;
    if(left==nil || right==nil) {
        NSString *unresolved=(left==nil ? [arguments objectForKey:@"left_path"] : [arguments objectForKey:@"right_path"]);
        if(PCRCNonEmptyString(unresolved) && stat([product fileSystemRepresentation],&candidateStat)==0 &&
           stat([unresolved fileSystemRepresentation],&otherStat)==0 &&
           candidateStat.st_dev==otherStat.st_dev && candidateStat.st_ino==otherStat.st_ino) return 0;
        return -1;
    }
    ue=[[spec objectForKey:@"transformationUnits"] objectEnumerator];
    while((unit=[ue nextObject])!=nil) if([[unit objectForKey:@"transformationIdentifier"] isEqual:transformation]) break;
    if(unit==nil || ![[unit objectForKey:@"referenceBehaviorEvidenceReferences"] isKindOfClass:[NSArray class]] ||
       [[unit objectForKey:@"referenceBehaviorEvidenceReferences"] count]==0U) return 0;
    candidateLeft=[resolved isEqual:left]; candidateRight=[resolved isEqual:right];
    if(candidateLeft==candidateRight) return 0;
    other=[arguments objectForKey:(candidateLeft?@"right_path":@"left_path")];
    offsetKey=(candidateLeft?@"right_offset":@"left_offset"); lengthKey=(candidateLeft?@"right_length":@"left_length");
    if(!PCRCNonEmptyString(other) || ([arguments objectForKey:offsetKey]!=nil && !PCCheckedUnsignedLongLong([arguments objectForKey:offsetKey],&offset)) ||
       !PCCheckedUnsignedLongLong([arguments objectForKey:lengthKey],&length) || length==0ULL || length>UINT_MAX || offset+length<offset) return 0;
    if(stat([product fileSystemRepresentation],&candidateStat)!=0 || stat([other fileSystemRepresentation],&otherStat)!=0) return -1;
    if(candidateStat.st_dev==otherStat.st_dev && candidateStat.st_ino==otherStat.st_ino) return 0;
    bytes=PCRCReadBoundRegularFile(other,256ULL*1024ULL*1024ULL);
    if(bytes==nil) return -1;
    if([bytes length]>=4U) {
        const unsigned char *magic=(const unsigned char *)[bytes bytes];
        if((magic[0]==0xcaU && magic[1]==0xfeU && magic[2]==0xbaU && (magic[3]==0xbeU || magic[3]==0xbfU)) ||
           ((magic[0]==0xbeU || magic[0]==0xbfU) && magic[1]==0xbaU && magic[2]==0xfeU && magic[3]==0xcaU)) return 0;
        if((magic[0]==0xfeU && magic[1]==0xedU && magic[2]==0xfaU && (magic[3]==0xceU || magic[3]==0xcfU)) ||
           ((magic[0]==0xceU || magic[0]==0xcfU) && magic[1]==0xfaU && magic[2]==0xedU && magic[3]==0xfeU)) {
            BOOL big=(magic[0]==0xfeU);
            unsigned int cpu;
            if([bytes length]<8U || (big ? magic[3]==0xcfU : magic[0]==0xcfU)) return 0;
            cpu=big ? ((unsigned int)magic[4]<<24)|((unsigned int)magic[5]<<16)|((unsigned int)magic[6]<<8)|magic[7] :
                ((unsigned int)magic[7]<<24)|((unsigned int)magic[6]<<16)|((unsigned int)magic[5]<<8)|magic[4];
            if(cpu!=18U) return 0;
        }
    }
    if(offset>(unsigned long long)[bytes length] || length>(unsigned long long)[bytes length]-offset) return 0;
    hash=PCRCSHA256Data(bytes); if(hash==nil) return -1;
    {
        NSEnumerator *ce=[[unit objectForKey:@"referenceBehaviorEvidenceReferences"] objectEnumerator]; NSString *eid=nil;
        while((eid=[ce nextObject])!=nil) {
            NSDictionary *record=[ledger evidenceForIdentifier:eid], *assessment;
            NSString *subject,*expected,*code=nil; NSData *subjectBytes;
            id size; unsigned int subjectSize;
            if(record==nil) { if([ledger evidenceIdentifierIssuanceState:eid]!=0 || [ledger authorityReadFailure]!=nil) return -1; continue; }
            if(![[record objectForKey:@"subjectIdentityKind"] isEqual:@"REGULAR_FILE_SHA256_V1"]) continue;
            subject=[record objectForKey:@"subjectPath"]; expected=[record objectForKey:@"subjectSHA256"]; size=[record objectForKey:@"subjectSize"];
            if(!PCRCNonEmptyString(subject) || !PCRCNonEmptyString(expected) || !PCRCSemanticCount(size,&subjectSize)) continue;
            if((unsigned long long)subjectSize!=(unsigned long long)[bytes length] || ![hash isEqual:expected]) continue;
            subjectBytes=PCRCReadBoundRegularFile(subject,256ULL*1024ULL*1024ULL);
            if(subjectBytes==nil) return -1;
            if((unsigned long long)[subjectBytes length]!=[size unsignedLongLongValue] ||
               ![PCRCSHA256Data(subjectBytes) isEqual:expected] || [subjectBytes length]!=[bytes length] || ![hash isEqual:expected]) continue;
            if(![ledger evidenceRecordPassesIntegrity:record errorCode:&code]) {
                if([code isEqual:@"EVIDENCE_STATE_UNAVAILABLE"] || [ledger authorityReadFailure]!=nil ||
                   ([code isEqual:@"SUBJECT_HASH_MISMATCH"] && PCRCReadBoundRegularFile(subject,256ULL*1024ULL*1024ULL)==nil)) return -1;
                continue;
            }
            assessment=[ledger derivedAuthorityAssessmentForEvidenceIdentifier:eid premiseBudget:0U];
            if([ledger authorityReadFailure]!=nil || [[assessment objectForKey:@"status"] isEqual:@"PROJECTION_UNAVAILABLE"]) return -1;
            if([[assessment objectForKey:@"current"] boolValue]) { if(proof) *proof=expected; return 1; }
        }
    }
    return 0;
}

static NSArray *PCRCSemanticConfigurationsCoveringRequiredRanges(NSArray *configurations, NSArray *requiredRanges, NSArray *allGeneratedCodeRanges, NSString *product, PCEpistemicLedger *ledger, NSDictionary *spec, NSDictionary **failure)
{
    NSMutableArray *accepted=[NSMutableArray array]; NSMutableSet *covered=[NSMutableSet set];
    NSEnumerator *ce=[configurations objectEnumerator]; NSDictionary *configuration=nil;
    while((configuration=[ce nextObject])!=nil) {
        NSDictionary *arguments=[configuration objectForKey:@"arguments"];
        unsigned long long cStart=0ULL,cLength=0ULL,cEnd;
        NSString *assigned; BOOL used=NO; int referenceMatch;
        if(!PCRCCandidateRangeForSemanticArguments(arguments,product,&cStart,&cLength)) continue;
        cEnd=cStart+cLength;
        assigned=PCRCSemanticAssignedTransformation(cStart,cLength,allGeneratedCodeRanges);
        if(assigned==nil) continue;
        referenceMatch=PCRCSemanticReferenceMatches(ledger,spec,arguments,product,assigned,NULL);
        if(referenceMatch<0) { if(failure)*failure=PCRCRecordUnavailable(@"SEMANTIC_REFERENCE_READ"); return nil; }
        if(referenceMatch==0) continue;
        unsigned int idx=0U; NSEnumerator *re=[requiredRanges objectEnumerator]; NSDictionary *required=nil;
        while((required=[re nextObject])!=nil) {
            if(![[required objectForKey:@"transformationIdentifier"] isEqualToString:assigned]) { idx++; continue; }
            unsigned long long rStart=[[required objectForKey:@"candidateOffset"] unsignedLongLongValue], rLength=[[required objectForKey:@"candidateLength"] unsignedLongLongValue], rEnd=rStart+rLength;
            if(cStart<=rStart && cEnd>=rEnd) { [covered addObject:[NSNumber numberWithUnsignedInt:idx]]; used=YES; }
            idx++;
        }
        if(used) [accepted addObject:configuration];
    }
    if([covered count] != [requiredRanges count]) return nil;
    return accepted;
}

@implementation PCBinaryLabReconstructionManager

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot taskIdentifier:(NSString *)taskIdentifier binaryLabManager:(PCBinaryLabManager *)binaryLabManager
{
    self=[super init]; if(self){ _workspaceRoot=[[workspaceRoot stringByStandardizingPath] copy]; _taskIdentifier=[taskIdentifier copy]; _binaryLabManager=[binaryLabManager retain]; } return self;
}

- (PCEpistemicLedger *)ledger { return [_binaryLabManager reconstructionEpistemicLedger]; }

- (NSString *)root:(BOOL)create
{
    NSString *root=[_binaryLabManager reconstructionRetainedRootCreateIfMissing:create]; if(!PCRCNonEmptyString(root)) return nil;
    if(create){ NSArray *names=[NSArray arrayWithObjects:@"TargetContracts",@"ReferenceArchitectures",@"InterfaceDeltas",@"Plans",@"Specifications",@"Candidates",@"Builds",@"Qualifications",@"RuntimeCandidates",@"RuntimeOutcomes",nil]; NSEnumerator *e=[names objectEnumerator]; NSString *n=nil; while((n=[e nextObject])!=nil) if(PCRCOwnedDirectoryChild(root,n,YES)==nil) return nil; }
    return root;
}

- (NSString *)directory:(NSString *)name create:(BOOL)create
{
    NSString *root=[self root:create]; return root!=nil?PCRCOwnedDirectoryChild(root,name,create):nil;
}

+ (NSDictionary *)receiptRecordNamed:(NSString *)identifier directory:(NSString *)directory retainedRoot:(NSString *)root
{
    NSString *dir=PCRCOwnedDirectoryChild(root,directory,NO);
    return (dir!=nil ? PCRCReadOwnedRecord(dir,identifier,NULL) : nil);
}

- (NSDictionary *)recordNamed:(NSString *)identifier inDirectory:(NSString *)directory
{
    NSString *dir=[self directory:directory create:NO]; NSString *path=(dir!=nil?PCRCOwnedRecordPath(dir,identifier,NO):nil); return path!=nil?PCRCReadRecord(path):nil;
}

- (NSDictionary *)recordNamed:(NSString *)identifier inDirectory:(NSString *)directory availability:(int *)availability
{
    NSString *dir=[self directory:directory create:NO];
    NSDictionary *record=PCRCReadOwnedRecord(dir,identifier,availability);
    NSString *key=nil, *type=nil;
    BOOL stateRequired=([directory isEqual:@"Plans"] || [directory isEqual:@"Specifications"] || [directory isEqual:@"Candidates"] || [directory isEqual:@"Builds"]);
    if ([directory isEqual:@"Plans"]) { key=@"planIdentifier"; type=@"RECONSTRUCTION_PLAN_V1"; }
    else if ([directory isEqual:@"Specifications"]) { key=@"specificationIdentifier"; type=@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1"; }
    else if ([directory isEqual:@"Candidates"]) { key=@"candidateIdentifier"; type=@"RECONSTRUCTION_CANDIDATE_V1"; }
    else if ([directory isEqual:@"Qualifications"]) { key=@"qualificationIdentifier"; type=@"RECONSTRUCTION_STATIC_QUALIFICATION_V1"; }
    else if ([directory isEqual:@"Builds"]) { key=@"buildIdentifier"; type=@"RECONSTRUCTION_BUILD_RECORD_V1"; }
    else if ([directory isEqual:@"InterfaceDeltas"]) { key=@"interfaceDeltaIdentifier"; type=@"RECONSTRUCTION_INTERFACE_DELTA_V1"; }
    if (record!=nil && key!=nil && (![[record objectForKey:key] isEqual:identifier] || ![[record objectForKey:@"recordType"] isEqual:type] ||
        (stateRequired && !PCRCRecordStateIsAllowed(type,record)) ||
        ([directory isEqual:@"Qualifications"] && !PCRCNonEmptyString([record objectForKey:@"state"])) ||
        ([directory isEqual:@"InterfaceDeltas"] && ![[record objectForKey:@"rows"] isKindOfClass:[NSArray class]]) ||
        (([directory isEqual:@"Plans"] || [directory isEqual:@"Specifications"] || [directory isEqual:@"Candidates"]) && ![[record objectForKey:@"lineage"] isKindOfClass:[NSDictionary class]]))) {
        if (availability) *availability=-1; return nil;
    }
    return record;
}

- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier directory:(NSString *)directory footprint:(NSMutableArray *)footprint
{
    return [self writeRecord:record identifier:identifier directory:directory footprint:footprint verified:NULL];
}

- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier directory:(NSString *)directory footprint:(NSMutableArray *)footprint verified:(NSDictionary **)verified
{
    NSString *dir=[self directory:directory create:YES]; NSString *path=(dir!=nil?PCRCOwnedRecordPath(dir,identifier,YES):nil);
    if (verified) *verified=nil;
    return path!=nil?PCRCWriteImmutableRecord(record,path,_binaryLabManager,footprint,verified,NULL):NO;
}

- (NSDictionary *)contextForGap:(NSString *)gapIdentifier failure:(PCRCContextFailure *)failure
                       rejectedContext:(NSDictionary **)rejectedContext
{
    if(rejectedContext!=NULL) *rejectedContext=nil;
    NSString *managerFailure=nil;
    if (failure!=NULL) *failure=PCRCContextFailureNone;
    NSDictionary *context=[_binaryLabManager reconstructionAuthorityContextForGapIdentifier:gapIdentifier failure:&managerFailure];
    if (![context isKindOfClass:[NSDictionary class]]) {
        /* G5C16 rule RCX: the manager names the cause; anything but INVESTIGATION_UNAVAILABLE is the model's gap id. */
        if (failure!=NULL) *failure=([managerFailure isEqualToString:@"INVESTIGATION_UNAVAILABLE"] ? PCRCContextFailureInvestigationUnavailable : PCRCContextFailureGapNotCurrent);
        return nil;
    }
    if(rejectedContext!=NULL) *rejectedContext=context;
    NSString *required=[context objectForKey:@"requiredInvestigationIdentifier"];
    NSString *kind=[context objectForKey:@"segmentKind"];
    NSString *lineage=[context objectForKey:@"continuationLineageIdentifier"];
    NSString *predecessor=[context objectForKey:@"continuationPredecessorSegmentIdentifier"];
    NSString *segment=[context objectForKey:@"continuationSegmentIdentifier"];
    BOOL first=[kind isEqualToString:@"FIRST_SEGMENT"];
    BOOL continuation=[kind isEqualToString:@"CONTINUATION"];
    BOOL none=[kind isEqualToString:@"NONE"];
    PCRCContextFailure identityFailure=PCRCContextFailureNone;
    if (none) {
        if (PCRCNonEmptyString(required) || PCRCNonEmptyString(lineage) ||
            PCRCNonEmptyString(predecessor) || PCRCNonEmptyString(segment))
            identityFailure=PCRCContextFailureNoneHasIdentity;
    } else if (!first && !continuation)
        identityFailure=PCRCContextFailureUnknownKind;
    else if (!PCRCNonEmptyString(lineage))
        identityFailure=PCRCContextFailureMissingLineage;
    else if (!PCRCNonEmptyString(segment))
        identityFailure=PCRCContextFailureMissingSegment;
    else if (![lineage isEqualToString:[context objectForKey:@"boundLineageIdentifier"]])
        identityFailure=PCRCContextFailureLineageNotBound;
    else if ([lineage isEqualToString:segment])
        identityFailure=PCRCContextFailureSegmentEqualsLineage;
    else if (first && PCRCNonEmptyString(predecessor))
        identityFailure=PCRCContextFailureFirstHasPredecessor;
    else if (continuation && !PCRCNonEmptyString(predecessor))
        identityFailure=PCRCContextFailureContinuationMissingPredecessor;
    else if (continuation && [predecessor isEqualToString:segment])
        identityFailure=PCRCContextFailurePredecessorEqualsSegment;
    if (identityFailure==PCRCContextFailureNone && continuation && !PCRCNonEmptyString(required))
        identityFailure=PCRCContextFailureContinuationMissingInvestigation;
    if (identityFailure==PCRCContextFailureNone && PCRCNonEmptyString(required) &&
        ![[context objectForKey:@"investigationIdentifier"] isEqualToString:required])
        identityFailure=PCRCContextFailureInvestigationMismatch;
    if (identityFailure!=PCRCContextFailureNone) {
        if (failure!=NULL) *failure=identityFailure;
        return nil;
    }
    NSMutableDictionary *m=[NSMutableDictionary dictionaryWithDictionary:context];
    if (first || continuation) {
        [m setObject:lineage forKey:@"lineageIdentifier"];
        [m setObject:segment forKey:@"successorSegmentIdentifier"];
        if (continuation) [m setObject:predecessor forKey:@"predecessorSegmentIdentifier"];
        [m setObject:(first ? @"HOST_FIRST_SEGMENT" : @"HOST_VERIFIED_CONTINUATION")
              forKey:@"continuationAuthority"];
    } else {
        [m setObject:@"UNBOUND_INVESTIGATION" forKey:@"continuationAuthority"];
    }
    return m;
}

/* Existing inspection callers need only the admitted context. */
- (NSDictionary *)contextForGap:(NSString *)gapIdentifier failure:(PCRCContextFailure *)failure
{
    return [self contextForGap:gapIdentifier failure:failure rejectedContext:NULL];
}

- (BOOL)validateEvidenceReferences:(NSArray *)refs requireVerification:(BOOL)requireVerification failure:(NSDictionary **)failure
{
    if(failure)*failure=nil;
    NSArray *normal=PCRCNormalisedStringArray(refs,NO); if(normal==nil) return NO;
    PCEpistemicLedger *ledger=[self ledger];
    if(ledger==nil) { if(failure)*failure=PCRCHostFault(@"BINARY_LAB_BOUND_INVESTIGATION_INVALID",@"BOUND_INVESTIGATION_MANIFEST_VALID",PCRCStage(@"validateEvidenceReferences"),@"The bound evidence ledger is unavailable."); return NO; }
    for (NSString *r in normal) {
        NSDictionary *record=[ledger evidenceForIdentifier:r]; NSString *code=nil;
        if (record==nil && [ledger evidenceIdentifierIssuanceState:r]!=0) { if(failure)*failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",r,@"evidence_identifier",([ledger authorityReadFailure] ?: @"EVIDENCE_RECORD_UNAVAILABLE"),@"ledger_failure_code",nil],@"Evidence authority could not be read."); return NO; }
        BOOL valid=([record isKindOfClass:[NSDictionary class]] && [ledger evidenceRecordPassesIntegrity:record errorCode:&code]);
        NSString *cause=[ledger authorityReadFailure];
        if (!valid && [code isEqual:@"SUBJECT_HASH_MISMATCH"] &&
            [[record objectForKey:@"subjectIdentityKind"] isEqual:@"REGULAR_FILE_SHA256_V1"] &&
            PCRCNonEmptyString([record objectForKey:@"subjectPath"])) {
            NSData *subjectData=PCRCReadBoundRegularFile([record objectForKey:@"subjectPath"],256ULL*1024ULL*1024ULL);
            if(subjectData==nil || (PCRCNonEmptyString([record objectForKey:@"subjectSHA256"]) &&
               [[record objectForKey:@"subjectSize"] isKindOfClass:[NSNumber class]] &&
               (unsigned long long)[subjectData length]==[[record objectForKey:@"subjectSize"] unsignedLongLongValue] &&
               [PCRCSHA256Data(subjectData) isEqual:[record objectForKey:@"subjectSHA256"]])) cause=@"SUBJECT_READ_UNAVAILABLE";
        }
        if (!valid || cause!=nil) {
            if (([code isEqual:@"EVIDENCE_STATE_UNAVAILABLE"] || cause!=nil) && failure) *failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",r,@"evidence_identifier",(cause ?: code),@"ledger_failure_code",nil],@"Evidence authority could not be read.");
            return NO;
        }
        NSDictionary *assessment=[ledger derivedAuthorityAssessmentForEvidenceIdentifier:r premiseBudget:0U];
        BOOL derived=[[assessment objectForKey:@"current"] boolValue]; cause=[ledger authorityReadFailure];
        if ([[assessment objectForKey:@"status"] isEqual:@"PROJECTION_UNAVAILABLE"] && cause==nil) cause=@"PROJECTION_UNAVAILABLE";
        if(!derived || cause!=nil) { if(cause!=nil && failure)*failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",r,@"evidence_identifier",cause,@"ledger_failure_code",nil],@"Evidence authority could not be read."); return NO; }
        if(requireVerification) {
            NSDictionary *details=([[record objectForKey:@"details"] isKindOfClass:[NSDictionary class]]?[record objectForKey:@"details"]:nil);
            if ([[details objectForKey:@"derivative_only_authority"] boolValue] || [[details objectForKey:@"negative_authority_scope"] isEqual:@"DERIVATIVE_DIRECTORY_ONLY"]) {
                if (![[details objectForKey:@"derivative_corpus_source_media_directly_inventoried"] boolValue]) return NO;
                NSString *direct=[details objectForKey:@"upstream_source_media_inventory_evidence_ref"]; if(!PCRCNonEmptyString(direct)) return NO;
                NSDictionary *directRecord=[ledger evidenceForIdentifier:direct]; code=nil;
                if(directRecord==nil && [ledger evidenceIdentifierIssuanceState:direct]!=0) { if(failure)*failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",direct,@"evidence_identifier",([ledger authorityReadFailure] ?: @"EVIDENCE_RECORD_UNAVAILABLE"),@"ledger_failure_code",nil],@"Evidence authority could not be read."); return NO; }
                BOOL directOK=([directRecord isKindOfClass:[NSDictionary class]] && [ledger evidenceRecordPassesIntegrity:directRecord errorCode:&code]); cause=[ledger authorityReadFailure];
                if(!directOK || cause!=nil) { if (([code isEqual:@"EVIDENCE_STATE_UNAVAILABLE"] || cause!=nil) && failure)*failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",direct,@"evidence_identifier",(cause ?: code),@"ledger_failure_code",nil],@"Evidence authority could not be read."); return NO; }
            }
        }
    }
    if(requireVerification) { NSString *identifier=nil,*code=nil; BOOL supported=[ledger evidenceReferencesSupportVerification:normal failingIdentifier:&identifier failureCode:&code]; NSString *cause=[ledger authorityReadFailure];
        if (!supported && cause==nil && [code isEqual:@"EVIDENCE_DERIVED_AUTHORITY_NOT_CURRENT"] && identifier!=nil) {
            NSDictionary *assessment=[ledger derivedAuthorityAssessmentForEvidenceIdentifier:identifier premiseBudget:0U];
            if ([[assessment objectForKey:@"status"] isEqual:@"PROJECTION_UNAVAILABLE"]) cause=@"PROJECTION_UNAVAILABLE";
        }
        if(!supported || cause!=nil) { if (([code isEqual:@"EVIDENCE_STATE_UNAVAILABLE"] || cause!=nil) && failure)*failure=PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE",[NSDictionary dictionaryWithObjectsAndKeys:@"validateEvidenceReferences",@"stage",(identifier ?: @""),@"evidence_identifier",(cause ?: code),@"ledger_failure_code",nil],@"Evidence authority could not be read."); return NO; }
    }
    return YES;
}

- (NSArray *)materialEvidenceReferencesForPlan:(NSDictionary *)plan specification:(NSDictionary *)spec staticEvidence:(NSArray *)staticEvidence
{
    NSMutableArray *refs=[NSMutableArray array];
    NSArray *groups=[NSArray arrayWithObjects:[plan objectForKey:@"materialEvidenceReferences"],(spec!=nil?[spec objectForKey:@"materialEvidenceReferences"]:nil),staticEvidence,nil];
    NSEnumerator *ge=[groups objectEnumerator]; id group=nil; while((group=[ge nextObject])!=nil) if([group isKindOfClass:[NSArray class]]) { NSEnumerator *e=[group objectEnumerator]; NSString *r=nil; while((r=[e nextObject])!=nil) if(PCRCNonEmptyString(r)&&![refs containsObject:r])[refs addObject:r]; }
    [refs sortUsingSelector:@selector(compare:)]; return refs;
}

- (NSDictionary *)dependencyBindingForStage:(NSString *)stage context:(NSDictionary *)context plan:(NSDictionary *)plan specification:(NSDictionary *)spec candidate:(NSDictionary *)candidate build:(NSDictionary *)build staticEvidence:(NSArray *)staticEvidence failure:(PCRCBindingFailure *)failure
{ return [self dependencyBindingForStage:stage context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:staticEvidence failure:failure authorityFailure:NULL]; }

- (NSDictionary *)dependencyBindingForStage:(NSString *)stage context:(NSDictionary *)context plan:(NSDictionary *)plan specification:(NSDictionary *)spec candidate:(NSDictionary *)candidate build:(NSDictionary *)build staticEvidence:(NSArray *)staticEvidence failure:(PCRCBindingFailure *)failure authorityFailure:(NSDictionary **)authorityFailure
{
    if (authorityFailure!=NULL) *authorityFailure=nil;
    if (failure!=NULL) *failure=PCRCBindingFailureNone;
    if (![stage isKindOfClass:[NSString class]] || ![context isKindOfClass:[NSDictionary class]] || ![plan isKindOfClass:[NSDictionary class]]) { if (failure!=NULL) *failure=PCRCBindingFailureArgumentShape; return nil; }
    PCEpistemicLedger *ledger=[self ledger]; if(ledger==nil) { if (failure!=NULL) *failure=PCRCBindingFailureLedgerUnavailable; return nil; }
    NSArray *refs=[self materialEvidenceReferencesForPlan:plan specification:spec staticEvidence:staticEvidence];
    NSMutableArray *calibration=[NSMutableArray array]; NSEnumerator *re=[refs objectEnumerator]; NSString *r=nil;
    while((r=[re nextObject])!=nil) {
        /* G5C7 (D18): an invalidated premise (or one whose premises were
           invalidated) has no binding: the dependent stage is stale. */
        if(![self validateEvidenceReferences:[NSArray arrayWithObject:r] requireVerification:NO failure:authorityFailure]) { if (failure!=NULL) *failure=PCRCBindingFailurePremiseNotCurrent; return nil; }
        NSDictionary *state=[ledger instrumentCalibrationStateForEvidenceIdentifier:r];
        if([[state objectForKey:@"applies"] boolValue]) [calibration addObject:[NSDictionary dictionaryWithObjectsAndKeys:r,@"evidenceIdentifier",([state objectForKey:@"bindingState"]?:@""),@"bindingState",([state objectForKey:@"currentCalibrationStatus"]?:@""),@"calibrationStatus",([state objectForKey:@"currentAuthorityCeiling"]?:@""),@"authorityCeiling",([state objectForKey:@"currentPolicy"]?:[NSDictionary dictionary]),@"currentPolicy",nil]];
    }
    NSDictionary *cap=PCRCCapabilityBuildRecord(); if(cap==nil) { if (failure!=NULL) *failure=PCRCBindingFailureCapabilityBuildUnhashable; return nil; }
    NSMutableDictionary *b=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCRCDependencySchema,@"schema",stage,@"stage",[context objectForKey:@"workspaceIncarnationIdentifier"],@"workspaceIncarnationIdentifier",[context objectForKey:@"investigationIdentifier"],@"investigationIdentifier",[context objectForKey:@"frameworkIdentifier"],@"frameworkIdentifier",[context objectForKey:@"frameworkGeneration"],@"frameworkGeneration",[context objectForKey:@"gapIdentifier"],@"gapIdentifier",[plan objectForKey:@"targetContractIdentifier"],@"targetContractIdentifier",[plan objectForKey:@"targetContractFingerprint"],@"targetContractFingerprint",[plan objectForKey:@"referenceArchitectureIdentifier"],@"referenceArchitectureIdentifier",[plan objectForKey:@"referenceArchitectureFingerprint"],@"referenceArchitectureFingerprint",[plan objectForKey:@"interfaceDeltaIdentifier"],@"interfaceDeltaIdentifier",[plan objectForKey:@"interfaceDeltaFingerprint"],@"interfaceDeltaFingerprint",refs,@"materialEvidenceReferences",PCRCFingerprint(refs),@"materialEvidenceSetFingerprint",calibration,@"instrumentCalibrationBindings",PCRCFingerprint(calibration),@"instrumentCalibrationBindingFingerprint",[cap objectForKey:@"fingerprint"],@"capabilityBuildFingerprint",nil];
    if(PCRCNonEmptyString([context objectForKey:@"lineageIdentifier"]))
        [b setObject:[context objectForKey:@"lineageIdentifier"] forKey:@"lineageIdentifier"];
    if(spec!=nil){ [b setObject:[spec objectForKey:@"specificationIdentifier"] forKey:@"transformationSpecificationIdentifier"]; [b setObject:[spec objectForKey:@"specificationContentFingerprint"] forKey:@"transformationSpecificationFingerprint"]; }
    if(candidate!=nil){ [b setObject:[candidate objectForKey:@"sourceTreeIdentity"] forKey:@"sourceTreeIdentity"]; }
    if(build!=nil){ [b setObject:[build objectForKey:@"buildProfileFingerprint"] forKey:@"buildProfileFingerprint"]; [b setObject:[build objectForKey:@"outputArtifactIdentity"] forKey:@"outputArtifactIdentity"]; }
    [b setObject:PCRCFingerprint(b) forKey:@"dependencyFingerprint"]; return b;
}


- (BOOL)binding:(NSDictionary *)stored equalsCurrentForStage:(NSString *)stage context:(NSDictionary *)context plan:(NSDictionary *)plan specification:(NSDictionary *)spec candidate:(NSDictionary *)candidate build:(NSDictionary *)build staticEvidence:(NSArray *)staticEvidence failure:(PCRCBindingFailure *)failure authorityFailure:(NSDictionary **)authorityFailure
{
    /* G5C16 rule RDS: a nil recomputed binding propagates its RDB reason; a fingerprint difference leaves it None. */
    NSDictionary *current=[self dependencyBindingForStage:stage context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:staticEvidence failure:failure authorityFailure:authorityFailure];
    return current!=nil && PCRCDependencyBindingsAgree(stored,current);   /* A3 R3 (G1): scientific-record fields are information */
}

/* G5C16 I2 mapping (amend-provenance §2.5, amend-final m13) for a reconstruction call whose investigation is unavailable. */
- (NSDictionary *)investigationUnavailableRefusal
{
    NSDictionary *facts=nil;
    NSString *availability=[_binaryLabManager investigationAvailability:&facts];
    NSMutableDictionary *hostFacts=[NSMutableDictionary dictionaryWithDictionary:([facts isKindOfClass:[NSDictionary class]]?facts:[NSDictionary dictionary])];
    if ([availability isEqualToString:@"NOT_ENGAGED"]) {
        if (![_binaryLabManager isSessionRunManager])
            return PCRCModelRefusal(@"BINARY_LAB_INVESTIGATION_NOT_ACTIVE", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY, @"No Binary Lab investigation is active for reconstruction.");
        [hostFacts setObject:@"RUN_BINDING_ABSENT" forKey:@"stage"];
        return PCRCHostFault(@"BINARY_LAB_BOUND_INVESTIGATION_INVALID", @"RUN_INVESTIGATION_BOUND", hostFacts, @"The run's bound Binary Lab investigation is not established; reconstruction cannot read its authority.");
    }
    if ([hostFacts objectForKey:@"stage"]==nil) [hostFacts setObject:([availability isEqualToString:@"ACTIVE"]?@"RECONSTRUCTION_CONTEXT_UNAVAILABLE":@"MANIFEST_VALIDATION") forKey:@"stage"];
    return PCRCHostFault(@"BINARY_LAB_BOUND_INVESTIGATION_INVALID", @"BOUND_INVESTIGATION_MANIFEST_VALID", hostFacts, @"The run's bound Binary Lab investigation is damaged or unavailable; reconstruction authority could not be read.");
}

/* G5C16 rule RCX: one refusal per context failure.  `modelRefusal` is the site's own declared model refusal (its code,
 * provenance and disposition are literals at the call site); it is returned for GAP_NOT_CURRENT only. */
- (NSDictionary *)contextRefusalForFailure:(PCRCContextFailure)failure gap:(NSString *)gapIdentifier modelRefusal:(NSDictionary *)modelRefusal rejectedContext:(NSDictionary *)rejectedContext
{
    if (failure==PCRCContextFailureInvestigationUnavailable) return [self investigationUnavailableRefusal];
    if (failure>=PCRCContextFailureContinuationIdentityUnbound) {
        NSString *branch=@"IDENTITY_UNBOUND";
        switch (failure) {
            case PCRCContextFailureUnknownKind: branch=@"SEGMENT_KIND_INVALID"; break;
            case PCRCContextFailureNoneHasIdentity: branch=@"NONE_HAS_IDENTITY"; break;
            case PCRCContextFailureMissingLineage: branch=@"LINEAGE_MISSING"; break;
            case PCRCContextFailureMissingSegment: branch=@"SEGMENT_MISSING"; break;
            case PCRCContextFailureLineageNotBound: branch=@"LINEAGE_NOT_BOUND"; break;
            case PCRCContextFailureSegmentEqualsLineage: branch=@"SEGMENT_EQUALS_LINEAGE"; break;
            case PCRCContextFailureFirstHasPredecessor: branch=@"FIRST_HAS_PREDECESSOR"; break;
            case PCRCContextFailureContinuationMissingPredecessor: branch=@"CONTINUATION_PREDECESSOR_MISSING"; break;
            case PCRCContextFailurePredecessorEqualsSegment: branch=@"PREDECESSOR_EQUALS_SEGMENT"; break;
            case PCRCContextFailureContinuationMissingInvestigation: branch=@"CONTINUATION_INVESTIGATION_MISSING"; break;
            case PCRCContextFailureInvestigationMismatch: branch=@"INVESTIGATION_MISMATCH"; break;
            default: break;
        }
        /* The rejected context was materialised for the decision; do not re-read
         * mutable manager state to report a potentially different identity. */
        NSMutableDictionary *facts=[NSMutableDictionary dictionary];
        NSArray *fieldMap=[NSArray arrayWithObjects:
            [NSArray arrayWithObjects:@"segmentKind",@"kind",nil],
            [NSArray arrayWithObjects:@"continuationLineageIdentifier",@"lineage_id",nil],
            [NSArray arrayWithObjects:@"continuationSegmentIdentifier",@"segment_id",nil],
            [NSArray arrayWithObjects:@"continuationPredecessorSegmentIdentifier",@"predecessor_segment_id",nil],
            [NSArray arrayWithObjects:@"boundLineageIdentifier",@"bound_lineage_id",nil],nil];
        NSEnumerator *fe=[fieldMap objectEnumerator]; NSArray *pair=nil;
        while((pair=[fe nextObject])!=nil) {
            id value=[rejectedContext objectForKey:[pair objectAtIndex:0]];
            [facts setObject:([value isKindOfClass:[NSString class]]?value:@"") forKey:[pair objectAtIndex:1]];
        }
        [facts setObject:[NSNumber numberWithBool:PCRCNonEmptyString([rejectedContext objectForKey:@"requiredInvestigationIdentifier"])]
                  forKey:@"requires_investigation"];
        [facts setObject:@"CONTINUATION_IDENTITY_UNBOUND" forKey:@"stage"];
        [facts setObject:(PCRCNonEmptyString(gapIdentifier)?gapIdentifier:@"") forKey:@"gap_id"];
        [facts setObject:branch forKey:@"identity_reason"];
        return PCRCHostFault(@"CONTINUATION_BINARY_LAB_INVESTIGATION_BINDING_FAILED",
            @"RECONSTRUCTION_CONTINUATION_IDENTITY_BOUND", facts,
            @"The reconstruction invocation lacks a complete owner-issued execution-segment identity.");
    }
    return modelRefusal;
}

/* G5C16 rule RDB: one refusal per binding failure; PREMISE_NOT_CURRENT (and None: a fingerprint difference) is the
 * site's own model refusal. */
- (NSDictionary *)bindingRefusalForFailure:(PCRCBindingFailure)failure stage:(NSString *)stage modelRefusal:(NSDictionary *)modelRefusal
{
    if (failure==PCRCBindingFailureLedgerUnavailable) return [self investigationUnavailableRefusal];
    if (failure==PCRCBindingFailureCapabilityBuildUnhashable)
        return PCRCHostFault(@"RECONSTRUCTION_CAPABILITY_BUILD_UNAVAILABLE", @"RUNNING_PRODUCT_IDENTITY_HASHABLE", PCRCStage(stage), @"The running Pantheon executable could not be identity-bound.");
    if (failure==PCRCBindingFailureArgumentShape)
        return PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"RECONSTRUCTION_BINDING_INPUTS_HOST_BUILT", PCRCStage(stage), @"A host-retained reconstruction record needed for the dependency binding is absent or malformed.");
    return modelRefusal;
}

- (NSDictionary *)statusForGapIdentifier:(NSString *)gapIdentifier
{
    PCRCContextFailure contextFailure=PCRCContextFailureNone; NSDictionary *rejectedContext=nil; NSDictionary *context=[self contextForGap:gapIdentifier failure:&contextFailure rejectedContext:&rejectedContext]; if(context==nil) return [self contextRefusalForFailure:contextFailure gap:gapIdentifier modelRefusal:PCRCModelRefusal(@"CONTINUATION_RECONSTRUCTION_IDENTITY_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A supplied GAP must have been issued in the active investigation; continuation requires the host-verified predecessor task binding.") rejectedContext:rejectedContext];
    NSDictionary *cap=PCRCCapabilityBuildRecord(); if(cap==nil) return PCRCHostFault(@"RECONSTRUCTION_CAPABILITY_BUILD_UNAVAILABLE", @"RUNNING_PRODUCT_IDENTITY_HASHABLE", PCRCStage(@"statusForGapIdentifier"), @"The running Pantheon executable could not be identity-bound.");
    NSDictionary *recorded=PCRCRecordedPlanOutcomes([self root:NO],context,gapIdentifier);
    return PCRCOk(@"binary_lab_reconstruction_status",[NSDictionary dictionaryWithObjectsAndKeys:context,@"lineage",cap,@"capabilityBuild",recorded,@"recordedPlanOutcomes",@"Recorded outcomes are facts, not applicability verdicts.",@"authorityRule",nil]);
}

- (NSDictionary *)planReconstructionForGapIdentifier:(NSString *)gapIdentifier targetEvidenceReferences:(NSArray *)targetEvidenceReferences referenceComponents:(NSArray *)referenceComponents interfaceDeltaRows:(NSArray *)interfaceDeltaRows rationale:(NSString *)rationale
{
    NSDictionary *rtc=nil, *rra=nil, *rdi=nil, *retainedPlan=nil;
    NSDictionary *evidenceFailure=nil;
    PCRCContextFailure contextFailure=PCRCContextFailureNone; NSDictionary *rejectedContext=nil; NSDictionary *context=[self contextForGap:gapIdentifier failure:&contextFailure rejectedContext:&rejectedContext]; if(context==nil) return [self contextRefusalForFailure:contextFailure gap:gapIdentifier modelRefusal:PCRCModelRefusal(@"CONTINUATION_RECONSTRUCTION_IDENTITY_MISMATCH", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A supplied GAP must have been issued in the active investigation; continuation requires the host-verified predecessor task binding.") rejectedContext:rejectedContext];
    NSArray *targetRefs=PCRCNormalisedStringArray(targetEvidenceReferences,YES); if(targetRefs==nil || ([targetRefs count]>0U && ![self validateEvidenceReferences:targetRefs requireVerification:NO failure:&evidenceFailure])) return (evidenceFailure ?: PCRCModelRefusal(@"RECONSTRUCTION_TARGET_EVIDENCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Supplied target evidence references must identify current retained records."));
    /* RC584 WO-12 (F-022, ruling P-2): the refusal for a plan without its required interface changes is kept (same code, same provenance and disposition);
     * the guard that joined three conditions into one message is split so the exact failing field is named, in the message and as a machine deficiency. */
    {
        BOOL noComponents=(![referenceComponents isKindOfClass:[NSArray class]] || [referenceComponents count]==0U);
        BOOL noRows=(![interfaceDeltaRows isKindOfClass:[NSArray class]] || [interfaceDeltaRows count]==0U);
        BOOL noRationale=!PCRCNonEmptyString(rationale);
        if(noComponents || noRows || noRationale) {
            NSMutableArray *names=[NSMutableArray array];
            if(noComponents) [names addObject:@"reference_components"];
            if(noRows) [names addObject:@"interface_delta_rows"];
            if(noRationale) [names addObject:@"rationale"];
            NSDictionary *planRefusal=PCRCModelRefusal(@"RECONSTRUCTION_PLAN_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"%@ %@ required and must be non-empty.",[names componentsJoinedByString:@", "],([names count]==1U?@"is":@"are")]);
            if(noComponents) planRefusal=PCRefusalWithDeficiency(planRefusal,([referenceComponents isKindOfClass:[NSArray class]]?@"MISSING":@"TYPE"),@"reference_components",@"a non-empty array of reference components",nil);
            if(noRows) planRefusal=PCRefusalWithDeficiency(planRefusal,([interfaceDeltaRows isKindOfClass:[NSArray class]]?@"MISSING":@"TYPE"),@"interface_delta_rows",@"a non-empty array of interface delta rows",nil);
            if(noRationale) planRefusal=PCRefusalWithDeficiency(planRefusal,@"MISSING",@"rationale",@"a non-empty rationale",nil);
            return planRefusal;
        }
    }
    PCEpistemicLedger *ledger=[self ledger]; NSMutableArray *targetSnapshots=[NSMutableArray array]; NSMutableArray *material=[NSMutableArray arrayWithArray:targetRefs];
    NSEnumerator *te=[targetRefs objectEnumerator]; NSString *ref=nil; while((ref=[te nextObject])!=nil){ NSDictionary *ev=[ledger evidenceForIdentifier:ref]; if (![ev isKindOfClass:[NSDictionary class]] || ![[ev objectForKey:@"evidenceIdentifier"] isEqual:ref]) return PCRefusalHost(@"BINARY_LAB", @"BINARY_LAB_HOST_OPERATION_FAILED", @"RECONSTRUCTION_EVIDENCE_AUTHORITY_READABLE", PCRCStage(@"planReconstructionForGapIdentifier"), @"Validated target evidence could not be reread for the plan snapshot."); [targetSnapshots addObject:[NSDictionary dictionaryWithObjectsAndKeys:ref,@"evidenceIdentifier",([ev objectForKey:@"kind"]?:@""),@"kind",([ev objectForKey:@"summary"]?:@""),@"summary",([ev objectForKey:@"subjectSHA256"]?:@""),@"subjectSHA256",([ev objectForKey:@"details"]?:[NSDictionary dictionary]),@"machineOwnedDetails",nil]]; }
    NSMutableArray *normalComponents=[NSMutableArray array]; NSEnumerator *ce=[referenceComponents objectEnumerator]; NSDictionary *c=nil;
    while((c=[ce nextObject])!=nil){ if(![c isKindOfClass:[NSDictionary class]] || !PCRCSafeIdentifier([c objectForKey:@"component_id"]) || !PCRCNonEmptyString([c objectForKey:@"role"]) || !PCRCNonEmptyString([c objectForKey:@"description"])) return PCRCModelRefusal(@"RECONSTRUCTION_REFERENCE_COMPONENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every reference component requires component_id, role, description and evidence_refs."); NSArray *refs=PCRCNormalisedStringArray([c objectForKey:@"evidence_refs"],YES); if(refs==nil || ([refs count]>0U && ![self validateEvidenceReferences:refs requireVerification:NO failure:&evidenceFailure])) return (evidenceFailure ?: PCRCModelRefusal(@"RECONSTRUCTION_REFERENCE_EVIDENCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Reference Architecture component evidence is missing, stale or integrity-invalid.")); NSEnumerator *x=[refs objectEnumerator]; NSString *v=nil; while((v=[x nextObject])!=nil) if(![material containsObject:v])[material addObject:v]; [normalComponents addObject:[NSDictionary dictionaryWithObjectsAndKeys:[c objectForKey:@"component_id"],@"componentIdentifier",[c objectForKey:@"role"],@"role",[c objectForKey:@"description"],@"description",refs,@"evidenceReferences",nil]]; }
    NSMutableArray *normalRows=[NSMutableArray array]; NSEnumerator *de=[interfaceDeltaRows objectEnumerator]; NSDictionary *row=nil;
    while((row=[de nextObject])!=nil){
        if(![row isKindOfClass:[NSDictionary class]] || !PCRCSafeIdentifier([row objectForKey:@"row_id"]) || !PCRCNonEmptyString([row objectForKey:@"reference_requirement"]) || !PCRCNonEmptyString([row objectForKey:@"disposition"])) return PCRCModelRefusal(@"RECONSTRUCTION_INTERFACE_DELTA_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every Interface Delta row requires row_id, reference_requirement and a closed disposition.");
        NSString *disp=[[row objectForKey:@"disposition"] uppercaseString]; NSSet *allowed=[NSSet setWithObjects:@"RESOLVED_COMPATIBLE",@"RESOLVED_ADAPTED",@"OPEN_GAP",@"INAPPLICABLE_WITH_EVIDENCE",nil]; if(![allowed containsObject:disp]) return PCRCModelRefusal(@"RECONSTRUCTION_INTERFACE_DELTA_DISPOSITION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Interface Delta disposition is outside the closed V1 set.");
        NSArray *rr=PCRCNormalisedStringArray([row objectForKey:@"reference_evidence_refs"],YES); NSArray *tr=PCRCNormalisedStringArray([row objectForKey:@"target_evidence_refs"],YES); NSArray *ir=PCRCNormalisedStringArray([row objectForKey:@"incompatibility_evidence_refs"],YES);
        if(rr==nil || tr==nil || ir==nil || ([rr count]>0U && ![self validateEvidenceReferences:rr requireVerification:NO failure:&evidenceFailure]) || ([tr count]>0U && ![self validateEvidenceReferences:tr requireVerification:NO failure:&evidenceFailure]) || ([ir count]>0U && ![self validateEvidenceReferences:ir requireVerification:NO failure:&evidenceFailure])) return (evidenceFailure ?: PCRCModelRefusal(@"RECONSTRUCTION_INTERFACE_DELTA_EVIDENCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Interface Delta evidence references are missing, stale or integrity-invalid."));
        id targetEquivalent=[row objectForKey:@"target_equivalent"];
        if(targetEquivalent!=nil && ![targetEquivalent isKindOfClass:[NSString class]]) return PCRCModelRefusal(@"RECONSTRUCTION_INTERFACE_DELTA_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A supplied target_equivalent must be a string.");
        NSString *deltaAdaptationClass=(PCRCNonEmptyString([row objectForKey:@"adaptation_class"])?[[row objectForKey:@"adaptation_class"] uppercaseString]:@"");
        if([disp isEqualToString:@"RESOLVED_ADAPTED"] && ![PCRCAllowedAdaptationClasses() containsObject:deltaAdaptationClass]) return PCRCModelRefusal(@"RECONSTRUCTION_ADAPTATION_CLASS_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"RESOLVED_ADAPTED requires a permitted V1 adaptation class.");
        NSArray *all=[rr arrayByAddingObjectsFromArray:[tr arrayByAddingObjectsFromArray:ir]]; NSEnumerator *x=[all objectEnumerator]; NSString *v=nil; while((v=[x nextObject])!=nil) if(![material containsObject:v])[material addObject:v];
        [normalRows addObject:[NSDictionary dictionaryWithObjectsAndKeys:[row objectForKey:@"row_id"],@"rowIdentifier",[row objectForKey:@"reference_requirement"],@"referenceRequirement",([row objectForKey:@"target_equivalent"]?:@""),@"targetEquivalent",disp,@"disposition",@"MODEL_REPORTED",@"dispositionAuthority",([rr count]+[tr count]>0U?@"CITED":@"NONE_CITED"),@"resolutionEvidenceAvailability",(PCRCNonEmptyString(targetEquivalent)?@"REPORTED":@"NOT_REPORTED"),@"targetEquivalentAvailability",rr,@"referenceEvidenceReferences",tr,@"targetEvidenceReferences",ir,@"incompatibilityEvidenceReferences",([ir count]>0U?@"CITED":@"NONE_CITED"),@"incompatibilityEvidenceAvailability",deltaAdaptationClass,@"adaptationClass",nil]];
    }
    [material sortUsingSelector:@selector(compare:)];
    NSString *identityRoot=[_binaryLabManager reconstructionRetainedRootCreateIfMissing:YES];
    NSString *tcid=PCIdentityMintAtRoot(@"RTC",identityRoot);
    NSString *raid=PCIdentityMintAtRoot(@"RRA",identityRoot);
    NSString *did=PCIdentityMintAtRoot(@"RID",identityRoot);
    NSString *pid=PCIdentityMintAtRoot(@"RPLAN",identityRoot);
    if(tcid==nil || raid==nil || did==nil || pid==nil) {
        NSMutableArray *reservations=[NSMutableArray array];
        if (tcid!=nil) [reservations addObject:tcid];
        if (raid!=nil) [reservations addObject:raid];
        if (did!=nil) [reservations addObject:did];
        if (pid!=nil) [reservations addObject:pid];
        /* A failed claim can leave its directory behind even when no id was
         * returned. Successful reservations are retained owner effects, not
         * published scientific records. */
        NSDictionary *failure=PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"IDENTITY_RESERVATION_FAILED", @"RECONSTRUCTION_IDENTITY_RESERVED", PCRCStage(@"planReconstructionForGapIdentifier"), @"One of the four planning record identities could not be durably reserved."),reservations,YES);
        return PCRefusalWithExtras(failure,[NSDictionary dictionaryWithObject:reservations forKey:@"identity_reservations"]);
    }
    NSDictionary *tc=[NSDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_TARGET_CONTRACT_V1",@"recordType",tcid,@"targetContractIdentifier",context,@"lineage",targetSnapshots,@"machineOwnedEvidenceSnapshots",targetRefs,@"evidenceReferences",[NSDate date],@"createdAt",nil];
    NSDictionary *ra=[NSDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_REFERENCE_ARCHITECTURE_V1",@"recordType",raid,@"referenceArchitectureIdentifier",context,@"lineage",normalComponents,@"components",[NSDate date],@"createdAt",nil];
    NSDictionary *di=[NSDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_INTERFACE_DELTA_V1",@"recordType",did,@"interfaceDeltaIdentifier",context,@"lineage",normalRows,@"rows",[NSDate date],@"createdAt",nil];
    /* A.3: the component records written before a failed commit are declared (HOST, DECLARED), never NONE. */
    NSMutableArray *planRecords=[NSMutableArray array];
    {
        NSString *planFailureMessage=@"Planning record publication was not confirmed durable; the resulting on-disk state is uncertain and requires reconciliation before plan authority.";
        if(![self writeRecord:tc identifier:tcid directory:@"TargetContracts" footprint:planRecords verified:&rtc] || rtc==nil)
            return PCRCHostFaultUnknown(@"RECONSTRUCTION_PLAN_COMMIT_FAILED", @"RECONSTRUCTION_PLAN_DURABLE", PCRCStage(@"planReconstructionForGapIdentifier"), planFailureMessage);
        [planRecords addObject:tcid];
        [_binaryLabManager declareScientificCommitRecord:tcid];
        if(![self writeRecord:ra identifier:raid directory:@"ReferenceArchitectures" footprint:planRecords verified:&rra] || rra==nil)
            return PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"RECONSTRUCTION_PLAN_COMMIT_FAILED", @"RECONSTRUCTION_PLAN_DURABLE", PCRCStage(@"planReconstructionForGapIdentifier"), planFailureMessage),planRecords,YES);
        [planRecords addObject:raid];
        [_binaryLabManager declareScientificCommitRecord:raid];
        if(![self writeRecord:di identifier:did directory:@"InterfaceDeltas" footprint:planRecords verified:&rdi] || rdi==nil)
            return PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"RECONSTRUCTION_PLAN_COMMIT_FAILED", @"RECONSTRUCTION_PLAN_DURABLE", PCRCStage(@"planReconstructionForGapIdentifier"), planFailureMessage),planRecords,YES);
        [planRecords addObject:did];
        [_binaryLabManager declareScientificCommitRecord:did];
    }
    if (!PCRCNonEmptyString([rtc objectForKey:@"recordFingerprint"]) || !PCRCNonEmptyString([rra objectForKey:@"recordFingerprint"]) || !PCRCNonEmptyString([rdi objectForKey:@"recordFingerprint"])) return PCRCHostFaultDeclared(@"RECONSTRUCTION_PLAN_COMMIT_FAILED", @"RECONSTRUCTION_PLAN_DURABLE", PCRCStage(@"planReconstructionForGapIdentifier"), planRecords, @"A committed planning component could not be verified.");
    NSMutableDictionary *plan=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_PLAN_V1",@"recordType",pid,@"planIdentifier",@"SPECIFIED",@"state",context,@"lineage",tcid,@"targetContractIdentifier",raid,@"referenceArchitectureIdentifier",did,@"interfaceDeltaIdentifier",material,@"materialEvidenceReferences",rationale,@"rationale",[NSDate date],@"createdAt",nil];
    [plan setObject:[rtc objectForKey:@"recordFingerprint"] forKey:@"targetContractFingerprint"];
    [plan setObject:[rra objectForKey:@"recordFingerprint"] forKey:@"referenceArchitectureFingerprint"];
    [plan setObject:[rdi objectForKey:@"recordFingerprint"] forKey:@"interfaceDeltaFingerprint"];
    [plan setObject:([material count]>0U?@"CITED":@"NONE_CITED") forKey:@"evidenceCitationAvailability"];
    [plan setObject:@"NOT_MACHINE_VERIFIED" forKey:@"scientificAssessment"];
    [plan setObject:@"The plan records the model's proposed reconstruction. Evidence citation counts do not establish scientific correctness or a solution." forKey:@"scientificAssessmentNote"];
    if(![self writeRecord:plan identifier:pid directory:@"Plans" footprint:planRecords verified:&retainedPlan] || retainedPlan==nil) return PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"RECONSTRUCTION_PLAN_COMMIT_FAILED", @"RECONSTRUCTION_PLAN_DURABLE", PCRCStage(@"planReconstructionForGapIdentifier"), @"The plan envelope publication is uncertain; the immutable component records remain historical but grant no construction authority."),planRecords,YES);
    [_binaryLabManager declareScientificCommitRecord:pid];
    return PCRCOk(@"binary_lab_plan_reconstruction",retainedPlan);
}

- (NSDictionary *)validateReconstructionSpecForPlanIdentifier:(NSString *)planIdentifier transformationUnits:(NSArray *)transformationUnits rationale:(NSString *)rationale
{
    NSDictionary *retainedSpec=nil;
    NSDictionary *evidenceFailure=nil;
    int planAvailability=0, deltaAvailability=0;
    NSDictionary *plan=[self recordNamed:planIdentifier inDirectory:@"Plans" availability:&planAvailability], *delta=nil;
    if(planAvailability<0) return PCRCRecordUnavailable(@"VALIDATE_PLAN_RECORD");
    if(plan==nil) return PCRCModelRefusal(@"RECONSTRUCTION_PLAN_NOT_FOUND", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"plan_id does not identify a current immutable reconstruction plan.");
    NSDictionary *lineage=[plan objectForKey:@"lineage"]; PCRCContextFailure contextFailure=PCRCContextFailureNone; NSDictionary *rejectedContext=nil; NSDictionary *context=[self contextForGap:[lineage objectForKey:@"gapIdentifier"] failure:&contextFailure rejectedContext:&rejectedContext]; if(context==nil) return [self contextRefusalForFailure:contextFailure gap:[lineage objectForKey:@"gapIdentifier"] modelRefusal:PCRCModelRefusal(@"RECONSTRUCTION_PLAN_LINEAGE_STALE", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"The plan's GAP-* was not issued in the active investigation.") rejectedContext:rejectedContext]; /* A3 R3 (G1): a plan of another investigation is foreign (A2); a framework revision is a scientific-record change and never stales a plan */ if(![[context objectForKey:@"investigationIdentifier"] isEqualToString:[lineage objectForKey:@"investigationIdentifier"]]) return PCRCModelRefusal(@"RECONSTRUCTION_PLAN_LINEAGE_STALE", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"The plan belongs to a different investigation than the active one.");
    delta=[self recordNamed:[plan objectForKey:@"interfaceDeltaIdentifier"] inDirectory:@"InterfaceDeltas" availability:&deltaAvailability];
    if(delta==nil) return PCRCRecordUnavailable(@"PLAN_INTERFACE_DELTA");
    if( ![[delta objectForKey:@"recordFingerprint"] isEqualToString:[plan objectForKey:@"interfaceDeltaFingerprint"]]) return PCRCHostFault(@"RECONSTRUCTION_INTERFACE_DELTA_STALE", @"RECONSTRUCTION_RECORD_IMMUTABLE", PCRCStage(@"validateReconstructionSpecForPlanIdentifier"), @"The plan's Interface Delta identity is missing or stale.");
    NSMutableArray *openRows=[NSMutableArray array];
    NSEnumerator *dre=[[delta objectForKey:@"rows"] objectEnumerator]; NSDictionary *dr=nil;
    while((dr=[dre nextObject])!=nil)
        if ([[dr objectForKey:@"disposition"] isEqualToString:@"OPEN_GAP"] && PCRCNonEmptyString([dr objectForKey:@"rowIdentifier"]))
            [openRows addObject:[dr objectForKey:@"rowIdentifier"]];
    if(![transformationUnits isKindOfClass:[NSArray class]] || [transformationUnits count]==0U || !PCRCNonEmptyString(rationale)) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"transformation_units and rationale are required.");
    NSMutableArray *units=[NSMutableArray array], *reportedAssumptions=[NSMutableArray array], *material=[NSMutableArray arrayWithArray:[plan objectForKey:@"materialEvidenceReferences"]]; NSMutableSet *ids=[NSMutableSet set];
    NSEnumerator *ue=[transformationUnits objectEnumerator]; NSDictionary *u=nil; while((u=[ue nextObject])!=nil){
        NSArray *required=[NSArray arrayWithObjects:@"transformation_id",@"purpose",@"reference_behavior_evidence_refs",@"target_requirement_evidence_refs",@"incompatibility_evidence_refs",@"reference_interface",@"target_interface",@"proposed_adaptation",@"adaptation_class",@"required_target_providers",@"behavior_preserved",@"behavior_changed",@"unsupported_assumptions",@"validation_plan",@"scope_boundary",@"interface_delta_row_ids",nil]; NSEnumerator *ke=[required objectEnumerator]; NSString *k=nil; while((k=[ke nextObject])!=nil) if([u objectForKey:k]==nil) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_REQUIRED_FIELD_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Transformation unit is missing required field %@.",k]);
        NSString *tid=[u objectForKey:@"transformation_id"]; if(!PCRCSafeIdentifier(tid)||[ids containsObject:tid]) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_TRANSFORMATION_ID_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"transformation_id must be unique and safe."); [ids addObject:tid];
        NSArray *typedStrings=[NSArray arrayWithObjects:@"purpose",@"reference_interface",@"target_interface",@"proposed_adaptation",@"behavior_preserved",@"behavior_changed",@"validation_plan",@"scope_boundary",nil]; NSEnumerator *tse=[typedStrings objectEnumerator]; NSString *typedKey=nil; while((typedKey=[tse nextObject])!=nil) if(!PCRCNonEmptyString([u objectForKey:typedKey])) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_FIELD_TYPE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@ must be a non-empty string.",typedKey]);
        NSArray *unsupported=[u objectForKey:@"unsupported_assumptions"]; if(![unsupported isKindOfClass:[NSArray class]]) return PCRCModelRefusal(@"RECONSTRUCTION_UNSUPPORTED_ASSUMPTIONS_FIELD_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"unsupported_assumptions must be an explicitly present typed array; omission/null is not empty.");
        for(id assumption in unsupported) if(![assumption isKindOfClass:[NSString class]]) return PCRCModelRefusal(@"RECONSTRUCTION_UNSUPPORTED_ASSUMPTIONS_FIELD_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"unsupported_assumptions must contain only strings.");
        if([unsupported count]>0U) [reportedAssumptions addObject:[NSDictionary dictionaryWithObjectsAndKeys:tid,@"transformationIdentifier",unsupported,@"assumptions",nil]];
        NSString *ac=[[[u objectForKey:@"adaptation_class"] description] uppercaseString]; if(![PCRCAllowedAdaptationClasses() containsObject:ac]) return PCRCModelRefusal(@"RECONSTRUCTION_ADAPTATION_CLASS_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"adaptation_class is outside the closed V1 set.");
        NSArray *rr=PCRCNormalisedStringArray([u objectForKey:@"reference_behavior_evidence_refs"],YES), *tr=PCRCNormalisedStringArray([u objectForKey:@"target_requirement_evidence_refs"],YES), *ir=PCRCNormalisedStringArray([u objectForKey:@"incompatibility_evidence_refs"],YES); NSArray *providers=PCRCNormalisedStringArray([u objectForKey:@"required_target_providers"],YES), *rowids=PCRCNormalisedStringArray([u objectForKey:@"interface_delta_row_ids"],NO);
        if(rr==nil||tr==nil||ir==nil||providers==nil||rowids==nil||([rr count]>0U&&![self validateEvidenceReferences:rr requireVerification:NO failure:&evidenceFailure])||([tr count]>0U&&![self validateEvidenceReferences:tr requireVerification:NO failure:&evidenceFailure])||([ir count]>0U&&![self validateEvidenceReferences:ir requireVerification:NO failure:&evidenceFailure])) return (evidenceFailure ?: PCRCModelRefusal(@"UNGROUNDED_IMPLEMENTATION", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Every supplied evidence reference must resolve to a current retained record."));
        NSMutableSet *deltaIDs=[NSMutableSet set]; NSEnumerator *d=[ [delta objectForKey:@"rows"] objectEnumerator]; NSDictionary *x=nil; while((x=[d nextObject])!=nil)[deltaIDs addObject:[x objectForKey:@"rowIdentifier"]]; NSEnumerator *rie=[rowids objectEnumerator]; NSString *rid=nil; while((rid=[rie nextObject])!=nil) if(![deltaIDs containsObject:rid]) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_DELTA_BINDING_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Transformation references an Interface Delta row outside this plan.");
        NSArray *all=[rr arrayByAddingObjectsFromArray:[tr arrayByAddingObjectsFromArray:ir]]; NSEnumerator *ae=[all objectEnumerator]; NSString *v=nil; while((v=[ae nextObject])!=nil) if(![material containsObject:v])[material addObject:v];
        NSMutableDictionary *nu=[NSMutableDictionary dictionaryWithDictionary:u]; [nu setObject:tid forKey:@"transformationIdentifier"]; [nu removeObjectForKey:@"transformation_id"]; [nu setObject:ac forKey:@"adaptationClass"]; [nu removeObjectForKey:@"adaptation_class"]; [nu setObject:rr forKey:@"referenceBehaviorEvidenceReferences"]; [nu removeObjectForKey:@"reference_behavior_evidence_refs"]; [nu setObject:tr forKey:@"targetRequirementEvidenceReferences"]; [nu removeObjectForKey:@"target_requirement_evidence_refs"]; [nu setObject:ir forKey:@"incompatibilityEvidenceReferences"]; [nu setObject:([ir count]>0U?@"CITED":@"NONE_CITED") forKey:@"incompatibilityEvidenceAvailability"]; [nu removeObjectForKey:@"incompatibility_evidence_refs"]; [nu setObject:providers forKey:@"requiredTargetProviders"]; [nu removeObjectForKey:@"required_target_providers"]; [nu setObject:rowids forKey:@"interfaceDeltaRowIdentifiers"]; [nu removeObjectForKey:@"interface_delta_row_ids"]; [nu setObject:unsupported forKey:@"unsupportedAssumptions"]; [nu removeObjectForKey:@"unsupported_assumptions"]; [units addObject:nu];
    }
    [material sortUsingSelector:@selector(compare:)]; NSString *specState=([material count]>0U ? @"EVIDENCE_BOUND" : @"MODEL_SPECIFIED"); NSString *sid=PCIdentityMintAtRoot(@"RSPEC",[_binaryLabManager reconstructionRetainedRootCreateIfMissing:YES]); if(sid==nil) return PCRCHostFault(@"IDENTITY_RESERVATION_FAILED", @"RECONSTRUCTION_IDENTITY_RESERVED", PCRCStage(@"validateReconstructionSpecForPlanIdentifier"), @"A RSPEC identity could not be durably reserved."); NSMutableDictionary *spec=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1",@"recordType",sid,@"specificationIdentifier",planIdentifier,@"planIdentifier",[plan objectForKey:@"recordFingerprint"],@"planFingerprint",specState,@"state",units,@"transformationUnits",material,@"materialEvidenceReferences",rationale,@"rationale",context,@"lineage",[NSDate date],@"createdAt",nil];
    [spec setObject:openRows forKey:@"unresolvedInterfaceRowIdentifiers"];
    [spec setObject:reportedAssumptions forKey:@"modelReportedUnsupportedAssumptions"];
    [spec setObject:@"NOT_MACHINE_VERIFIED" forKey:@"scientificAssessment"];
    [spec setObject:([material count]>0U ? @"Evidence-bound identifies the retained records used by this specification; the open rows and unsupported assumptions are model-reported, and neither the scientific claims nor a solution have been machine verified." : @"No evidence was cited. This specification, its open rows and assumptions are model-reported; neither its scientific claims nor a solution have been machine verified.") forKey:@"scientificAssessmentNote"];
    [spec setObject:PCRCRecordFingerprint(spec) forKey:@"specificationContentFingerprint"];
    PCRCBindingFailure bindingFailure=PCRCBindingFailureNone; NSDictionary *binding=[self dependencyBindingForStage:specState context:context plan:plan specification:spec candidate:nil build:nil staticEvidence:nil failure:&bindingFailure authorityFailure:&evidenceFailure]; if(binding==nil) return (evidenceFailure ?: [self bindingRefusalForFailure:bindingFailure stage:@"EVIDENCE_BOUND" modelRefusal:PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_BINDING_FAILED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"The central dependency/currentness binding could not be established.")]); [spec setObject:binding forKey:@"dependencyBinding"];
    if(![self writeRecord:spec identifier:sid directory:@"Specifications" footprint:nil verified:&retainedSpec] || retainedSpec==nil) return PCRCHostFaultUnknown(@"RECONSTRUCTION_SPEC_COMMIT_FAILED", @"RECONSTRUCTION_SPEC_DURABLE", PCRCStage(@"validateReconstructionSpecForPlanIdentifier"), @"Transformation Specification publication was not confirmed durable; a linked record may exist and requires reconciliation.");
    [_binaryLabManager declareScientificCommitRecord:sid];
    return PCRCOk(@"binary_lab_validate_reconstruction_spec",retainedSpec);
}

- (NSDictionary *)constructCandidateForSpecificationIdentifier:(NSString *)specificationIdentifier candidateName:(NSString *)candidateName sourceFiles:(NSArray *)sourceFiles
{
    NSDictionary *retainedCandidate=nil;
    NSDictionary *evidenceFailure=nil;
    int specAvailability=0, planAvailability=0;
    NSDictionary *spec=[self recordNamed:specificationIdentifier inDirectory:@"Specifications" availability:&specAvailability], *plan=nil, *rejectedContext=nil, *context=nil;
    PCRCContextFailure contextFailure=PCRCContextFailureNone; PCRCBindingFailure bindingFailure=PCRCBindingFailureNone;
    NSString *specState=[spec objectForKey:@"state"];
    if(specAvailability<0) return PCRCRecordUnavailable(@"CONSTRUCT_SPECIFICATION_RECORD");
    if(spec==nil||!([specState isEqualToString:@"EVIDENCE_BOUND"] || [specState isEqualToString:@"MODEL_SPECIFIED"])) return PCRCModelRefusal(@"RECONSTRUCTION_SPEC_NOT_EVIDENCE_BOUND", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"Construction requires a retained Transformation Specification.");
    plan=[self recordNamed:[spec objectForKey:@"planIdentifier"] inDirectory:@"Plans" availability:&planAvailability];
    if(plan==nil) return PCRCRecordUnavailable(@"SPECIFICATION_PLAN_RECORD");
    context=[self contextForGap:[[spec objectForKey:@"lineage"] objectForKey:@"gapIdentifier"] failure:&contextFailure rejectedContext:&rejectedContext];
    {   /* G5C16 rule RDS: context, then host-retained plan, then the binding reason, then the fingerprint comparison. */
        NSDictionary *staleRefusal=PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_STALE", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"Specification dependencies changed after validation; revalidation is required.");
        if(context==nil) return [self contextRefusalForFailure:contextFailure gap:[[spec objectForKey:@"lineage"] objectForKey:@"gapIdentifier"] modelRefusal:staleRefusal rejectedContext:rejectedContext];
        if(plan==nil) return [self bindingRefusalForFailure:PCRCBindingFailureArgumentShape stage:@"SPECIFICATION_PLAN_RECORD" modelRefusal:staleRefusal];
        if(![self binding:[spec objectForKey:@"dependencyBinding"] equalsCurrentForStage:specState context:context plan:plan specification:spec candidate:nil build:nil staticEvidence:nil failure:&bindingFailure authorityFailure:&evidenceFailure]) return (evidenceFailure ?: [self bindingRefusalForFailure:bindingFailure stage:@"EVIDENCE_BOUND" modelRefusal:staleRefusal]);
    }
    if(!PCRCSafeIdentifier(candidateName)||![sourceFiles isKindOfClass:[NSArray class]]||[sourceFiles count]==0U) return PCRCModelRefusal(@"RECONSTRUCTION_CONSTRUCTION_INPUT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"candidate_name and non-empty source_files are required.");
    {
        int namePresence=PCBinaryLabReconstructionRuntimeNamePresence(_binaryLabManager,candidateName);
        if(namePresence<0) return PCRCHostFault(@"RECONSTRUCTION_CANDIDATE_NAMESPACE_UNREADABLE", @"RECONSTRUCTION_CANDIDATE_NAME_UNAMBIGUOUS", PCRCStage(@"constructCandidateForSpecificationIdentifier"), @"Retained candidate names cannot be enumerated safely.");
        if(namePresence>0) return PCRCModelRefusal(@"RECONSTRUCTION_CANDIDATE_NAME_CONFLICT", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A reconstruction candidate already owns this name or a filesystem-equivalent spelling.");
    }
    NSMutableSet *transformationIDs=[NSMutableSet set]; NSEnumerator *tu=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *unit=nil; while((unit=[tu nextObject])!=nil)[transformationIDs addObject:[unit objectForKey:@"transformationIdentifier"]]; NSMutableSet *covered=[NSMutableSet set];
    if([sourceFiles count] != [transformationIDs count]) return PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_TRANSFORMATION_CARDINALITY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"V1 requires a bijection between executable source files and Transformation Specification units: exactly one .c/.m file per transformation unit.");
    NSString *cid=PCIdentityMintAtRoot(@"RCAND",[_binaryLabManager reconstructionRetainedRootCreateIfMissing:YES]); if(cid==nil) return PCRCHostFaultUnknown(@"IDENTITY_RESERVATION_FAILED", @"RECONSTRUCTION_IDENTITY_RESERVED", PCRCStage(@"constructCandidateForSpecificationIdentifier"), @"A RCAND identity could not be durably reserved."); NSString *candidates=[self directory:@"Candidates" create:YES]; NSString *candidateRoot=PCRCOwnedDirectoryChild(candidates,cid,YES); if(candidateRoot==nil) return PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"RECONSTRUCTION_CANDIDATE_WORKSPACE_FAILED", @"CANDIDATE_WORKSPACE_CREATABLE", PCRCStage(@"constructCandidateForSpecificationIdentifier"), @"Could not create an owned reconstruction candidate workspace."),[NSArray arrayWithObject:cid],YES); NSString *sourceRoot=PCRCOwnedDirectoryChild(candidateRoot,@"Source",YES); if(sourceRoot==nil){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCHostFaultUnknown(@"RECONSTRUCTION_CANDIDATE_WORKSPACE_FAILED", @"CANDIDATE_WORKSPACE_CREATABLE", PCRCStage(@"constructCandidateForSpecificationIdentifier"), @"Could not create frozen source workspace."),[NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
    /* G5C16 A.3 / G4: every input check runs before the first durable source write (validate, then write), so a model
     * mistake in source N is refused before sources 1..N-1 are written; refusals after the writes declare the written
     * source paths (DECLARED), never NONE. */
    NSMutableArray *coverage=[NSMutableArray array]; NSMutableSet *sourcePathsSeen=[NSMutableSet set]; NSEnumerator *se=[sourceFiles objectEnumerator]; NSDictionary *sf=nil;
    NSMutableArray *pendingWrites=[NSMutableArray array]; NSMutableArray *writtenSourcePaths=[NSMutableArray array];
    while((sf=[se nextObject])!=nil){
        NSString *path=[sf objectForKey:@"path"], *content=[sf objectForKey:@"content"]; NSArray *maps=PCRCNormalisedStringArray([sf objectForKey:@"transformation_ids"],NO);
        if(!PCRCSafeRelativeSourcePath(path)||![content isKindOfClass:[NSString class]]||maps==nil){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_FILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each V1 source unit requires a unique canonical relative .c/.m path, textual content and exactly one transformation_id. Generated headers and path aliases are outside the V1 authority profile."), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
        for (NSString *prior in sourcePathsSeen) if (PCRCStringsMayAlias(prior,path)) {
            [[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];
            return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_FILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"Source paths ‘%@’ and ‘%@’ may name the same file; supply distinct paths.",prior,path]), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);
        }
        [sourcePathsSeen addObject:path];
        if([maps count]!=1U){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_TRANSFORMATION_CARDINALITY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A V1 source file may implement exactly one Transformation Specification unit; multi-unit model labelling is rejected."), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
        NSString *mid=[maps objectAtIndex:0U]; NSDictionary *mappedUnit=PCRCTransformationUnitForIdentifier(spec,mid);
        if(mappedUnit==nil || ![transformationIDs containsObject:mid] || [covered containsObject:mid]){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_COVERAGE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Each exact transformation unit must be covered once and only once by one executable source file."), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
        NSData *sourceBytes=[content dataUsingEncoding:NSUTF8StringEncoding]; unsigned int sourceLines=PCRCSourceLineCount(content);
        if(sourceBytes==nil || [sourceBytes length]==0U || [sourceBytes length]>PCRCMaxSourceBytesPerTransformation || sourceLines==0U || sourceLines>PCRCMaxSourceLinesPerTransformation){
            NSString *reason;
            if(sourceBytes==nil) reason=@"Source could not be encoded as UTF-8; its byte size is unavailable.";
            else if([sourceBytes length]==0U || sourceLines==0U) reason=@"Source must contain at least one UTF-8 byte and one counted line.";
            else reason=[NSString stringWithFormat:@"Source has %lu UTF-8 bytes and %u counted lines; construction limits are %lu bytes and %u lines per transformation.", (unsigned long)[sourceBytes length], sourceLines, (unsigned long)PCRCMaxSourceBytesPerTransformation, PCRCMaxSourceLinesPerTransformation];
            [[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];
            return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_SCOPE_BOUND_EXCEEDED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, reason), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);
        }
        NSString *langReason=nil; if(PCRCSourceUsesPostLeopardConstructs(content,&langReason)){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_LANGUAGE_PROFILE_VIOLATION", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, langReason), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
        [covered addObject:mid];
        [pendingWrites addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",content,@"content",nil]];
        [coverage addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",maps,@"transformationIdentifiers",mid,@"transformationIdentifier",[mappedUnit objectForKey:@"scope_boundary"],@"scopeBoundary",[NSNumber numberWithUnsignedLong:(unsigned long)[sourceBytes length]],@"sourceBytes",[NSNumber numberWithUnsignedInt:sourceLines],@"sourceLines",nil]];
    }
    if(![covered isEqualToSet:transformationIDs]){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords(PCRCModelRefusal(@"UNGROUNDED_IMPLEMENTATION", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Every material Transformation Specification unit must have one and only one explicit executable source unit before construction authority."), [NSArray arrayWithObjects:cid,candidateRoot,nil],candidateRoot);}
    {
        NSEnumerator *we=[pendingWrites objectEnumerator]; NSDictionary *pending=nil;
        while((pending=[we nextObject])!=nil){
            NSString *dest=[sourceRoot stringByAppendingPathComponent:[pending objectForKey:@"path"]]; NSString *parent=[dest stringByDeletingLastPathComponent];
            if(![[NSFileManager defaultManager] createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:NULL]||!PCDurableWriteString([pending objectForKey:@"content"], dest, NSUTF8StringEncoding, NULL)){
                [writtenSourcePaths addObject:dest];   /* the attempted path is in the call's journal (pc_df_write_file notes it first) */
                [[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];
                return PCRCWithCleanupRecords(PCRCHostFaultUnknown(@"RECONSTRUCTION_SOURCE_WRITE_FAILED", @"RECONSTRUCTION_SOURCE_DURABLE", [NSDictionary dictionaryWithObjectsAndKeys:dest,@"path",@"CONSTRUCT_SOURCE_WRITE",@"stage",nil], @"Generated source could not be retained in the reconstruction-owned workspace."), [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);
            }
            [writtenSourcePaths addObject:dest];
        }
    }
    PCEpistemicLedger *ledger=[self ledger]; NSString *treeError=nil; NSDictionary *tree=[ledger treeManifestIdentityForDirectoryAtPath:sourceRoot error:&treeError]; if(tree==nil){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];
        /* G5C16 O-16: the structured tree error decides the class. */
        if([treeError isEqualToString:@"TREE_MANIFEST_ENTRY_LIMIT_EXCEEDED"]) return PCRCWithCleanupRecords(PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_SCOPE_BOUND_EXCEEDED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Source scope exceeds the manifest entry bound."), [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);
        return PCRCWithCleanupRecords(PCRCHostFaultUnknown(@"RECONSTRUCTION_SOURCE_TREE_IDENTITY_FAILED", @"RECONSTRUCTION_SOURCE_TREE_IDENTITY_COMPUTABLE", [NSDictionary dictionaryWithObjectsAndKeys:(treeError!=nil?treeError:@""),@"tree_error",(sourceRoot!=nil?sourceRoot:@""),@"path",@"CONSTRUCT_SOURCE_TREE",@"stage",nil], (treeError!=nil?treeError:@"The frozen source tree identity could not be computed.")), [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);}
    PCRCBindingFailure preFailure=PCRCBindingFailureNone; NSDictionary *pre=[self dependencyBindingForStage:specState context:context plan:plan specification:spec candidate:nil build:nil staticEvidence:nil failure:&preFailure]; if(pre==nil||!PCRCDependencyBindingsAgree(pre,[spec objectForKey:@"dependencyBinding"])){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords([self bindingRefusalForFailure:(pre==nil?preFailure:PCRCBindingFailureNone) stage:@"EVIDENCE_BOUND_PRE_CONSTRUCTION" modelRefusal:PCRCModelRefusal(@"RECONSTRUCTION_REFERENCE_MUTATION_OR_STALENESS", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"Reference/specification dependencies changed before construction.")], [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);}
    NSMutableDictionary *candidate=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_CANDIDATE_V1",@"recordType",cid,@"candidateIdentifier",candidateName,@"candidateName",specificationIdentifier,@"specificationIdentifier",[spec objectForKey:@"specificationContentFingerprint"],@"specificationFingerprint",@"CONSTRUCTED_OFFLINE",@"state",sourceRoot,@"sourceRoot",tree,@"sourceTreeIdentity",coverage,@"sourceCoverage",[NSDictionary dictionaryWithObjectsAndKeys:@"ONE_EXECUTABLE_SOURCE_UNIT_PER_TRANSFORMATION",@"mappingPolicy",[NSNumber numberWithUnsignedLong:PCRCMaxSourceBytesPerTransformation],@"maxBytesPerTransformation",[NSNumber numberWithUnsignedInt:PCRCMaxSourceLinesPerTransformation],@"maxLinesPerTransformation",@"STRUCTURAL_SCOPE_BOUND_NOT_SEMANTIC_PROOF",@"authorityLimit",nil],@"sourceScopePolicy",[NSNumber numberWithBool:YES],@"offlineOnly",[NSNumber numberWithBool:NO],@"targetModified",context,@"lineage",[NSDate date],@"createdAt",nil]; id recordedOpenRows=[spec objectForKey:@"unresolvedInterfaceRowIdentifiers"]; if([recordedOpenRows isKindOfClass:[NSArray class]]) { [candidate setObject:recordedOpenRows forKey:@"unresolvedInterfaceRowIdentifiers"]; [candidate setObject:@"KNOWN" forKey:@"openInterfaceRowsAvailability"]; } else [candidate setObject:@"UNKNOWN" forKey:@"openInterfaceRowsAvailability"]; id recordedAssumptions=[spec objectForKey:@"modelReportedUnsupportedAssumptions"]; if([recordedAssumptions isKindOfClass:[NSArray class]]) { [candidate setObject:recordedAssumptions forKey:@"modelReportedUnsupportedAssumptions"]; [candidate setObject:@"KNOWN" forKey:@"unsupportedAssumptionsAvailability"]; } else [candidate setObject:@"UNKNOWN" forKey:@"unsupportedAssumptionsAvailability"]; [candidate setObject:@"NOT_MACHINE_VERIFIED" forKey:@"scientificAssessment"]; [candidate setObject:@"The offline candidate is not a verified solution; open rows and unsupported assumptions are model-reported." forKey:@"scientificAssessmentNote"]; PCRCBindingFailure candidateBindingFailure=PCRCBindingFailureNone; NSDictionary *binding=[self dependencyBindingForStage:@"CONSTRUCTED_OFFLINE" context:context plan:plan specification:spec candidate:candidate build:nil staticEvidence:nil failure:&candidateBindingFailure]; if(binding==nil){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords([self bindingRefusalForFailure:candidateBindingFailure stage:@"CONSTRUCTED_OFFLINE" modelRefusal:PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_BINDING_FAILED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"Candidate dependency binding failed.")], [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);}[candidate setObject:binding forKey:@"dependencyBinding"];
    PCRCBindingFailure postFailure=PCRCBindingFailureNone; NSDictionary *post=[self dependencyBindingForStage:specState context:context plan:plan specification:spec candidate:nil build:nil staticEvidence:nil failure:&postFailure]; if(post==nil||!PCRCDependencyBindingsAgree(post,pre)){[[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];return PCRCWithCleanupRecords([self bindingRefusalForFailure:(post==nil?postFailure:PCRCBindingFailureNone) stage:@"EVIDENCE_BOUND_POST_CONSTRUCTION" modelRefusal:PCRCEnvironmentRefusal(@"RECONSTRUCTION_REFERENCE_MUTATION_DURING_CONSTRUCTION", PC_DISP_SCIENTIFIC, @"Retained reference/material evidence changed during construction; candidate was discarded.", nil)], [[writtenSourcePaths arrayByAddingObject:cid] arrayByAddingObject:candidateRoot],candidateRoot);}
    NSDictionary *ev=[ledger recordEvidenceWithKind:@"RECONSTRUCTION_CANDIDATE_ARTIFACT" summary:[NSString stringWithFormat:@"Constructed offline Evidence-Bound Reconstruction candidate %@.",candidateName] details:candidate sha256:[tree objectForKey:@"sha256"] retainedPath:sourceRoot creator:[_binaryLabManager reconstructionCreator] error:NULL];
    if (![[ev objectForKey:@"ok"] boolValue]) {
        NSMutableArray *effects=[NSMutableArray arrayWithArray:writtenSourcePaths];
        [effects addObject:cid];
        [effects addObject:candidateRoot];
        if (PCRefusalMutationOf(ev)==PC_MUT_DECLARED && [[ev objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]])
            [effects addObjectsFromArray:[ev objectForKey:@"mutation_records"]];
        if ([[ev objectForKey:@"known_surviving_records"] isKindOfClass:[NSArray class]])
            [effects addObjectsFromArray:[ev objectForKey:@"known_surviving_records"]];
        [[NSFileManager defaultManager] removeItemAtPath:candidateRoot error:NULL];
        NSDictionary *failure=PCRCHostFaultUnknown(@"RECONSTRUCTION_CANDIDATE_PROVENANCE_COMMIT_FAILED", @"RECONSTRUCTION_CANDIDATE_PROVENANCE_DURABLE", PCRCStage(@"constructCandidateForSpecificationIdentifier"), @"Candidate provenance could not be confirmed; candidate cleanup and retained effects require reconciliation.");
        if ([ev isKindOfClass:[NSDictionary class]]) {
            NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithObject:ev forKey:@"evidence_failure"];
            for (NSString *key in [NSArray arrayWithObjects:@"partial_commit",@"authority_committed",@"reconciliation_required",@"partial_commit_stage",nil]) {
                id value=[ev objectForKey:key]; if (value!=nil) [extras setObject:value forKey:key];
            }
            failure=PCRefusalWithExtras(failure,extras);
        }
        return PCRCWithCleanupRecords(failure,effects,candidateRoot);
    }
    [candidate setObject:[[ev objectForKey:@"result"] objectForKey:@"evidenceIdentifier"] forKey:@"candidateEvidenceIdentifier"];
    NSMutableArray *candidateFootprint=[NSMutableArray array];   /* RC584 WO-03: the exact paths this record's publication wrote beside it */
    if(![self writeRecord:candidate identifier:cid directory:@"Candidates" footprint:candidateFootprint verified:&retainedCandidate] || retainedCandidate==nil){
        /* A.1: the candidate evidence authority committed first - a partial commit (HOST, 2, DECLARED). */
        NSMutableArray *committed=[NSMutableArray arrayWithArray:writtenSourcePaths];
        { NSUInteger fi; for(fi=0U;fi<[candidateFootprint count];fi++) PCRCAddExact(committed,[candidateFootprint objectAtIndex:fi]); }
        if(PCRCNonEmptyString([candidate objectForKey:@"candidateEvidenceIdentifier"])) { NSMutableArray *ev=[NSMutableArray array]; PCRCNoteEvidenceCommit(ev,[candidate objectForKey:@"candidateEvidenceIdentifier"],ledger); [committed replaceObjectsInRange:NSMakeRange(0U,0U) withObjectsFromArray:ev]; }
        return PCRefusalWithExtras(PCRefusalPartialCommit(@"RECONSTRUCTION", @"RECONSTRUCTION_CANDIDATE_RECORD_COMMIT_FAILED", @"RECONSTRUCTION_CANDIDATE_RECORD_DURABLE", committed, [NSDictionary dictionaryWithObjectsAndKeys:cid,@"candidate_id",@"CANDIDATE_RECORD",@"stage",nil], @"Candidate provenance committed but reconstruction record durability is uncertain; a linked record may exist and authority requires reconciliation before qualification."), [NSDictionary dictionaryWithObject:[NSArray arrayWithObject:cid] forKey:@"identity_reservations"]); }
    [_binaryLabManager declareScientificCommitRecord:cid];
    return PCRCOk(@"binary_lab_construct_evidence_bound_candidate",retainedCandidate);
}

/* G5C16 provenance A.3 / amend-provenance §7.4 (general consistency): this call commits immutable records before some
 * of its refusals (the BUILD_VERIFIED record, fresh candidate evidence, the qualification record).  The body lists each
 * record it committed in `writtenRecords`; the public entry turns any later refusal that would declare NONE into the same
 * refusal with mutation DECLARED and those records (a NONE refusal after an owner write is REFUSAL_MUTATION_UNCERTAIN). */
- (NSDictionary *)qualifyCandidateIdentifier:(NSString *)candidateIdentifier
                             staticEvidenceReferences:(NSArray *)staticEvidenceReferences
                                          outputKind:(NSString *)outputKind
                                             sdkPath:(NSString *)sdkPath
                                    minimumOSVersion:(NSString *)minimumOSVersion
                                          frameworks:(NSArray *)frameworks
                                           libraries:(NSArray *)libraries
{
    NSMutableArray *writtenRecords=[NSMutableArray array];
    NSDictionary *result=[self qualifyCandidateBodyIdentifier:candidateIdentifier staticEvidenceReferences:staticEvidenceReferences
        outputKind:outputKind sdkPath:sdkPath minimumOSVersion:minimumOSVersion frameworks:frameworks libraries:libraries
        writtenRecords:writtenRecords];
    if([[result objectForKey:@"ok"] isKindOfClass:[NSNumber class]] && ![[result objectForKey:@"ok"] boolValue] &&
       [writtenRecords count]>0U && PCRefusalMutationOf(result)!=PC_MUT_UNKNOWN && PCRefusalMutationOf(result)!=PC_MUT_ROLLED_BACK)
        return PCRCWithDeclaredRecords(result, writtenRecords);
    return result;
}

- (NSDictionary *)qualifyCandidateBodyIdentifier:(NSString *)candidateIdentifier
                        staticEvidenceReferences:(NSArray *)staticEvidenceReferences
                                      outputKind:(NSString *)outputKind
                                         sdkPath:(NSString *)sdkPath
                                minimumOSVersion:(NSString *)minimumOSVersion
                                      frameworks:(NSArray *)frameworks
                                       libraries:(NSArray *)libraries
                                  writtenRecords:(NSMutableArray *)writtenRecords
{
    NSDictionary *retainedQual=nil, *retainedRuntime=nil;
    NSDictionary *evidenceFailure=nil;
    int candidateAvailability=0, specAvailability=0, planAvailability=0;
    NSDictionary *candidate=[self recordNamed:candidateIdentifier inDirectory:@"Candidates" availability:&candidateAvailability], *spec=nil, *plan=nil;
    if(candidateAvailability<0) return PCRCRecordUnavailable(@"QUALIFY_CANDIDATE_RECORD");
    if(candidate==nil || ![[candidate objectForKey:@"state"] isEqualToString:@"CONSTRUCTED_OFFLINE"])
        return PCRCModelRefusal(@"RECONSTRUCTION_CANDIDATE_NOT_CONSTRUCTED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"qualify requires an exact CONSTRUCTED_OFFLINE candidate.");

    spec=[self recordNamed:[candidate objectForKey:@"specificationIdentifier"] inDirectory:@"Specifications" availability:&specAvailability];
    if(spec==nil) return PCRCRecordUnavailable(@"CANDIDATE_SPECIFICATION_RECORD");
    plan=[self recordNamed:[spec objectForKey:@"planIdentifier"] inDirectory:@"Plans" availability:&planAvailability];
    if(plan==nil) return PCRCRecordUnavailable(@"CANDIDATE_PLAN_RECORD");
    PCRCContextFailure contextFailure=PCRCContextFailureNone; NSDictionary *rejectedContext=nil; PCRCBindingFailure bindingFailure=PCRCBindingFailureNone;
    NSDictionary *context=[self contextForGap:[[candidate objectForKey:@"lineage"] objectForKey:@"gapIdentifier"] failure:&contextFailure rejectedContext:&rejectedContext];
    {   /* G5C16 rule RDS (and R-RET for the host-written spec/plan records reached from the candidate). */
        NSDictionary *staleRefusal=PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_STALE", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"Candidate source/spec/evidence/product dependencies changed; reconstruction is stale.");
        if(context==nil) return [self contextRefusalForFailure:contextFailure gap:[[candidate objectForKey:@"lineage"] objectForKey:@"gapIdentifier"] modelRefusal:staleRefusal rejectedContext:rejectedContext];
        if(spec==nil || plan==nil) return [self bindingRefusalForFailure:PCRCBindingFailureArgumentShape stage:@"CANDIDATE_SPECIFICATION_RECORDS" modelRefusal:staleRefusal];
        (void)[self validateEvidenceReferences:[self materialEvidenceReferencesForPlan:plan specification:spec staticEvidence:nil] requireVerification:NO failure:&evidenceFailure];
        if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
        if(![self binding:[candidate objectForKey:@"dependencyBinding"] equalsCurrentForStage:@"CONSTRUCTED_OFFLINE"
              context:context plan:plan specification:spec candidate:candidate build:nil staticEvidence:nil failure:&bindingFailure authorityFailure:&evidenceFailure])
            return (evidenceFailure!=nil ? PCRCWithDeclaredRecords(evidenceFailure,writtenRecords) : [self bindingRefusalForFailure:bindingFailure stage:@"CONSTRUCTED_OFFLINE" modelRefusal:staleRefusal]);
    }

    NSArray *staticRefs=PCRCNormalisedStringArray(staticEvidenceReferences,NO);
    if(staticRefs==nil || ![self validateEvidenceReferences:staticRefs requireVerification:YES failure:&evidenceFailure])
        return (evidenceFailure ?: PCRCModelRefusal(@"STATIC_QUALIFICATION_EVIDENCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Static qualification requires non-empty current verification-eligible retained evidence."));

    PCEpistemicLedger *ledger=[self ledger];
    if(ledger==nil) return PCRCHostFault(@"BINARY_LAB_BOUND_INVESTIGATION_INVALID", @"BOUND_INVESTIGATION_MANIFEST_VALID", PCRCStage(@"qualifyCandidateIdentifier"), @"The current Epistemic Ledger is unavailable.");

    NSString *sourceRoot=[candidate objectForKey:@"sourceRoot"];
    NSString *currentTreeError=nil;
    NSDictionary *currentTree=[ledger treeManifestIdentityForDirectoryAtPath:sourceRoot error:&currentTreeError];
    /* G5C16 rule RIMT (master §10: the *_STALE reconstruction codes are HOST - immutable host records). */
    if(currentTree==nil)
        return PCRCHostFault(@"RECONSTRUCTION_SOURCE_TREE_IDENTITY_FAILED", @"RECONSTRUCTION_SOURCE_TREE_IDENTITY_COMPUTABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:(currentTreeError!=nil?currentTreeError:@""),@"tree_error",(sourceRoot!=nil?sourceRoot:@""),@"path",@"QUALIFY_SOURCE_TREE",@"stage",nil],
            @"The frozen candidate source tree identity could not be recomputed.");
    if(![[currentTree objectForKey:@"sha256"] isEqualToString:[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]])
        return PCRCHostFault(@"RECONSTRUCTION_SOURCE_TREE_STALE", @"RECONSTRUCTION_RECORD_IMMUTABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:@"CANDIDATE_SOURCE_TREE",@"record_kind",(candidateIdentifier!=nil?candidateIdentifier:@""),@"record_id",
                ([[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"] isKindOfClass:[NSString class]]?[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]:@""),@"expected_fp",
                ([[currentTree objectForKey:@"sha256"] isKindOfClass:[NSString class]]?[currentTree objectForKey:@"sha256"]:@""),@"actual_fp",nil],
            @"Frozen source tree differs from the constructed TREE_MANIFEST_V1 identity.");

    {   /* W2-P5-2: qualification is idempotent per candidate.  A repeat, or a retry after the runtime-candidate projection
         * partially committed, resumes the existing qualification instead of minting a second RQUAL and then refusing
         * RUNTIME_CANDIDATE_NAME_CONFLICT after durable effects.  The name is owned by this candidate or by another one. */
        NSString *rtName=[candidate objectForKey:@"candidateName"];
        NSString *rtDirExisting=[self directory:@"RuntimeCandidates" create:NO];
        NSString *rtPathExisting=(rtDirExisting!=nil?PCRCOwnedRecordPath(rtDirExisting,rtName,NO):nil);
        int runtimeAvailability=0;
        NSDictionary *existingRuntime=PCRCReadOwnedRecord(rtDirExisting,rtName,&runtimeAvailability);
        NSDictionary *existingQual=nil;
        if(runtimeAvailability<0 || (existingRuntime!=nil &&
           (![[existingRuntime objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_RUNTIME_CANDIDATE_V1"] ||
            ![[existingRuntime objectForKey:@"candidateName"] isEqual:rtName] || !PCRCNonEmptyString([existingRuntime objectForKey:@"candidateIdentifier"]))))
            return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"EXISTING_RUNTIME_RECORD"),writtenRecords);
        if([[existingRuntime objectForKey:@"candidateIdentifier"] isEqualToString:candidateIdentifier]) {
            int existingQualAvailability=0;
            existingQual=[self recordNamed:[existingRuntime objectForKey:@"qualificationIdentifier"] inDirectory:@"Qualifications" availability:&existingQualAvailability];
            if(existingQual==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"EXISTING_QUALIFICATION_RECORD"),writtenRecords);
            if(existingQual!=nil && !([[existingQual objectForKey:@"candidateIdentifier"] isEqualToString:candidateIdentifier] && [[existingQual objectForKey:@"state"] isEqualToString:@"STATICALLY_QUALIFIED"])) existingQual=nil;
        }
        if(existingQual!=nil) {
            int existingBuildAvailability=0;
            NSDictionary *current=PCBinaryLabReconstructionRuntimeCandidateForName(_binaryLabManager,rtName,&evidenceFailure), *existingBuild=nil;
            if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
            existingBuild=[self recordNamed:[existingQual objectForKey:@"buildIdentifier"] inDirectory:@"Builds" availability:&existingBuildAvailability];
            if(existingBuild==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"EXISTING_QUALIFICATION_BUILD"),writtenRecords);
            if(!PCRCQualificationReplayMatches(existingQual,current,candidateIdentifier,staticRefs) ||
               !PCRCRequestedProfileMatches(existingBuild,outputKind,sdkPath,minimumOSVersion,frameworks,libraries)) existingQual=nil;
        }
        if(existingQual!=nil)
            return PCRCOk(@"binary_lab_qualify_reconstructed_candidate",
                [NSDictionary dictionaryWithObjectsAndKeys:existingQual,@"qualification",existingRuntime,@"runtimeCandidate",
                    @"Build/static qualification is not runtime validation. Existing Intervention Plan / UTEST authority remains mandatory.",@"authorityRule",nil]);
        if(rtPathExisting!=nil || (rtDirExisting!=nil && [[NSFileManager defaultManager] fileExistsAtPath:[rtDirExisting stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",rtName]]]))
            return PCRCModelRefusal(@"RUNTIME_CANDIDATE_NAME_CONFLICT", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"This immutable runtime candidate name is already retained and cannot be reused for this qualification. Preserve it as history; construct a candidate with a new unoccupied name using the current specification and source files, then qualify it with the current evidence.");
        /* Resume: the qualification committed but the runtime-candidate projection did not. */
        NSString *qualDir=[self directory:@"Qualifications" create:NO]; NSArray *qualFiles=(qualDir!=nil?[[NSFileManager defaultManager] contentsOfDirectoryAtPath:qualDir error:NULL]:nil);
        NSDictionary *resumeQual=nil; NSString *resumeProduct=nil;
        NSEnumerator *qfe=[qualFiles objectEnumerator]; NSString *qfile=nil;
        if(qualFiles==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"QUALIFICATION_INVENTORY"),writtenRecords);
        while((qfile=[qfe nextObject])!=nil) {
            NSDictionary *q, *build, *tree;
            NSString *product, *hash;
            NSArray *refs;
            BOOL buildBinding, qualBinding, evidenceOK;
            int buildAvailability=0;
            if(![[qfile pathExtension] isEqualToString:@"plist"]) continue;
            q=PCRCReadRecord([qualDir stringByAppendingPathComponent:qfile]);
            if(q==nil || ![[q objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_STATIC_QUALIFICATION_V1"] ||
               ![[q objectForKey:@"qualificationIdentifier"] isEqual:[qfile stringByDeletingPathExtension]] || !PCRCNonEmptyString([q objectForKey:@"state"]) ||
               !PCRCNonEmptyString([q objectForKey:@"candidateIdentifier"]))
                return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"QUALIFICATION_RECORD_READ"),writtenRecords);
            if(![[q objectForKey:@"candidateIdentifier"] isEqualToString:candidateIdentifier] || ![[q objectForKey:@"state"] isEqualToString:@"STATICALLY_QUALIFIED"]) continue;
            refs=PCRCNormalisedStringArray([q objectForKey:@"requestedStaticEvidenceReferences"],NO);
            if(refs==nil || ![refs isEqualToArray:staticRefs]) continue;
            build=[self recordNamed:[q objectForKey:@"buildIdentifier"] inDirectory:@"Builds" availability:&buildAvailability];
            if(build==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"RESUME_BUILD_OUTPUT"),writtenRecords);
            if(![[build objectForKey:@"state"] isEqualToString:@"BUILD_VERIFIED"] || !PCRCBuildHasCleanPhases(build) ||
               !PCRCRequestedProfileMatches(build,outputKind,sdkPath,minimumOSVersion,frameworks,libraries)) continue;
            product=[build objectForKey:@"outputExecutablePath"];
            if(!PCRCNonEmptyString(product) || !PCRCNonEmptyString([build objectForKey:@"outputExecutableSHA256"]) ||
               ![[build objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] ||
               !PCRCNonEmptyString([[build objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]) ||
               !PCRCNonEmptyString([q objectForKey:@"outputExecutableSHA256"]) ||
               ![[q objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] ||
               !PCRCNonEmptyString([[q objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]) ||
               ![[q objectForKey:@"staticEvidenceReferences"] isKindOfClass:[NSArray class]] ||
               ![[q objectForKey:@"dependencyBinding"] isKindOfClass:[NSDictionary class]])
                return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"RESUME_BUILD_OUTPUT"),writtenRecords);
            tree=[ledger treeManifestIdentityForDirectoryAtPath:[product stringByDeletingLastPathComponent] error:NULL];
            if(tree==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"RESUME_BUILD_OUTPUT"),writtenRecords);
            if(![[tree objectForKey:@"sha256"] isEqualToString:[[q objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]] ||
               ![[tree objectForKey:@"sha256"] isEqualToString:[[build objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]]) continue;
            evidenceOK=[self validateEvidenceReferences:[q objectForKey:@"staticEvidenceReferences"] requireVerification:YES failure:&evidenceFailure];
            if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
            if(!evidenceOK) continue;
            buildBinding=[self binding:[build objectForKey:@"dependencyBinding"] equalsCurrentForStage:@"BUILD_VERIFIED" context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:nil failure:NULL authorityFailure:&evidenceFailure];
            if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
            if(!buildBinding) continue;
            hash=PCRCSHA256File(product);
            if(!PCRCNonEmptyString(hash)) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"RESUME_PRODUCT_HASH"),writtenRecords);
            if(![hash isEqualToString:[q objectForKey:@"outputExecutableSHA256"]] ||
               ![hash isEqualToString:[build objectForKey:@"outputExecutableSHA256"]]) continue;
            qualBinding=[self binding:[q objectForKey:@"dependencyBinding"] equalsCurrentForStage:@"STATICALLY_QUALIFIED" context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:[q objectForKey:@"staticEvidenceReferences"] failure:NULL authorityFailure:&evidenceFailure];
            if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
            if(!qualBinding) continue;
            if(resumeQual==nil || [[q objectForKey:@"qualificationIdentifier"] compare:[resumeQual objectForKey:@"qualificationIdentifier"]]==NSOrderedAscending) {
                resumeQual=q; resumeProduct=product;
            }
        }
        if(resumeQual!=nil) {
            NSDictionary *retainedRuntime=nil;
            NSString *rtDir=[self directory:@"RuntimeCandidates" create:YES]; NSString *rtPath=PCRCOwnedRecordPath(rtDir,rtName,YES);
            NSMutableDictionary *rt=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                @"RECONSTRUCTION_RUNTIME_CANDIDATE_V1",@"recordType",rtName,@"candidateName",candidateIdentifier,@"candidateIdentifier",[resumeQual objectForKey:@"qualificationIdentifier"],@"qualificationIdentifier",
                resumeProduct,@"candidatePath",[resumeQual objectForKey:@"outputExecutableSHA256"],@"candidateSHA256",[resumeProduct stringByDeletingLastPathComponent],@"outputArtifactRoot",[resumeQual objectForKey:@"outputArtifactIdentity"],@"outputArtifactIdentity",[resumeQual objectForKey:@"dependencyBinding"],@"staticQualificationDependencyBinding",
                @"RUNTIME_ELIGIBLE_PENDING_EXISTING_INTERVENTION_UTEST",@"state",[NSDate date],@"createdAt",nil];
            NSMutableArray *resumed=[NSMutableArray arrayWithObject:[resumeQual objectForKey:@"qualificationIdentifier"]];
            if(rtPath==nil || !PCRCWriteImmutableRecord(rt,rtPath,_binaryLabManager,resumed,&retainedRuntime,NULL) || retainedRuntime==nil)
                return PCRefusalPartialCommit(@"RECONSTRUCTION", @"RUNTIME_CANDIDATE_RECORD_COMMIT_FAILED", @"RUNTIME_CANDIDATE_RECORD_DURABLE", resumed,
                    [NSDictionary dictionaryWithObjectsAndKeys:[resumeQual objectForKey:@"qualificationIdentifier"],@"qualification_id",(rtPath!=nil?rtPath:@""),@"path",@"RUNTIME_CANDIDATE_RECORD",@"stage",nil],
                    @"Static qualification committed but runtime-candidate projection durability is uncertain; existing UTEST must not consume it until reconciled.");
            return PCRCOk(@"binary_lab_qualify_reconstructed_candidate",
                [NSDictionary dictionaryWithObjectsAndKeys:resumeQual,@"qualification",retainedRuntime,@"runtimeCandidate",
                    @"Build/static qualification is not runtime validation. Existing Intervention Plan / UTEST authority remains mandatory.",@"authorityRule",nil]);
        }
    }

    NSString *kind=[[outputKind description] uppercaseString];
    if(![kind isEqualToString:@"EXECUTABLE"] && ![kind isEqualToString:@"DYNAMIC_LIBRARY"] && ![kind isEqualToString:@"MACHO_BUNDLE"])
        return PCRCModelRefusal(@"RECONSTRUCTION_BUILD_PROFILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"output_kind must be EXECUTABLE, DYNAMIC_LIBRARY or MACHO_BUNDLE.");

    NSArray *fw=PCRCNormalisedStringArray(frameworks,YES);
    NSArray *libs=PCRCNormalisedStringArray(libraries,YES);
    if(fw==nil || libs==nil)
        return PCRCModelRefusal(@"RECONSTRUCTION_BUILD_PROFILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"frameworks and libraries must be arrays of non-empty names.");
    BOOL validTargetPair=([sdkPath isEqualToString:@"/Developer/SDKs/MacOSX10.5.sdk"] && [minimumOSVersion isEqualToString:@"10.5"]) ||
        ([sdkPath isEqualToString:@"/Developer/SDKs/MacOSX10.6.sdk"] && ([minimumOSVersion isEqualToString:@"10.5"] || [minimumOSVersion isEqualToString:@"10.6"]));
    if(!validTargetPair)
        return PCRCModelRefusal(@"RECONSTRUCTION_BUILD_PROFILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"sdk_path/minimum_os_version is not one of the explicit V1 target pairs: 10.5 SDK -> 10.5, or 10.6 SDK -> 10.5/10.6. A deployment target newer than its SDK is rejected by design.");

    NSEnumerator *fe=[fw objectEnumerator]; NSString *f=nil;
    while((f=[fe nextObject])!=nil)
        if([f rangeOfCharacterFromSet:[[NSCharacterSet alphanumericCharacterSet] invertedSet]].location!=NSNotFound)
            return PCRCModelRefusal(@"RECONSTRUCTION_BUILD_PROFILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Framework names must be simple alphanumeric identifiers.");
    NSEnumerator *le=[libs objectEnumerator]; NSString *l=nil;
    while((l=[le nextObject])!=nil)
        if([l rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+.-"] invertedSet]].location!=NSNotFound)
            return PCRCModelRefusal(@"RECONSTRUCTION_BUILD_PROFILE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Library names contain unsupported characters.");

    NSDictionary *targetContract=[self recordNamed:[plan objectForKey:@"targetContractIdentifier"] inDirectory:@"TargetContracts"];
    if(targetContract==nil || ![[targetContract objectForKey:@"recordFingerprint"] isEqualToString:[plan objectForKey:@"targetContractFingerprint"]])
        return PCRCHostFault(@"RECONSTRUCTION_TARGET_CONTRACT_STALE", @"RECONSTRUCTION_RECORD_IMMUTABLE", PCRCStage(@"qualifyCandidateIdentifier"), @"The exact Target Contract required by this specification is missing or stale.");
    fe=[fw objectEnumerator];
    while((f=[fe nextObject])!=nil)
        if(!PCRCSpecAuthorizesBuildProviderToken(spec,targetContract,f))
            return PCRCModelRefusal(@"RECONSTRUCTION_UNDECLARED_BUILD_PROVIDER", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Framework %@ was requested by the build profile but is not an evidence-bound required_target_provider in the exact Transformation Specification/Target Contract.",f]);
    le=[libs objectEnumerator];
    while((l=[le nextObject])!=nil)
        if(!PCRCSpecAuthorizesBuildProviderToken(spec,targetContract,l))
            return PCRCModelRefusal(@"RECONSTRUCTION_UNDECLARED_BUILD_PROVIDER", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"Library %@ was requested by the build profile but is not an evidence-bound required_target_provider in the exact Transformation Specification/Target Contract.",l]);

    BOOL sdkDir=NO;
    if(![[NSFileManager defaultManager] fileExistsAtPath:sdkPath isDirectory:&sdkDir] || !sdkDir)
        return PCRCEnvironmentRefusal(@"COMPILER_INCOMPATIBILITY", PC_DISP_SCIENTIFIC, @"Requested target SDK is not installed on this host.", nil);
    NSString *gcc=@"/Developer/usr/bin/gcc-4.0";
    if(![[NSFileManager defaultManager] isExecutableFileAtPath:gcc])
        return PCRCEnvironmentRefusal(@"COMPILER_INCOMPATIBILITY", PC_DISP_SCIENTIFIC, @"Leopard gcc-4.0 is unavailable.", nil);
    NSString *gccSHA256=PCRCSHA256File(gcc);
    if(!PCRCNonEmptyString(gccSHA256))
        return PCRCEnvironmentRefusal(@"COMPILER_INCOMPATIBILITY", PC_DISP_SCIENTIFIC, @"Leopard gcc-4.0 exists but its exact compiler binary identity could not be SHA-256 bound.", nil);

    NSMutableArray *sourcePaths=[NSMutableArray array];
    NSEnumerator *cov=[[candidate objectForKey:@"sourceCoverage"] objectEnumerator]; NSDictionary *cv=nil;
    while((cv=[cov nextObject])!=nil) {
        NSString *rel=[cv objectForKey:@"path"];
        NSString *ext=[[rel pathExtension] lowercaseString];
        if([ext isEqualToString:@"c"] || [ext isEqualToString:@"m"]) [sourcePaths addObject:rel];
    }
    if([sourcePaths count]==0U) return PCRCModelRefusal(@"SOURCE_DEFECT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"No compilable .c/.m source unit exists.");
    [sourcePaths sortUsingSelector:@selector(compare:)];

    NSMutableDictionary *profile=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        gcc,@"compiler",gccSHA256,@"compilerSHA256",@"ppc",@"architecture",sdkPath,@"sdkPath",minimumOSVersion,@"minimumOSVersion",
        PCRCSourceProfile,@"languageProfile",PCRCLinkMapProfile,@"linkMapProfile",kind,@"outputKind",fw,@"frameworks",libs,@"libraries",nil];
    NSString *profileFP=PCRCFingerprint(profile);
    [profile setObject:profileFP forKey:@"fingerprint"];

    /* BUILD_VERIFIED is independent of later static-evidence additions.  This is
     * what permits a behavioural candidate to be built first, measured with the
     * calibrated PPC semantic tool, then returned here without rebuilding or
     * changing the candidate identity. */
    NSDictionary *retBuild=nil;
    NSString *builds=[self directory:@"Builds" create:YES];
    NSArray *buildEntries=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:builds error:NULL];
    NSDate *newestDate=nil;
    NSEnumerator *bee=[buildEntries objectEnumerator]; NSString *entry=nil;
    if(buildEntries==nil) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"BUILD_RECORD_INVENTORY"),writtenRecords);
    while((entry=[bee nextObject])!=nil) {
        NSDictionary *probe;
        if(![[entry pathExtension] isEqualToString:@"plist"] || ![[entry stringByDeletingPathExtension] hasPrefix:@"RBUILD-"]) continue;
        probe=PCRCReadRecord([builds stringByAppendingPathComponent:entry]);
        if(probe==nil || ![[probe objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_BUILD_RECORD_V1"] ||
           ![[probe objectForKey:@"buildIdentifier"] isEqual:[entry stringByDeletingPathExtension]] || !PCRCRecordStateIsAllowed(@"RECONSTRUCTION_BUILD_RECORD_V1",probe))
            return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"BUILD_RECORD_READ"),writtenRecords);
        if(![[probe objectForKey:@"state"] isEqualToString:@"BUILD_VERIFIED"] || !PCRCBuildHasCleanPhases(probe) ||
           ![[probe objectForKey:@"candidateIdentifier"] isEqualToString:candidateIdentifier] ||
           ![[probe objectForKey:@"buildProfileFingerprint"] isEqualToString:profileFP] ||
           ![[[probe objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"] isEqualToString:[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]]) continue;
        BOOL bindingOK=[self binding:[probe objectForKey:@"dependencyBinding"] equalsCurrentForStage:@"BUILD_VERIFIED" context:context plan:plan specification:spec candidate:candidate build:probe staticEvidence:nil failure:NULL authorityFailure:&evidenceFailure];
        if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
        if(!bindingOK) continue;
        NSString *probeProduct=[probe objectForKey:@"outputExecutablePath"];
        NSString *probeHash=PCRCSHA256File(probeProduct);
        NSString *probeRoot=[probeProduct stringByDeletingLastPathComponent];
        NSDictionary *probeTree=[ledger treeManifestIdentityForDirectoryAtPath:probeRoot error:NULL];
        if(!PCRCNonEmptyString(probeHash) || probeTree==nil) {
            int productState=(!PCRCNonEmptyString(probeHash) ? PCRCPathAvailability(probeProduct) : 1);
            int treeState=(probeTree==nil ? PCRCPathAvailability(probeRoot) : 1);
            if(productState!=0 && !PCRCNonEmptyString(probeHash))
                return PCRCWithDeclaredRecords(PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_BUILD_OUTPUT_READABLE",PCRCStage(@"REUSABLE_BUILD_OUTPUT"),@"The retained build product could not be read and verified."),writtenRecords);
            if(treeState!=0 && probeTree==nil)
                return PCRCWithDeclaredRecords(PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_BUILD_OUTPUT_READABLE",PCRCStage(@"REUSABLE_BUILD_OUTPUT"),@"The retained build output tree could not be read and verified."),writtenRecords);
            continue;
        }
        if(![probeHash isEqualToString:[probe objectForKey:@"outputExecutableSHA256"]] ||
           ![[probeTree objectForKey:@"sha256"] isEqualToString:[[probe objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]]) continue;
        NSDate *created=[probe objectForKey:@"createdAt"];
        if(retBuild==nil || ([created isKindOfClass:[NSDate class]] && (newestDate==nil || [created compare:newestDate]==NSOrderedDescending))) {
            retBuild=probe;
            newestDate=created;
        }
    }

    if(retBuild==nil) {
        NSString *buildID=PCIdentityMintAtRoot(@"RBUILD",[_binaryLabManager reconstructionRetainedRootCreateIfMissing:YES]); if(buildID==nil) return PCRCHostFault(@"IDENTITY_RESERVATION_FAILED", @"RECONSTRUCTION_IDENTITY_RESERVED", PCRCStage(@"qualifyCandidateIdentifier"), @"A RBUILD identity could not be durably reserved.");
        NSString *buildRoot=PCRCOwnedDirectoryChild(builds,buildID,YES);
        if(buildRoot==nil) return PCRCHostFault(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"BUILD_DIR"), @"Could not create isolated reconstruction build directory.");
        NSString *outputDir=PCRCOwnedDirectoryChild(buildRoot,@"Output",YES);
        if(outputDir==nil) return PCRCHostFault(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"OUTPUT_DIR"), @"Could not create isolated output directory.");

        /* language-conformance fence: use the real target compiler and SDK
         * in a separate syntax-only phase before any link/build attempt. */
        NSMutableArray *syntaxArgs=[NSMutableArray arrayWithObjects:gcc,@"-arch",@"ppc",@"-fmessage-length=0",@"-pipe",@"-std=c99",@"-fsyntax-only",@"-isysroot",sdkPath,[NSString stringWithFormat:@"-mmacosx-version-min=%@",minimumOSVersion],@"-I",sourceRoot,nil];
        NSEnumerator *spe=[sourcePaths objectEnumerator]; NSString *rel=nil;
        while((rel=[spe nextObject])!=nil) [syntaxArgs addObject:[sourceRoot stringByAppendingPathComponent:rel]];
        NSString *syntaxStdoutPath=[buildRoot stringByAppendingPathComponent:@"syntax.stdout.txt"];
        NSString *syntaxStderrPath=[buildRoot stringByAppendingPathComponent:@"syntax.stderr.txt"];
        /* Reuse the single bounded process-launch helper so allocation failure
         * is represented as launched=NO instead of dereferencing a NULL argv
         * under 32-bit memory pressure. */
        PCBinaryLabProcessResult syntaxResult=PCRCRunArguments(gcc,syntaxArgs,sourceRoot,syntaxStdoutPath,syntaxStderrPath);
        if(syntaxResult.limitSetupFailed || strcmp(PCBinaryLabProcessEffectiveStatusName(&syntaxResult),"COMPLETED_CLEAN")!=0) {
            NSString *failureType=(!syntaxResult.launched || syntaxResult.execFailed || syntaxResult.limitSetupFailed ? @"COMPILER_INCOMPATIBILITY" : (syntaxResult.waitFailed ? @"RECONSTRUCTION_BUILD_PROCESS_LOST" : (PCBinaryLabProcessOutputComplete(&syntaxResult) ? @"SOURCE_DEFECT" : PCRCIncompleteProcessCode(&syntaxResult))));
            NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                @"RECONSTRUCTION_BUILD_RECORD_V1",@"recordType",buildID,@"buildIdentifier",candidateIdentifier,@"candidateIdentifier",
                @"BUILD_FAILED",@"state",@"SYNTAX_ONLY",@"failureStage",failureType,@"failureType",profile,@"buildProfile",profileFP,@"buildProfileFingerprint",
                syntaxArgs,@"syntaxCompilerArguments",syntaxStdoutPath,@"syntaxStdoutPath",syntaxStderrPath,@"syntaxStderrPath",
                [NSNumber numberWithInt:syntaxResult.exitStatus],@"syntaxExitStatus",[NSNumber numberWithBool:syntaxResult.timedOut],@"syntaxTimedOut",
                [candidate objectForKey:@"sourceTreeIdentity"],@"sourceTreeIdentity",[NSDate date],@"createdAt",nil];
            /* G5C16 A.3 / F37-05: the BUILD_FAILED record is written first and its result is checked; the refusal then
             * declares it (DECLARED, [buildID]).  B-8: a lost wait status is the host's (tested before the type). */
            [failure setObject:PCRCProcessFacts(&syntaxResult) forKey:@"processFacts"];
            NSMutableArray *buildFootprint=[NSMutableArray array];   /* RC584 WO-03: exact paths of this record's publication, named by the refusals below */
            if(![self writeRecord:failure identifier:buildID directory:@"Builds" footprint:buildFootprint])
                return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", @"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"SYNTAX_ONLY",@"stage",failureType,@"failure_type",PCRCProcessFacts(&syntaxResult),@"process_facts",nil], @"The BUILD_FAILED record was not confirmed durable; publication may have occurred and must be reconciled before relying on it.");
            NSString *syntaxMessage=@"Real Leopard gcc-4.0 syntax-only qualification failed before linking. This child-candidate failure does not falsify the parent reference architecture.";
            if(syntaxResult.launched && !syntaxResult.limitSetupFailed && syntaxResult.waitFailed)
                return PCRCHostFaultDeclared(@"RECONSTRUCTION_BUILD_PROCESS_LOST", @"RECONSTRUCTION_BUILD_PROCESS_LOST", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"SYNTAX_ONLY",@"stage",nil], PCRCRecordWithFootprint(buildID,buildFootprint), @"The compiler process status was lost by the host; the build outcome is unknown.");
            if(!syntaxResult.launched || syntaxResult.execFailed || syntaxResult.limitSetupFailed)
                return PCRCDeclaredRefusal(@"COMPILER_INCOMPATIBILITY", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), syntaxMessage);
            if(!PCBinaryLabProcessOutputComplete(&syntaxResult))
                return PCRCDeclaredRefusal(failureType, PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), @"The syntax process did not complete with fully captured, settled output; the retained process facts describe the outcome.");
            return PCRCDeclaredRefusal(@"SOURCE_DEFECT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), syntaxMessage);
        }

        /* repair: compile every model-authored transformation unit to a
         * distinct, deterministic object.  The final linker map then gives the
         * host a mechanical source-object -> output-atom relationship rather
         * than trusting model-supplied source labels. */
        NSString *objectsDir=PCRCOwnedDirectoryChild(buildRoot,@"Objects",YES);
        if(objectsDir==nil) return PCRCHostFault(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"OBJECTS_DIR"), @"Could not create isolated object directory for transformation-unit binding.");
        NSMutableArray *objectRecords=[NSMutableArray array];
        spe=[sourcePaths objectEnumerator];
        while((rel=[spe nextObject])!=nil) {
            int dependencyAvailability=0;
            NSDictionary *dependencyManifest=nil;
            NSString *tid=PCRCTransformationIdentifierForSourcePath(candidate,rel); NSString *objectLeaf=PCRCObjectLeafNameForSourcePath(rel);
            if(!PCRCNonEmptyString(tid) || !PCRCNonEmptyString(objectLeaf)) return PCRCModelRefusal(@"RECONSTRUCTION_SOURCE_COVERAGE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Frozen source no longer has a unique transformation-unit binding.");
            NSString *objectPath=[objectsDir stringByAppendingPathComponent:objectLeaf];
            NSString *sourcePath=[sourceRoot stringByAppendingPathComponent:rel];
            NSString *dependencyPath=[objectsDir stringByAppendingPathComponent:[objectLeaf stringByAppendingString:@".d"]];
            NSMutableArray *compileArgs=[NSMutableArray arrayWithObjects:gcc,@"-arch",@"ppc",@"-fmessage-length=0",@"-pipe",@"-std=c99",@"-isysroot",sdkPath,[NSString stringWithFormat:@"-mmacosx-version-min=%@",minimumOSVersion],@"-I",sourceRoot,@"-MD",@"-MF",dependencyPath,@"-MT",objectLeaf,@"-c",sourcePath,@"-o",objectPath,nil];
            NSString *compileStdout=[objectsDir stringByAppendingPathComponent:[objectLeaf stringByAppendingString:@".stdout.txt"]];
            NSString *compileStderr=[objectsDir stringByAppendingPathComponent:[objectLeaf stringByAppendingString:@".stderr.txt"]];
            PCBinaryLabProcessResult cr=PCRCRunArguments(gcc,compileArgs,sourceRoot,compileStdout,compileStderr);
            if(cr.limitSetupFailed || strcmp(PCBinaryLabProcessEffectiveStatusName(&cr),"COMPLETED_CLEAN")!=0) {
                NSString *type=(!cr.launched || cr.execFailed || cr.limitSetupFailed ? @"COMPILER_INCOMPATIBILITY" : (cr.waitFailed ? @"RECONSTRUCTION_BUILD_PROCESS_LOST" : (PCBinaryLabProcessOutputComplete(&cr) ? @"SOURCE_DEFECT" : PCRCIncompleteProcessCode(&cr))));
                NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                    @"RECONSTRUCTION_BUILD_RECORD_V1",@"recordType",buildID,@"buildIdentifier",candidateIdentifier,@"candidateIdentifier",@"BUILD_FAILED",@"state",@"OBJECT_COMPILE",@"failureStage",type,@"failureType",profile,@"buildProfile",profileFP,@"buildProfileFingerprint",
                    syntaxArgs,@"syntaxCompilerArguments",objectRecords,@"completedObjectCompileRecords",compileArgs,@"compilerArguments",compileStdout,@"stdoutPath",compileStderr,@"stderrPath",[NSNumber numberWithInt:cr.exitStatus],@"exitStatus",[NSNumber numberWithBool:cr.timedOut],@"timedOut",[candidate objectForKey:@"sourceTreeIdentity"],@"sourceTreeIdentity",[NSDate date],@"createdAt",nil];
                [failure setObject:PCRCProcessFacts(&cr) forKey:@"processFacts"];
                NSMutableArray *buildFootprint=[NSMutableArray array];   /* RC584 WO-03: exact paths of this record's publication, named by the refusals below */
                if(![self writeRecord:failure identifier:buildID directory:@"Builds" footprint:buildFootprint])   /* G5C16 A.3 / F37-05 */
                    return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", @"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"OBJECT_COMPILE",@"stage",type,@"failure_type",PCRCProcessFacts(&cr),@"process_facts",nil], @"The BUILD_FAILED record was not confirmed durable; publication may have occurred and must be reconciled before relying on it.");
                NSString *compileMessage=@"A transformation-unit object compile failed. This child-candidate failure does not falsify the parent reference architecture.";
                if(cr.launched && !cr.limitSetupFailed && cr.waitFailed)
                    return PCRCHostFaultDeclared(@"RECONSTRUCTION_BUILD_PROCESS_LOST", @"RECONSTRUCTION_BUILD_PROCESS_LOST", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"OBJECT_COMPILE",@"stage",nil], PCRCRecordWithFootprint(buildID,buildFootprint), @"The compiler process status was lost by the host; the build outcome is unknown.");
                if(!cr.launched || cr.execFailed || cr.limitSetupFailed)
                    return PCRCDeclaredRefusal(@"COMPILER_INCOMPATIBILITY", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), compileMessage);
                if(!PCBinaryLabProcessOutputComplete(&cr))
                    return PCRCDeclaredRefusal(type, PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), @"The object compile process did not complete with fully captured, settled output; the retained process facts describe the outcome.");
                return PCRCDeclaredRefusal(@"SOURCE_DEFECT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, PCRCRecordWithFootprint(buildID,buildFootprint), compileMessage);
            }
            NSString *objectHash=PCRCSHA256File(objectPath);
            if(!PCRCNonEmptyString(objectHash)) return PCRCHostFault(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"OBJECT_HASH"), @"A generated transformation-unit object could not be SHA-256 bound.");
            dependencyManifest=PCRCValidateDependencyManifest(dependencyPath,sourcePath,sdkPath,&dependencyAvailability);
            if(dependencyAvailability<0 || dependencyManifest==nil) {
                NSDictionary *refusal=(dependencyAvailability<0 ? PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_DEPENDENCY_READABLE",PCRCStage(@"OBJECT_DEPENDENCY_READ"),@"The compiler-produced dependency manifest could not be read or parsed.") :
                    PCRCModelRefusal(@"RECONSTRUCTION_UNDECLARED_SOURCE_DEPENDENCY", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A transformation unit depends on material outside its own frozen source, the exact target SDK, or the compiler-owned GCC intrinsic-header tree. BUILD_VERIFIED authority is withheld."));
                NSMutableArray *known=[NSMutableArray arrayWithArray:writtenRecords];
                PCRCAddExact(known,buildID); PCRCAddExact(known,buildRoot);
                return PCRefusalAddingKnownEffects(refusal,known,YES);
            }
            [objectRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                rel,@"sourcePath",tid,@"transformationIdentifier",objectPath,@"objectPath",objectHash,@"objectSHA256",
                dependencyPath,@"dependencyPath",dependencyManifest,@"dependencyManifest",
                compileArgs,@"compilerArguments",compileStdout,@"stdoutPath",compileStderr,@"stderrPath",PCRCProcessFacts(&cr),@"processFacts",nil]];
        }

        NSString *linkMapPath=[buildRoot stringByAppendingPathComponent:@"candidate.linkmap.txt"];
        NSMutableArray *args=[NSMutableArray arrayWithObjects:gcc,@"-arch",@"ppc",@"-fmessage-length=0",@"-pipe",@"-isysroot",sdkPath,[NSString stringWithFormat:@"-mmacosx-version-min=%@",minimumOSVersion],@"-Xlinker",@"-map",@"-Xlinker",linkMapPath,nil];
        if([kind isEqualToString:@"DYNAMIC_LIBRARY"]) [args addObject:@"-dynamiclib"];
        else if([kind isEqualToString:@"MACHO_BUNDLE"]) [args addObject:@"-bundle"];
        NSEnumerator *ore=[objectRecords objectEnumerator]; NSDictionary *objectRecord=nil;
        while((objectRecord=[ore nextObject])!=nil) [args addObject:[objectRecord objectForKey:@"objectPath"]];
        fe=[fw objectEnumerator]; while((f=[fe nextObject])!=nil) { [args addObject:@"-framework"]; [args addObject:f]; }
        le=[libs objectEnumerator]; while((l=[le nextObject])!=nil) [args addObject:[NSString stringWithFormat:@"-l%@",l]];

        NSString *product=[outputDir stringByAppendingPathComponent:[candidate objectForKey:@"candidateName"]];
        [args addObject:@"-o"]; [args addObject:product];
        NSString *stdoutPath=[buildRoot stringByAppendingPathComponent:@"build.stdout.txt"];
        NSString *stderrPath=[buildRoot stringByAppendingPathComponent:@"build.stderr.txt"];
        PCBinaryLabProcessResult pr=PCRCRunArguments(gcc,args,buildRoot,stdoutPath,stderrPath);

        NSData *stderrData=PCRCReadBoundRegularFile(stderrPath,8ULL*1024ULL*1024ULL);
        NSString *stderrText=(stderrData!=nil ? [[[NSString alloc] initWithData:stderrData encoding:NSUTF8StringEncoding] autorelease] : nil);
        if(stderrText==nil) stderrText=@"";
        if(pr.limitSetupFailed || strcmp(PCBinaryLabProcessEffectiveStatusName(&pr),"COMPLETED_CLEAN")!=0) {
            NSString *type=@"MODEL_IMPLEMENTATION_ERROR";
            /* G5C16 B-8: launcher flags are tested before the stderr text heuristics. */
            if(!pr.launched || pr.execFailed || pr.limitSetupFailed) type=@"COMPILER_INCOMPATIBILITY";
            else if(pr.waitFailed) type=@"RECONSTRUCTION_BUILD_PROCESS_LOST";
            else if(!PCBinaryLabProcessOutputComplete(&pr)) type=PCRCIncompleteProcessCode(&pr);
            else if([stderrText rangeOfString:@"syntax error" options:NSCaseInsensitiveSearch].location!=NSNotFound || [stderrText rangeOfString:@"error:" options:NSCaseInsensitiveSearch].location!=NSNotFound) type=@"SOURCE_DEFECT";
            else if([stderrText rangeOfString:@"undefined" options:NSCaseInsensitiveSearch].location!=NSNotFound || [stderrText rangeOfString:@"library not found" options:NSCaseInsensitiveSearch].location!=NSNotFound) type=@"MISSING_PROVIDER";
            NSMutableDictionary *failure=[NSMutableDictionary dictionaryWithObjectsAndKeys:
                @"RECONSTRUCTION_BUILD_RECORD_V1",@"recordType",buildID,@"buildIdentifier",candidateIdentifier,@"candidateIdentifier",
                @"BUILD_FAILED",@"state",@"LINK_BUILD",@"failureStage",type,@"failureType",profile,@"buildProfile",profileFP,@"buildProfileFingerprint",
                syntaxArgs,@"syntaxCompilerArguments",syntaxStdoutPath,@"syntaxStdoutPath",syntaxStderrPath,@"syntaxStderrPath",objectRecords,@"objectCompileRecords",
                [NSNumber numberWithInt:syntaxResult.exitStatus],@"syntaxExitStatus",args,@"compilerArguments",[NSNumber numberWithInt:pr.exitStatus],@"exitStatus",
                [NSNumber numberWithBool:pr.timedOut],@"timedOut",stdoutPath,@"stdoutPath",stderrPath,@"stderrPath",
                [candidate objectForKey:@"sourceTreeIdentity"],@"sourceTreeIdentity",[NSDate date],@"createdAt",nil];
            [failure setObject:PCRCProcessFacts(&pr) forKey:@"processFacts"];
            NSMutableArray *buildFootprint=[NSMutableArray array];   /* RC584 WO-03: exact paths of this record's publication, named by the refusals below */
            if(![self writeRecord:failure identifier:buildID directory:@"Builds" footprint:buildFootprint])   /* G5C16 A.3 / F37-05 */
                return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", @"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"LINK_BUILD",@"stage",type,@"failure_type",PCRCProcessFacts(&pr),@"process_facts",nil], @"The BUILD_FAILED record was not confirmed durable; publication may have occurred and must be reconciled before relying on it.");
            {
                NSArray *buildRecords=PCRCRecordWithFootprint(buildID,buildFootprint);
                NSString *linkMessage=@"Offline reconstruction link failed. This child-candidate failure does not falsify the parent reference architecture.";
                if([type isEqualToString:@"RECONSTRUCTION_BUILD_PROCESS_LOST"])
                    return PCRCHostFaultDeclared(@"RECONSTRUCTION_BUILD_PROCESS_LOST", @"RECONSTRUCTION_BUILD_PROCESS_LOST", [NSDictionary dictionaryWithObjectsAndKeys:buildID,@"build_id",@"LINK_BUILD",@"stage",nil], buildRecords, @"The linker process status was lost by the host; the build outcome is unknown.");
                if(!PCBinaryLabProcessOutputComplete(&pr) && pr.launched && !pr.limitSetupFailed)
                    return PCRCDeclaredRefusal(type, PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, buildRecords, @"The link process did not complete with fully captured, settled output; the retained process facts describe the outcome.");
                if([type isEqualToString:@"COMPILER_INCOMPATIBILITY"])
                    return PCRCDeclaredRefusal(@"COMPILER_INCOMPATIBILITY", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, buildRecords, linkMessage);
                if([type isEqualToString:@"SOURCE_DEFECT"])
                    return PCRCDeclaredRefusal(@"SOURCE_DEFECT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, buildRecords, linkMessage);
                if([type isEqualToString:@"MISSING_PROVIDER"])
                    return PCRCDeclaredRefusal(@"MISSING_PROVIDER", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, buildRecords, linkMessage);
                return PCRCDeclaredRefusal(@"MODEL_IMPLEMENTATION_ERROR", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, buildRecords, linkMessage);
            }
        }
        NSDictionary *linkMap=PCRCParseGeneratedLinkMap(linkMapPath,objectRecords);
        if(linkMap==nil || ![[linkMap objectForKey:@"complete"] boolValue])
            return PCRCWithUnknownMutation(PCRCEnvironmentRefusal(@"STATIC_QUALIFICATION_LINK_MAP_INCOMPLETE", PC_DISP_SCIENTIFIC, @"The target linker did not produce a complete generated-object symbol map. BUILD_VERIFIED authority is withheld rather than trusting model source labels.", nil));

        BOOL productDir=NO;
        if(![[NSFileManager defaultManager] fileExistsAtPath:product isDirectory:&productDir] || productDir)
            return PCRCWithUnknownMutation(PCRCEnvironmentRefusal(@"BUILD_FAILED", PC_DISP_SCIENTIFIC, @"Compiler reported success but declared output artifact is absent.", nil));
        NSString *productHash=PCRCSHA256File(product);
        if(!PCRCNonEmptyString(productHash)) return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"PRODUCT_HASH"), @"Built output could not be independently hashed.");
        NSDictionary *outTree=[ledger treeManifestIdentityForDirectoryAtPath:outputDir error:NULL];
        if(outTree==nil) return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_HOST_IO_FAILED", @"BUILD_WORKSPACE_IO", PCRCStage(@"OUTPUT_TREE"), @"Final output artifact tree could not be bound by TREE_MANIFEST_V1.");
        NSArray *outputEntries=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:outputDir error:NULL];
        if([outputEntries count]!=1U || ![[outputEntries objectAtIndex:0U] isEqualToString:[candidate objectForKey:@"candidateName"]])
            return PCRCWithUnknownMutation(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Undeclared extra output artifact detected."));

        NSMutableDictionary *build=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            @"RECONSTRUCTION_BUILD_RECORD_V1",@"recordType",buildID,@"buildIdentifier",candidateIdentifier,@"candidateIdentifier",
            @"BUILD_VERIFIED",@"state",profile,@"buildProfile",profileFP,@"buildProfileFingerprint",
            syntaxArgs,@"syntaxCompilerArguments",syntaxStdoutPath,@"syntaxStdoutPath",syntaxStderrPath,@"syntaxStderrPath",
            [NSNumber numberWithInt:syntaxResult.exitStatus],@"syntaxExitStatus",objectRecords,@"objectCompileRecords",args,@"compilerArguments",stdoutPath,@"stdoutPath",stderrPath,@"stderrPath",
            linkMapPath,@"linkMapPath",[linkMap objectForKey:@"sha256"],@"linkMapSHA256",[linkMap objectForKey:@"objectBindings"],@"linkMapObjectBindings",[linkMap objectForKey:@"generatedSymbols"],@"linkMapGeneratedSymbols",[linkMap objectForKey:@"profile"],@"linkMapProfile",
            [NSNumber numberWithInt:pr.exitStatus],@"exitStatus",product,@"outputExecutablePath",productHash,@"outputExecutableSHA256",outTree,@"outputArtifactIdentity",
            [candidate objectForKey:@"sourceTreeIdentity"],@"sourceTreeIdentity",[NSDate date],@"createdAt",nil];
        [build setObject:PCRCProcessFacts(&syntaxResult) forKey:@"syntaxProcessFacts"];
        [build setObject:PCRCProcessFacts(&pr) forKey:@"linkProcessFacts"];
        PCRCBindingFailure buildBindingFailure=PCRCBindingFailureNone;
        NSDictionary *bb=[self dependencyBindingForStage:@"BUILD_VERIFIED" context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:nil failure:&buildBindingFailure authorityFailure:&evidenceFailure];
        if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
        if(bb==nil) return [self bindingRefusalForFailure:buildBindingFailure stage:@"BUILD_VERIFIED" modelRefusal:PCRCWithUnknownMutation(PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_BINDING_FAILED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"Build dependency binding could not be established."))];
        [build setObject:bb forKey:@"dependencyBinding"];
        if(![self writeRecord:build identifier:buildID directory:@"Builds" footprint:writtenRecords])
            return PCRCHostFaultUnknown(@"RECONSTRUCTION_BUILD_RECORD_COMMIT_FAILED", @"RECONSTRUCTION_BUILD_RECORD_DURABLE", PCRCStage(@"qualifyCandidateIdentifier"), @"Build succeeded but BUILD_VERIFIED record durability is uncertain; publication must be reconciled before authority is granted.");
        [writtenRecords addObject:buildID];   /* A.3: BUILD_VERIFIED committed by this call */
        retBuild=[self recordNamed:buildID inDirectory:@"Builds"];
    }

    NSString *buildID=[retBuild objectForKey:@"buildIdentifier"];
    NSString *product=[retBuild objectForKey:@"outputExecutablePath"];
    NSString *productHash=[retBuild objectForKey:@"outputExecutableSHA256"];
    NSString *outputDir=[product stringByDeletingLastPathComponent];
    NSDictionary *outTree=[retBuild objectForKey:@"outputArtifactIdentity"];

    /* Independently re-check the exact BUILD_VERIFIED artifact before any
     * scientific analysis. */
    NSString *currentProductHash=PCRCSHA256File(product);
    NSString *currentOutputTreeError=nil;
    /* amend-contract §8.2 row 60 (§8.1: no genuine trigger reaches this re-check): Debug only, 0 in Release */
    if (PC_FAULT_FAILS("G5C16.HOST.RECONSTRUCTION_BUILD_RECHECK"))
        currentProductHash=@"0000000000000000000000000000000000000000000000000000000000000001";
    NSDictionary *currentOutputTree=[ledger treeManifestIdentityForDirectoryAtPath:outputDir error:&currentOutputTreeError];
    /* G5C16 rule RIMT: an unhashable host-owned Builds tree is O-16's host code; a different identity is the host
     * record's immutability broken (master §10). */
    if(!PCRCNonEmptyString(currentProductHash) || currentOutputTree==nil)
        return PCRCWithDeclaredRecords(PCRCHostFault(@"RECONSTRUCTION_SOURCE_TREE_IDENTITY_FAILED", @"RECONSTRUCTION_SOURCE_TREE_IDENTITY_COMPUTABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:(currentOutputTreeError!=nil?currentOutputTreeError:@""),@"tree_error",(outputDir!=nil?outputDir:@""),@"path",
                (PCRCNonEmptyString(currentProductHash)?@"BUILD_OUTPUT_TREE":@"BUILD_PRODUCT_HASH"),@"stage",nil],
            @"The retained BUILD_VERIFIED output identity could not be recomputed."), writtenRecords);
    if(![currentProductHash isEqualToString:productHash] || ![[currentOutputTree objectForKey:@"sha256"] isEqualToString:[outTree objectForKey:@"sha256"]])
        return PCRCWithDeclaredRecords(PCRCHostFault(@"RECONSTRUCTION_BUILD_STALE", @"RECONSTRUCTION_RECORD_IMMUTABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:@"BUILD_OUTPUT",@"record_kind",(buildID!=nil?buildID:@""),@"record_id",
                (productHash!=nil?productHash:@""),@"expected_fp",currentProductHash,@"actual_fp",nil],
            @"The retained BUILD_VERIFIED output changed before static qualification."), writtenRecords);

    NSData *prefix=PCRCReadRegularFilePrefix(product,4096ULL);   /* RC584 WO-18 (I-18.1): a header read, independent of the image's size */
    if(prefix==nil) return PCRCWithDeclaredRecords(PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_BUILD_OUTPUT_READABLE",PCRCStage(@"OUTPUT_PREFIX"),@"The output image header could not be read."),writtenRecords);
    if([prefix length]<16U) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Output is not a readable Mach-O image."), writtenRecords);
    const unsigned char *b=(const unsigned char *)[prefix bytes];
    BOOL big=(b[0]==0xfe && b[1]==0xed && b[2]==0xfa && b[3]==0xce);
    BOOL little=(b[0]==0xce && b[1]==0xfa && b[2]==0xed && b[3]==0xfe);
    if(!big && !little) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Output is not a thin 32-bit Mach-O; V1 refuses ambiguous/fat slice selection."), writtenRecords);
    unsigned int cputype=(big ? ((unsigned int)b[4]<<24)|((unsigned int)b[5]<<16)|((unsigned int)b[6]<<8)|(unsigned int)b[7]
                              : ((unsigned int)b[7]<<24)|((unsigned int)b[6]<<16)|((unsigned int)b[5]<<8)|(unsigned int)b[4]);
    if(cputype!=18U) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Output Mach-O is not CPU_TYPE_POWERPC (18); host architecture leakage is rejected."), writtenRecords);
    unsigned int filetype=(big ? ((unsigned int)b[12]<<24)|((unsigned int)b[13]<<16)|((unsigned int)b[14]<<8)|(unsigned int)b[15]
                               : ((unsigned int)b[15]<<24)|((unsigned int)b[14]<<16)|((unsigned int)b[13]<<8)|(unsigned int)b[12]);
    unsigned int expectedFiletype=([kind isEqualToString:@"EXECUTABLE"] ? 2U : ([kind isEqualToString:@"DYNAMIC_LIBRARY"] ? 6U : 8U));
    if(filetype!=expectedFiletype) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Output Mach-O filetype does not match the exact declared reconstruction output_kind."), writtenRecords);

    PCBinaryLabStaticEvidenceManager *staticManager=[[[PCBinaryLabStaticEvidenceManager alloc] initWithWorkspaceRoot:_workspaceRoot] autorelease];
    NSMutableArray *candidateSpecificEvidence=[NSMutableArray array];

    NSMutableArray *semanticConfigurations=[NSMutableArray array];
    if(PCRCSpecRequiresCandidateSemanticEvidence(spec))
        PCRCCollectCandidateSemanticConfigurations(ledger,staticRefs,product,semanticConfigurations,[NSMutableSet set]);

    /* Inspect the exact candidate before semantic promotion.  This analysis is
     * used first as a structural measurement; it is committed as tool evidence
     * only after per-transformation semantic coverage is established. */
    NSDictionary *debugArguments=[NSDictionary dictionaryWithObjectsAndKeys:product,@"absolute_path",[NSNumber numberWithUnsignedLong:(64UL*1024UL*1024UL)],@"max_bytes",nil];
    NSDictionary *candidateDebug=[staticManager inspectDebugMaterialAtAbsolutePath:product maxBytes:64UL*1024UL*1024UL];
    if(![[candidateDebug objectForKey:@"ok"] boolValue])
        return PCRCWithDeclaredRecords(candidateDebug, writtenRecords);
    NSDictionary *debugPayload=[candidateDebug objectForKey:@"result"];
    NSDictionary *macho=[debugPayload objectForKey:@"machO"];
    NSArray *slices=[macho objectForKey:@"slices"];
    if(![slices isKindOfClass:[NSArray class]] || [slices count]!=1U ||
       ![[[slices objectAtIndex:0U] objectForKey:@"architecture"] isEqualToString:@"ppc"] ||
       ![[macho objectForKey:@"complete"] boolValue])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Existing Binary Lab Mach-O analysis did not establish one complete unambiguous PPC slice."), writtenRecords);
    if(PCRCSpecRequiresCandidateSemanticEvidence(spec)) {
        NSArray *generatedCodeRanges=PCRCGeneratedCodeRanges(candidateDebug,retBuild);
        NSArray *requiredSemanticRanges=(generatedCodeRanges!=nil ? PCRCRequiredSemanticRangesForBehaviouralUnits(spec,generatedCodeRanges) : nil);
        NSArray *accepted;
        if(requiredSemanticRanges==nil || [requiredSemanticRanges count]==0U)
            return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_BEHAVIOURAL_MAPPING_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"The linker-map/Mach-O evidence could not map every behavioural/OTHER transformation unit to concrete PPC code ranges in the exact BUILD_VERIFIED output."), writtenRecords);
        accepted=PCRCSemanticConfigurationsCoveringRequiredRanges(semanticConfigurations,requiredSemanticRanges,generatedCodeRanges,product,ledger,spec,&evidenceFailure);
        if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
        if(accepted==nil) {
            return PCRCOk(@"binary_lab_qualify_reconstructed_candidate",
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"BUILD_VERIFIED_PENDING_STATIC_EVIDENCE",@"state",retBuild,@"build",
                    product,@"candidateExecutablePath",productHash,@"candidateExecutableSHA256",requiredSemanticRanges,@"requiredSemanticRanges",
                    @"Behavioural/OTHER reconstruction requires current calibrated binary_lab_compare_ppc_code_semantics evidence covering every linked PPC code atom of each exact transformation unit. Candidate ranges are derived from separately compiled unit objects + target linker map + Mach-O __TEXT/__text* placement; a comparison that overlaps code from multiple transformation units is not admitted as per-unit authority.",@"requiredEvidence",
                    @"Compile/build success and model-declared transformation labels are not behavioural evidence. Per-unit semantic coverage is mechanically bound to the final candidate bytes before STATICALLY_QUALIFIED authority.",@"authorityRule",nil]);
        }

        NSEnumerator *sce=[accepted objectEnumerator]; NSDictionary *configuration=nil;
        while((configuration=[sce nextObject])!=nil) {
            NSDictionary *arguments=[configuration objectForKey:@"arguments"];
            NSString *left=[arguments objectForKey:@"left_path"];
            NSString *right=[arguments objectForKey:@"right_path"];
            unsigned long long candidateOffset=0ULL, candidateLength=0ULL;
            NSString *assigned=nil, *referenceProof=nil, *referenceAfter=nil;
            int referenceMatch;
            /* G5C16 R6 local fix (mechanisms §2.6): the retained offsets/lengths are declared strings; they are typed at
             * read by the executor's one checked parser (PCCheckedUnsignedLongLong), never by -unsignedLongLongValue
             * (absent on NSString in 10.5).  An absent value keeps the original call's default (0); a present value
             * that does not parse is a typed refusal (the configuration came from the model's earlier arguments). */
            unsigned long long storedLeftOffset=0ULL, storedLeftLength=0ULL, storedRightOffset=0ULL, storedRightLength=0ULL;
            if(([arguments objectForKey:@"left_offset"]!=nil && !PCCheckedUnsignedLongLong([arguments objectForKey:@"left_offset"],&storedLeftOffset)) ||
               ([arguments objectForKey:@"left_length"]!=nil && !PCCheckedUnsignedLongLong([arguments objectForKey:@"left_length"],&storedLeftLength)) ||
               ([arguments objectForKey:@"right_offset"]!=nil && !PCCheckedUnsignedLongLong([arguments objectForKey:@"right_offset"],&storedRightOffset)) ||
               ([arguments objectForKey:@"right_length"]!=nil && !PCCheckedUnsignedLongLong([arguments objectForKey:@"right_length"],&storedRightLength)) ||
               storedLeftLength>(unsigned long long)UINT_MAX || storedRightLength>(unsigned long long)UINT_MAX)
                return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_BEHAVIOURAL_EVIDENCE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"A retained PPC semantic comparison configuration carries an offset or length that is not an unsigned integer; it cannot be remeasured."), writtenRecords);
            if(PCRCCandidateRangeForSemanticArguments(arguments,product,&candidateOffset,&candidateLength))
                assigned=PCRCSemanticAssignedTransformation(candidateOffset,candidateLength,generatedCodeRanges);
            referenceMatch=PCRCSemanticReferenceMatches(ledger,spec,arguments,product,assigned,&referenceProof);
            if(referenceMatch<0) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"SEMANTIC_REFERENCE_READ"),writtenRecords);
            if(referenceMatch==0) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_BEHAVIOURAL_EVIDENCE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"The comparison reference no longer matches this transformation's cited evidence."),writtenRecords);
            NSDictionary *freshSemantic=[staticManager comparePPCCodeSemanticsLeftPath:left
                leftOffset:storedLeftOffset
                leftLength:(unsigned int)storedLeftLength
                rightPath:right
                rightOffset:storedRightOffset
                rightLength:(unsigned int)storedRightLength
                cpuClass:[arguments objectForKey:@"cpu_class"]];
            referenceMatch=PCRCSemanticReferenceMatches(ledger,spec,arguments,product,assigned,&referenceAfter);
            if(referenceMatch<0) return PCRCWithDeclaredRecords(PCRCRecordUnavailable(@"SEMANTIC_REFERENCE_READ"),writtenRecords);
            if(referenceMatch==0 || ![referenceProof isEqual:referenceAfter]) return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_BEHAVIOURAL_EVIDENCE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"The comparison reference no longer matches this transformation's cited evidence."),writtenRecords);
            if(![[freshSemantic objectForKey:@"ok"] boolValue])
                return PCRCWithDeclaredRecords(freshSemantic, writtenRecords);
            NSDictionary *freshPayload=([[freshSemantic objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [freshSemantic objectForKey:@"result"] : nil);
            if(!PCRCSemanticPayloadSupportsCandidateQualification(freshPayload))
                return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_BEHAVIOURAL_EVIDENCE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Fresh calibrated PPC semantic remeasurement of a required per-transformation candidate range did not support the bounded behavioural qualification claim."), writtenRecords);
            NSDictionary *recorded=[_binaryLabManager recordAgentToolEvidence:@"binary_lab_compare_ppc_code_semantics" arguments:arguments result:freshSemantic];
            NSString *freshEvidenceIdentifier=PCRCEvidenceIdentifierFromToolRecordResult(recorded);
            if(!PCRCNonEmptyString(freshEvidenceIdentifier))
                return PCRCWithDeclaredRecords(PCRCEvidenceRetentionRefusal(recorded, @"FRESH_SEMANTIC_EVIDENCE", @"Fresh per-transformation PPC semantic evidence could not be committed through the existing Binary Lab evidence/calibration path."), writtenRecords);
            if(![candidateSpecificEvidence containsObject:freshEvidenceIdentifier]) [candidateSpecificEvidence addObject:freshEvidenceIdentifier];
            PCRCNoteEvidenceCommit(writtenRecords,freshEvidenceIdentifier,ledger);   /* RC584 WO-03: id + the two ledger files an evidence commit updates */
        }
    }

    NSDictionary *debugRecord=[_binaryLabManager recordAgentToolEvidence:@"binary_lab_inspect_debug_material" arguments:debugArguments result:candidateDebug];
    NSString *debugEvidenceIdentifier=PCRCEvidenceIdentifierFromToolRecordResult(debugRecord);
    if(!PCRCNonEmptyString(debugEvidenceIdentifier))
        return PCRCWithDeclaredRecords(PCRCEvidenceRetentionRefusal(debugRecord, @"CANDIDATE_DEBUG_EVIDENCE", @"Candidate Mach-O/debug analysis could not be committed through the existing Binary Lab evidence/calibration path."), writtenRecords);
    [candidateSpecificEvidence addObject:debugEvidenceIdentifier];
    PCRCNoteEvidenceCommit(writtenRecords,debugEvidenceIdentifier,ledger);

    NSArray *dependencyRoots=[NSArray arrayWithObject:sdkPath];
    NSDictionary *topologyArguments=[NSDictionary dictionaryWithObjectsAndKeys:
        product,@"absolute_path",product,@"image_path",@"LOAD_CLOSURE",@"analysis_mode",@"ppc",@"architecture",dependencyRoots,@"dependency_roots",
        [NSNumber numberWithUnsignedInt:8U],@"max_depth",[NSNumber numberWithUnsignedInt:64U],@"max_images",[NSNumber numberWithUnsignedInt:20000U],@"max_symbols",nil];
    NSDictionary *candidateTopology=[staticManager analyzeDyldLoadTopologyAtAbsolutePath:product imagePath:product
        analysisMode:@"LOAD_CLOSURE" architecture:@"ppc" dependencyRoots:dependencyRoots maxDepth:8U maxImages:64U maxSymbols:20000U];
    if(![[candidateTopology objectForKey:@"ok"] boolValue])
        return PCRCWithDeclaredRecords(candidateTopology, writtenRecords);
    NSDictionary *topologyRecord=[_binaryLabManager recordAgentToolEvidence:@"binary_lab_analyze_dyld_load_topology" arguments:topologyArguments result:candidateTopology];
    NSString *topologyEvidenceIdentifier=PCRCEvidenceIdentifierFromToolRecordResult(topologyRecord);
    if(!PCRCNonEmptyString(topologyEvidenceIdentifier))
        return PCRCWithDeclaredRecords(PCRCEvidenceRetentionRefusal(topologyRecord, @"CANDIDATE_LOAD_CLOSURE_EVIDENCE", @"Candidate LOAD_CLOSURE analysis could not be committed through the existing Binary Lab evidence/calibration path."), writtenRecords);
    [candidateSpecificEvidence addObject:topologyEvidenceIdentifier];
    PCRCNoteEvidenceCommit(writtenRecords,topologyEvidenceIdentifier,ledger);

    NSArray *effectiveStaticRefs=PCRCStringsByAddingUniqueStrings(staticRefs,candidateSpecificEvidence);
    if(![self validateEvidenceReferences:effectiveStaticRefs requireVerification:YES failure:&evidenceFailure])
        return PCRCWithDeclaredRecords((evidenceFailure ?: PCRCModelRefusal(@"STATIC_QUALIFICATION_EVIDENCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Candidate-specific static evidence failed current verification-eligibility/integrity checks after measurement.")), writtenRecords);

    /* Gate B B31: every material scientific result participating in this
     * qualification, including plan/spec material and freshly measured
     * candidate evidence, passes the existing calibration registry and
     * authority ceiling.  No reconstruction-local calibration substitute exists. */
    NSArray *allMaterialRefs=[self materialEvidenceReferencesForPlan:plan specification:spec staticEvidence:effectiveStaticRefs];
    NSArray *allowed=[NSArray arrayWithObjects:@"CONFORMANCE_TESTED",@"PARTIALLY_CALIBRATED",@"CALIBRATED",nil];
    if(![ledger evidenceReferences:allMaterialRefs haveCurrentInstrumentCalibrationInStatuses:allowed])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_CALIBRATION_FENCE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Material scientific evidence failed the existing calibration/currentness fence; reconstruction does not implement a weaker local substitute."), writtenRecords);
    NSEnumerator *sre=[allMaterialRefs objectEnumerator]; NSString *sr=nil;
    while((sr=[sre nextObject])!=nil) {
        NSDictionary *state=[ledger instrumentCalibrationStateForEvidenceIdentifier:sr];
        if([[state objectForKey:@"applies"] boolValue]) {
            NSString *ceiling=[state objectForKey:@"currentAuthorityCeiling"];
            if([ceiling rangeOfString:@"EXPLORATORY"].location!=NSNotFound ||
               [ceiling rangeOfString:@"NOT_VERIFICATION"].location!=NSNotFound ||
               [ceiling rangeOfString:@"DISCOVERY_ONLY"].location!=NSNotFound)
                return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_AUTHORITY_CEILING_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"A material scientific instrument's existing authority ceiling does not permit static qualification use."), writtenRecords);
        }
    }

    NSDictionary *closurePayload=[candidateTopology objectForKey:@"result"];
    NSArray *coverageLimits=[closurePayload objectForKey:@"coverage_limits_hit"];
    NSArray *unresolvedDependencies=[closurePayload objectForKey:@"unresolvedDependencies"];
    NSArray *unresolvedSymbols=[closurePayload objectForKey:@"unresolvedSymbols"];
    if(![[closurePayload objectForKey:@"analysisMode"] isEqualToString:@"LOAD_CLOSURE"] ||
       ![[closurePayload objectForKey:@"architecture"] isEqualToString:@"ppc"] ||
       ![[closurePayload objectForKey:@"closureFullyEvaluated"] boolValue] ||
       ![[closurePayload objectForKey:@"imageClosureState"] isEqualToString:@"RESOLVED"] ||
       ![[closurePayload objectForKey:@"symbolClosureState"] isEqualToString:@"RESOLVED"] ||
       ![[closurePayload objectForKey:@"complete"] boolValue] ||
       ![coverageLimits isKindOfClass:[NSArray class]] || [coverageLimits count]!=0U ||
       ![unresolvedDependencies isKindOfClass:[NSArray class]] || [unresolvedDependencies count]!=0U ||
       ![unresolvedSymbols isKindOfClass:[NSArray class]] || [unresolvedSymbols count]!=0U)
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_LOAD_CLOSURE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Exact target-SDK LOAD_CLOSURE did not establish complete resolved image and symbol-provider closure. Runtime selection remains separately unproven."), writtenRecords);

    NSMutableSet *requiredProviders=[NSMutableSet set];
    NSEnumerator *upe=[[spec objectForKey:@"transformationUnits"] objectEnumerator]; NSDictionary *upu=nil;
    while((upu=[upe nextObject])!=nil) {
        NSEnumerator *rpe=[[upu objectForKey:@"requiredTargetProviders"] objectEnumerator]; NSString *rp=nil;
        while((rp=[rpe nextObject])!=nil) [requiredProviders addObject:rp];
    }
    NSEnumerator *rpe=[requiredProviders objectEnumerator]; NSString *rp=nil;
    while((rp=[rpe nextObject])!=nil)
        if(!PCRCClosureContainsProviderReference(closurePayload,rp))
            return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_PROVIDER_USAGE_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"A target provider required by the Transformation Specification is not established as a resolved closure image/symbol provider for the reconstructed output by existing Binary Lab LOAD_CLOSURE analysis."), writtenRecords);

    NSMutableSet *observedStaticClasses=[NSMutableSet set];
    PCRCCollectStaticQualificationClasses(ledger,effectiveStaticRefs,observedStaticClasses,[NSMutableSet set]);
    NSSet *requiredStaticClasses=PCRCRequiredStaticQualificationClasses(spec);
    if(![requiredStaticClasses isSubsetOfSet:observedStaticClasses])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_ANALYSIS_COVERAGE_INCOMPLETE", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, [NSString stringWithFormat:@"Existing Binary Lab static-analysis evidence does not cover every host-required qualification class. required=%@ observed=%@",requiredStaticClasses,observedStaticClasses]), writtenRecords);

    /* Tool evidence recording may mark strategic refresh.  Re-read the exact
     * authority context and refuse any lineage movement before minting static
     * qualification authority. */
    NSDictionary *postAnalysisContext=[self contextForGap:[[candidate objectForKey:@"lineage"] objectForKey:@"gapIdentifier"] failure:NULL];   /* rule RDS1845: any change inside one call is the host's */
    if(postAnalysisContext==nil ||
       ![[postAnalysisContext objectForKey:@"workspaceIncarnationIdentifier"] isEqualToString:[context objectForKey:@"workspaceIncarnationIdentifier"]] ||
       ![[postAnalysisContext objectForKey:@"investigationIdentifier"] isEqualToString:[context objectForKey:@"investigationIdentifier"]])
        return PCRCWithDeclaredRecords(PCRCHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"RECONSTRUCTION_CONTEXT_STABLE_DURING_CALL", PCRCStage(@"qualifyCandidateIdentifier"), @"Investigation identity changed during candidate analysis; static qualification was not minted."), writtenRecords);
    context=postAnalysisContext;

    NSDictionary *currentOut=[ledger treeManifestIdentityForDirectoryAtPath:outputDir error:NULL];
    NSDictionary *currentSource=[ledger treeManifestIdentityForDirectoryAtPath:sourceRoot error:NULL];
    NSString *finalProductHash=PCRCSHA256File(product);
    if(currentOut==nil || currentSource==nil || !PCRCNonEmptyString(finalProductHash))
        return PCRCWithDeclaredRecords(PCRefusalHost(@"BINARY_LAB",@"BINARY_LAB_HOST_OPERATION_FAILED",@"RECONSTRUCTION_BUILD_OUTPUT_READABLE",PCRCStage(@"FINAL_OUTPUT_RECHECK"),@"The output or source identity could not be recomputed."),writtenRecords);
    if(![[currentOut objectForKey:@"sha256"] isEqualToString:[outTree objectForKey:@"sha256"]] ||
       ![finalProductHash isEqualToString:productHash])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Output artifact changed during static qualification."), writtenRecords);
    if(![[currentSource objectForKey:@"sha256"] isEqualToString:[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"STATIC_QUALIFICATION_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Frozen source changed during build/static qualification."), writtenRecords);

    NSString *qid=PCIdentityMintAtRoot(@"RQUAL",[_binaryLabManager reconstructionRetainedRootCreateIfMissing:YES]); if(qid==nil) return PCRCHostFaultDeclared(@"IDENTITY_RESERVATION_FAILED", @"RECONSTRUCTION_IDENTITY_RESERVED", PCRCStage(@"qualifyCandidateIdentifier"), writtenRecords, @"A RQUAL identity could not be durably reserved after reconstruction writes.");
    NSMutableDictionary *qual=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"RECONSTRUCTION_STATIC_QUALIFICATION_V1",@"recordType",qid,@"qualificationIdentifier",candidateIdentifier,@"candidateIdentifier",buildID,@"buildIdentifier",
        @"STATICALLY_QUALIFIED",@"state",effectiveStaticRefs,@"staticEvidenceReferences",staticRefs,@"requestedStaticEvidenceReferences",candidateSpecificEvidence,@"candidateSpecificEvidenceReferences",
        debugEvidenceIdentifier,@"candidateMachOEvidenceIdentifier",topologyEvidenceIdentifier,@"candidateLoadClosureEvidenceIdentifier",
        candidateDebug,@"candidateMachOAnalysis",candidateTopology,@"candidateDyldLoadClosureAnalysis",outTree,@"outputArtifactIdentity",productHash,@"outputExecutableSHA256",
        @"OFFLINE_ONLY",@"runtimeStatus",[NSNumber numberWithBool:NO],@"runtimeValidated",[NSDate date],@"createdAt",nil];
    PCRCBindingFailure qualificationBindingFailure=PCRCBindingFailureNone;
    NSDictionary *qb=[self dependencyBindingForStage:@"STATICALLY_QUALIFIED" context:context plan:plan specification:spec candidate:candidate build:retBuild staticEvidence:effectiveStaticRefs failure:&qualificationBindingFailure authorityFailure:&evidenceFailure];
    if(evidenceFailure!=nil) return PCRCWithDeclaredRecords(evidenceFailure,writtenRecords);
    if(qb==nil) return PCRCWithDeclaredRecords([self bindingRefusalForFailure:qualificationBindingFailure stage:@"STATICALLY_QUALIFIED" modelRefusal:PCRCModelRefusal(@"RECONSTRUCTION_DEPENDENCY_BINDING_FAILED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"Static qualification dependency binding could not be established.")], writtenRecords);
    [qual setObject:qb forKey:@"dependencyBinding"];
    if(![self writeRecord:qual identifier:qid directory:@"Qualifications" footprint:writtenRecords verified:&retainedQual] || retainedQual==nil)
        return PCRefusalAddingKnownEffects(PCRCHostFaultUnknown(@"STATIC_QUALIFICATION_RECORD_COMMIT_FAILED", @"STATIC_QUALIFICATION_RECORD_DURABLE", PCRCStage(@"qualifyCandidateIdentifier"), @"Static checks passed but qualification record durability is uncertain; publication must be reconciled before authority is granted."),writtenRecords,YES);
    [writtenRecords addObject:qid];   /* A.3: the qualification authority committed by this call */

    NSString *runtimeName=[candidate objectForKey:@"candidateName"];
    NSString *runtimeDir=[self directory:@"RuntimeCandidates" create:YES];
    NSString *runtimePath=PCRCOwnedRecordPath(runtimeDir,runtimeName,YES);
    if(runtimePath==nil || [[NSFileManager defaultManager] fileExistsAtPath:runtimePath])
        return PCRCWithDeclaredRecords(PCRCModelRefusal(@"RUNTIME_CANDIDATE_NAME_CONFLICT", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"This immutable runtime candidate name is already retained and cannot be reused for this qualification. Preserve it as history; construct a candidate with a new unoccupied name using the current specification and source files, then qualify it with the current evidence."), writtenRecords);
    NSMutableDictionary *runtime=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"RECONSTRUCTION_RUNTIME_CANDIDATE_V1",@"recordType",runtimeName,@"candidateName",candidateIdentifier,@"candidateIdentifier",qid,@"qualificationIdentifier",
        product,@"candidatePath",productHash,@"candidateSHA256",outputDir,@"outputArtifactRoot",outTree,@"outputArtifactIdentity",qb,@"staticQualificationDependencyBinding",
        @"RUNTIME_ELIGIBLE_PENDING_EXISTING_INTERVENTION_UTEST",@"state",[NSDate date],@"createdAt",nil];
    if(!PCRCWriteImmutableRecord(runtime,runtimePath,_binaryLabManager,writtenRecords,&retainedRuntime,NULL) || retainedRuntime==nil)
        /* A.1: the qualification authority committed first - a partial commit (HOST, 2, DECLARED). */
        return PCRefusalPartialCommit(@"RECONSTRUCTION", @"RUNTIME_CANDIDATE_RECORD_COMMIT_FAILED", @"RUNTIME_CANDIDATE_RECORD_DURABLE", writtenRecords,
            [NSDictionary dictionaryWithObjectsAndKeys:qid,@"qualification_id",(runtimePath!=nil?runtimePath:@""),@"path",@"RUNTIME_CANDIDATE_RECORD",@"stage",nil],
            @"Static qualification committed but runtime-candidate projection durability is uncertain; existing UTEST must not consume it until reconciled.");

    return PCRCOk(@"binary_lab_qualify_reconstructed_candidate",
        [NSDictionary dictionaryWithObjectsAndKeys:
            retainedQual,@"qualification",retainedRuntime,@"runtimeCandidate",
            @"Build/static qualification is not runtime validation. Existing Intervention Plan / UTEST authority remains mandatory.",@"authorityRule",nil]);
}

- (void)dealloc
{
    [_workspaceRoot release]; [_taskIdentifier release]; [_binaryLabManager release]; [super dealloc];
}
@end

static NSDictionary *PCRCRuntimeRecordForName(PCBinaryLabManager *manager, NSString *candidateName)
{
    if(manager==nil||!PCRCSafeIdentifier(candidateName)) return nil; NSString *root=[manager reconstructionRetainedRootCreateIfMissing:NO]; NSString *dir=(root!=nil?PCRCOwnedDirectoryChild(root,@"RuntimeCandidates",NO):nil); NSString *path=(dir!=nil?PCRCOwnedRecordPath(dir,candidateName,NO):nil); return path!=nil?PCRCReadRecord(path):nil;
}

static NSArray *PCRCRecordsInDirectory(NSString *directory, NSString *recordType, NSString *identityKey);

/* Name ownership is independent of scientific currency. A damaged retained
 * reconstruction entry still conflicts with an ordinary candidate name.
 * -1 means identity namespace could not be read; never select by default. */
int PCBinaryLabReconstructionRuntimeNamePresence(PCBinaryLabManager *manager, NSString *candidateName)
{
    if(manager==nil || !PCRCSafeIdentifier(candidateName)) return -1;
    NSString *investigation=[manager validatedActiveInvestigationPath];
    if(!PCRCNonEmptyString(investigation)) return -1;
    NSString *root=[investigation stringByAppendingPathComponent:@"Reconstruction"];
    struct stat st;
    if(lstat((const char *)[root fileSystemRepresentation],&st)!=0) return (errno==ENOENT ? 0 : -1);
    if(!S_ISDIR(st.st_mode)) return -1;
    NSString *candidateDirectory=PCRCOwnedDirectoryChild(root,@"Candidates",NO);
    NSArray *candidates=PCRCRecordsInDirectory(candidateDirectory,@"RECONSTRUCTION_CANDIDATE_V1",@"candidateIdentifier");
    if(candidates==nil) return -1;
    NSEnumerator *ce=[candidates objectEnumerator]; NSDictionary *candidate=nil;
    while((candidate=[ce nextObject])!=nil)
        if(PCRCCandidateNamesMayAlias([candidate objectForKey:@"candidateName"],candidateName)) return 1;
    NSString *dir=PCRCOwnedDirectoryChild(root,@"RuntimeCandidates",NO);
    if(dir==nil) return -1;
    NSError *listingError=nil;
    NSArray *files=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:&listingError];
    if(files==nil || listingError!=nil) return -1;
    NSEnumerator *names=[files objectEnumerator]; NSString *file=nil;
    while((file=[names nextObject])!=nil) {
        if([file hasPrefix:@"."]) continue;
        if(![[file pathExtension] isEqualToString:@"plist"]) return -1;
        NSString *stem=[file stringByDeletingPathExtension];
        if(!PCRCSafeIdentifier(stem)) return -1;
        /* Presence is independent of the record's current scientific validity.
         * A damaged or stale record still owns its namespace spelling. */
        if(PCRCCandidateNamesMayAlias(stem,candidateName)) return 1;
    }
    return 0;
}

NSDictionary *PCBinaryLabReconstructionRuntimeCandidateForName(PCBinaryLabManager *manager, NSString *candidateName, NSDictionary **failure)
{
    NSString *root, *dir, *cid, *contextReason=nil; NSDictionary *runtime, *candidate, *qual, *build, *spec, *plan, *rejectedContext=nil; int available=0;
    PCRCContextFailure contextFailure=PCRCContextFailureNone;
    if(failure)*failure=nil;
    if(manager==nil || !PCRCSafeIdentifier(candidateName)) return nil;
    root=[manager reconstructionRetainedRootCreateIfMissing:NO];
    dir=(root!=nil ? PCRCOwnedDirectoryChild(root,@"RuntimeCandidates",NO) : nil);
    runtime=PCRCReadOwnedRecord(dir,candidateName,&available);
    if(available<0) { if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_CANDIDATE_READ"); return nil; }
    if(runtime==nil) return nil;
    if(![[runtime objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_RUNTIME_CANDIDATE_V1"] || ![[runtime objectForKey:@"candidateName"] isEqual:candidateName]) { if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_CANDIDATE_SHAPE"); return nil; }
    cid=[runtime objectForKey:@"candidateIdentifier"];
    dir=PCRCOwnedDirectoryChild(root,@"Candidates",NO); candidate=PCRCReadOwnedRecord(dir,cid,&available);
    if(candidate==nil || ![[candidate objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_CANDIDATE_V1"] || ![[candidate objectForKey:@"candidateIdentifier"] isEqual:cid]) { if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_CANDIDATE_OWNER"); return nil; }
    dir=PCRCOwnedDirectoryChild(root,@"Qualifications",NO); qual=PCRCReadOwnedRecord(dir,[runtime objectForKey:@"qualificationIdentifier"],&available);
    if(qual==nil || ![[qual objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_STATIC_QUALIFICATION_V1"] || ![[qual objectForKey:@"qualificationIdentifier"] isEqual:[runtime objectForKey:@"qualificationIdentifier"]]) { if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_QUALIFICATION_RECORD"); return nil; }
    if(!PCRCNonEmptyString([qual objectForKey:@"state"])) { if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_QUALIFICATION_STATE"); return nil; }
    if(![[qual objectForKey:@"state"] isEqual:@"STATICALLY_QUALIFIED"]) return nil;
    dir=PCRCOwnedDirectoryChild(root,@"Builds",NO); build=PCRCReadOwnedRecord(dir,[qual objectForKey:@"buildIdentifier"],&available);
    dir=PCRCOwnedDirectoryChild(root,@"Specifications",NO); spec=PCRCReadOwnedRecord(dir,[candidate objectForKey:@"specificationIdentifier"],&available);
    dir=PCRCOwnedDirectoryChild(root,@"Plans",NO); plan=(spec!=nil ? PCRCReadOwnedRecord(dir,[spec objectForKey:@"planIdentifier"],&available) : nil);
    if(build==nil || spec==nil || plan==nil || ![[build objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_BUILD_RECORD_V1"] ||
       ![[build objectForKey:@"buildIdentifier"] isEqual:[qual objectForKey:@"buildIdentifier"]] ||
       ![[spec objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1"] ||
       ![[spec objectForKey:@"specificationIdentifier"] isEqual:[candidate objectForKey:@"specificationIdentifier"]] ||
       ![[plan objectForKey:@"recordType"] isEqual:@"RECONSTRUCTION_PLAN_V1"] || ![[plan objectForKey:@"planIdentifier"] isEqual:[spec objectForKey:@"planIdentifier"]]) {
        if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_LINKED_RECORDS"); return nil;
    }
    if(!PCRCRecordStateIsAllowed(@"RECONSTRUCTION_CANDIDATE_V1",candidate) ||
       !PCRCRecordStateIsAllowed(@"RECONSTRUCTION_BUILD_RECORD_V1",build) ||
       !PCRCRecordStateIsAllowed(@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1",spec) ||
       !PCRCRecordStateIsAllowed(@"RECONSTRUCTION_PLAN_V1",plan) ||
       ![[candidate objectForKey:@"lineage"] isKindOfClass:[NSDictionary class]] ||
       !PCRCNonEmptyString([candidate objectForKey:@"sourceRoot"]) ||
       ![[candidate objectForKey:@"sourceTreeIdentity"] isKindOfClass:[NSDictionary class]] ||
       !PCRCNonEmptyString([[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]) ||
       ![[qual objectForKey:@"staticEvidenceReferences"] isKindOfClass:[NSArray class]] ||
       ![[qual objectForKey:@"dependencyBinding"] isKindOfClass:[NSDictionary class]] ||
       !PCRCNonEmptyString([runtime objectForKey:@"candidatePath"]) || !PCRCNonEmptyString([runtime objectForKey:@"candidateSHA256"]) ||
       !PCRCNonEmptyString([runtime objectForKey:@"outputArtifactRoot"]) || ![[runtime objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] ||
       !PCRCNonEmptyString([[runtime objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]) ||
       !PCRCNonEmptyString([build objectForKey:@"outputExecutablePath"]) || !PCRCNonEmptyString([build objectForKey:@"outputExecutableSHA256"]) ||
       ![[build objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] || !PCRCNonEmptyString([[build objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]) ||
       !PCRCNonEmptyString([qual objectForKey:@"outputExecutableSHA256"]) || ![[qual objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] ||
       !PCRCNonEmptyString([[qual objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"])) {
        if(failure)*failure=PCRCRecordUnavailable(@"RUNTIME_LINKED_SHAPE"); return nil;
    }
    if(![[build objectForKey:@"state"] isEqual:@"BUILD_VERIFIED"] || !PCRCBuildHasCleanPhases(build)) return nil;
    /* Runtime promotion must use exactly the same validated host context as every
       reconstruction tool, including the typed segment-authority check. */
    NSString *gapID=[[candidate objectForKey:@"lineage"] objectForKey:@"gapIdentifier"];
    NSDictionary *initial=[manager reconstructionAuthorityContextForGapIdentifier:gapID failure:&contextReason];
    if(initial==nil) { if(failure && [contextReason isEqual:@"INVESTIGATION_UNAVAILABLE"])*failure=PCRCRecordUnavailable(@"RUNTIME_AUTHORITY_CONTEXT"); return nil; }
    PCBinaryLabReconstructionManager *checker=[[[PCBinaryLabReconstructionManager alloc]
        initWithWorkspaceRoot:[initial objectForKey:@"workspaceRoot"]
        taskIdentifier:[initial objectForKey:@"taskIdentifier"] binaryLabManager:manager] autorelease];
    NSDictionary *context=[checker contextForGap:gapID failure:&contextFailure rejectedContext:&rejectedContext];
    if(context==nil) {
        NSDictionary *contextRefusal=[checker contextRefusalForFailure:contextFailure gap:gapID modelRefusal:nil rejectedContext:rejectedContext];
        if(failure && PCRefusalProvenanceOf(contextRefusal)==PC_PROV_HOST) *failure=contextRefusal;
        return nil;
    }
    PCEpistemicLedger *ledger=[manager reconstructionEpistemicLedger]; if(ledger==nil) { if(failure)*failure=PCRCHostFault(@"BINARY_LAB_BOUND_INVESTIGATION_INVALID",@"BOUND_INVESTIGATION_MANIFEST_VALID",PCRCStage(@"validateEvidenceReferences"),@"The bound evidence ledger is unavailable."); return nil; }
    NSDictionary *sourceTree=[ledger treeManifestIdentityForDirectoryAtPath:[candidate objectForKey:@"sourceRoot"] error:NULL];
    if(sourceTree==nil) { if(failure && PCRCPathAvailability([candidate objectForKey:@"sourceRoot"])!=0)*failure=PCRCRecordUnavailable(@"RUNTIME_SOURCE_TREE"); return nil; }
    if(![[sourceTree objectForKey:@"sha256"] isEqualToString:[[candidate objectForKey:@"sourceTreeIdentity"] objectForKey:@"sha256"]]) return nil;
    NSArray *staticRefs=[qual objectForKey:@"staticEvidenceReferences"];
    (void)[checker validateEvidenceReferences:[checker materialEvidenceReferencesForPlan:plan specification:spec staticEvidence:staticRefs] requireVerification:NO failure:failure]; if(failure!=NULL && *failure!=nil) return nil;
    if(![checker validateEvidenceReferences:staticRefs requireVerification:YES failure:failure]) return nil; if(![checker binding:[qual objectForKey:@"dependencyBinding"] equalsCurrentForStage:@"STATICALLY_QUALIFIED" context:context plan:plan specification:spec candidate:candidate build:build staticEvidence:staticRefs failure:NULL authorityFailure:failure]) return nil;
    if (![[runtime objectForKey:@"candidatePath"] isEqualToString:[build objectForKey:@"outputExecutablePath"]] ||
        ![[runtime objectForKey:@"candidateSHA256"] isEqualToString:[build objectForKey:@"outputExecutableSHA256"]] ||
        ![[runtime objectForKey:@"candidateSHA256"] isEqualToString:[qual objectForKey:@"outputExecutableSHA256"]] ||
        ![[[runtime objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"] isEqualToString:[[build objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]] ||
        ![[[runtime objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"] isEqualToString:[[qual objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]]) return nil;
    NSString *outRoot=[runtime objectForKey:@"outputArtifactRoot"]; NSDictionary *current=[ledger treeManifestIdentityForDirectoryAtPath:outRoot error:NULL];
    if(current==nil) { if(failure && PCRCPathAvailability(outRoot)!=0)*failure=PCRCRecordUnavailable(@"RUNTIME_OUTPUT_TREE"); return nil; }
    if(![[current objectForKey:@"sha256"] isEqualToString:[[runtime objectForKey:@"outputArtifactIdentity"] objectForKey:@"sha256"]]) return nil;
    NSString *path=[runtime objectForKey:@"candidatePath"], *hash=PCRCSHA256File(path);
    if(!PCRCNonEmptyString(hash)) { if(failure && PCRCPathAvailability(path)!=0)*failure=PCRCRecordUnavailable(@"RUNTIME_PRODUCT_HASH"); return nil; }
    if(![hash isEqualToString:[runtime objectForKey:@"candidateSHA256"]]) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:path,@"candidatePath",hash,@"candidateSHA256",cid,@"reconstructionCandidateIdentifier",[runtime objectForKey:@"qualificationIdentifier"],@"qualificationIdentifier",current,@"outputArtifactIdentity",nil];
}

NSDictionary *PCBinaryLabReconstructionRecordRuntimeOutcome(PCBinaryLabManager *manager, NSString *candidateIdentifier, NSString *outcome, NSString *userTestEvidenceIdentifier, NSString *observedCandidateSHA256)
{
    if(manager==nil||!PCRCSafeIdentifier(candidateIdentifier)||!PCRCNonEmptyString(outcome)||!PCRCNonEmptyString(userTestEvidenceIdentifier)||!PCRCNonEmptyString(observedCandidateSHA256)) return nil;
    NSString *root=[manager reconstructionRetainedRootCreateIfMissing:NO];
    NSString *candDir=(root!=nil?PCRCOwnedDirectoryChild(root,@"Candidates",NO):nil);
    NSDictionary *candidate=PCRCReadRecord(PCRCOwnedRecordPath(candDir,candidateIdentifier,NO));
    if(candidate==nil) return nil;
    NSString *name=[candidate objectForKey:@"candidateName"];
    NSDictionary *runtime=PCBinaryLabReconstructionRuntimeCandidateForName(manager,name,NULL);
    if(runtime==nil||![[runtime objectForKey:@"candidateSHA256"] isEqualToString:observedCandidateSHA256]) return nil;
    PCEpistemicLedger *ledger=[manager reconstructionEpistemicLedger];
    if(ledger==nil||![ledger evidenceIdentifierPassesCurrentIntegrity:userTestEvidenceIdentifier]) return nil;

    /* Runtime lifecycle authority is not allowed to trust a caller-supplied
     * EVD identifier merely because it is current.  Re-bind the exact existing
     * USER_TEST evidence to this immutable reconstruction candidate/hash/outcome. */
    NSDictionary *userTest=[ledger evidenceForIdentifier:userTestEvidenceIdentifier];
    NSDictionary *details=([[userTest objectForKey:@"details"] isKindOfClass:[NSDictionary class]]?[userTest objectForKey:@"details"]:nil);
    NSString *normalOutcome=[[outcome description] uppercaseString];
    if(![[userTest objectForKey:@"kind"] isEqualToString:@"USER_TEST"] ||
       ![[details objectForKey:@"candidateName"] isEqualToString:name] ||
       ![[details objectForKey:@"candidateSHA256"] isEqualToString:observedCandidateSHA256] ||
       ![[[details objectForKey:@"outcome"] description] isEqualToString:normalOutcome]) return nil;

    if(![normalOutcome isEqualToString:@"PASS"] && ![normalOutcome isEqualToString:@"FAIL"] &&
       ![normalOutcome isEqualToString:@"INCONCLUSIVE"] && ![normalOutcome isEqualToString:@"BLOCKED"]) return nil;
    NSString *state=[normalOutcome isEqualToString:@"PASS"]?@"RUNTIME_VALIDATED":([normalOutcome isEqualToString:@"FAIL"]?@"FALSIFIED":@"RUNTIME_ELIGIBLE");
    NSString *oid=PCIdentityMintAtRoot(@"RUNTIME",[manager reconstructionRetainedRootCreateIfMissing:NO]);
    if(oid==nil) return nil;
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_RUNTIME_OUTCOME_V1",@"recordType",oid,@"runtimeOutcomeIdentifier",candidateIdentifier,@"candidateIdentifier",name,@"candidateName",state,@"state",normalOutcome,@"userTestOutcome",userTestEvidenceIdentifier,@"userTestEvidenceIdentifier",observedCandidateSHA256,@"candidateSHA256",[runtime objectForKey:@"outputArtifactIdentity"],@"outputArtifactIdentity",[NSDate date],@"createdAt",nil];
    if ([normalOutcome isEqualToString:@"FAIL"]) {
        [record setObject:@"CANDIDATE_USER_TEST" forKey:@"outcomeScope"];
        if ([details objectForKey:@"requestIdentifier"] != nil) [record setObject:[details objectForKey:@"requestIdentifier"] forKey:@"requestIdentifier"];
        if ([details objectForKey:@"testContractIdentifier"] != nil) [record setObject:[details objectForKey:@"testContractIdentifier"] forKey:@"testContractIdentifier"];
    }
    NSString *dir=PCRCOwnedDirectoryChild(root,@"RuntimeOutcomes",YES);
    NSString *path=(dir!=nil ? PCRCOwnedRecordPath(dir,oid,YES) : nil);
    NSDictionary *verified=nil;
    PCRCImmutablePublish witness;
    memset(&witness,0,sizeof(witness));
    if(path!=nil && PCRCWriteImmutableRecord(record,path,manager,nil,&verified,&witness)) return verified;
    {
        PCRCRuntimeConfirmation confirmation;
        NSMutableDictionary *uncertain;
        confirmation.root=root;
        confirmation.path=(path ?: [[root stringByAppendingPathComponent:@"RuntimeOutcomes"] stringByAppendingPathComponent:[oid stringByAppendingPathExtension:@"plist"]]);
        confirmation.fingerprint=PCRCRecordFingerprint(record);
        confirmation.verified=nil;
        confirmation.linked=witness.linked;
        confirmation.identityValid=witness.identityValid;
        confirmation.identity=witness.identity;
        confirmation.observed=0;
        if (path!=nil) (void)[manager performReconstructionPublication:PCRCConfirmRuntimeOutcomeUnderLease context:&confirmation];
        if (confirmation.observed==3) return confirmation.verified;
        if (confirmation.observed==1) return nil;
        uncertain=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"RECONSTRUCTION_RUNTIME_OUTCOME_PUBLICATION_UNCERTAIN",@"recordType",
            oid,@"runtimeOutcomeIdentifier",candidateIdentifier,@"candidateIdentifier",state,@"intendedState",confirmation.path,@"recordPath",
            @"The runtime outcome publication could not be confirmed durable and bound to this result. The USER_TEST remains recorded; reconstruction promotion requires reconciliation.",@"publicationWarning",nil];
        if (confirmation.observed==2) [uncertain setObject:@"LINKED_UNREADABLE" forKey:@"publicationState"];
        return uncertain;
    }
}

/* Pending work is determinate only when every retained authoritative record is readable.
 * An unreadable store is not evidence that no step remains. */
static NSArray *PCRCRecordsInDirectory(NSString *directory, NSString *recordType, NSString *identityKey)
{
    if(directory==nil) return nil;
    NSError *error=nil;
    NSArray *files=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:&error];
    if(files==nil || error!=nil) return nil;
    NSMutableArray *out=[NSMutableArray array];
    NSEnumerator *fe=[files objectEnumerator]; NSString *file=nil;
    while ((file=[fe nextObject])!=nil) {
        if ([file hasPrefix:@"."]) continue;
        if (![[file pathExtension] isEqualToString:@"plist"]) {
            /* Candidate source workspaces are directories alongside the immutable
             * records. A directory without its corresponding valid record is
             * unknown retained state, not a reason to silently omit it. */
            NSString *child=[directory stringByAppendingPathComponent:file];
            NSDictionary *attr=[[NSFileManager defaultManager] fileAttributesAtPath:child traverseLink:NO];
            if(![[attr objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory] || !PCRCSafeIdentifier(file)) return nil;
            /* W2-P5-1: a workspace directory with NO sibling record file at all is an unpublished orphan (a crash or a
             * failed record write between creating the workspace and publishing the record).  No record names it, so it
             * owns no name: it is skipped, never swept (a concurrent publication or the retained
             * evidence may still reference it).  A record file that exists but is unreadable or not a regular file is
             * still unknown retained state and still returns nil. */
            NSString *siblingRecord=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.plist",file]];
            struct stat orphanStat;
            if(lstat((const char *)[siblingRecord fileSystemRepresentation],&orphanStat)!=0 && errno==ENOENT) continue;
            NSString *recordPath=PCRCOwnedRecordPath(directory,file,NO);
            if(recordPath==nil || PCRCReadRecord(recordPath)==nil) return nil;
            continue;
        }
        NSString *stem=[file stringByDeletingPathExtension];
        NSString *path=(PCRCSafeIdentifier(stem)?PCRCOwnedRecordPath(directory,stem,NO):nil);
        NSDictionary *record=(path!=nil ? PCRCReadRecord(path) : nil);
        if(record==nil || ![[record objectForKey:@"recordType"] isEqualToString:recordType] ||
           ![[record objectForKey:identityKey] isEqualToString:stem]) return nil;
        /* The writer's finite state vocabulary is an executable C policy.
         * Fingerprint validity is not semantic validity: unknown states,
         * incomplete stage keys make the retained identity view unreadable. */
        if (!PCRCRecordStateIsAllowed(recordType,record)) return nil;
        if ([recordType isEqualToString:@"RECONSTRUCTION_PLAN_V1"] &&
            (!PCRCSafeIdentifier([record objectForKey:@"targetContractIdentifier"]) ||
             !PCRCSafeIdentifier([record objectForKey:@"referenceArchitectureIdentifier"]) ||
             !PCRCSafeIdentifier([record objectForKey:@"interfaceDeltaIdentifier"]))) return nil;
        if ([recordType isEqualToString:@"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1"] &&
            (!PCRCSafeIdentifier([record objectForKey:@"planIdentifier"]) ||
             !PCRCNonEmptyString([record objectForKey:@"planFingerprint"]))) return nil;
        if ([recordType isEqualToString:@"RECONSTRUCTION_CANDIDATE_V1"] &&
            (!PCRCSafeIdentifier([record objectForKey:@"candidateName"]) ||
             !PCRCSafeIdentifier([record objectForKey:@"specificationIdentifier"]) ||
             !PCRCNonEmptyString([record objectForKey:@"specificationFingerprint"]))) return nil;
        if ([recordType isEqualToString:@"RECONSTRUCTION_BUILD_RECORD_V1"]) {
            if (!PCRCSafeIdentifier([record objectForKey:@"candidateIdentifier"]) ||
                !PCRCNonEmptyString([record objectForKey:@"buildProfileFingerprint"])) return nil;
            if ([[record objectForKey:@"state"] isEqualToString:@"BUILD_FAILED"]) {
                if (!PCRCNonEmptyString([record objectForKey:@"failureStage"]) ||
                    !PCRCNonEmptyString([record objectForKey:@"failureType"])) return nil;
            } else if (!PCRCNonEmptyString([record objectForKey:@"outputExecutableSHA256"]) ||
                       ![[record objectForKey:@"outputArtifactIdentity"] isKindOfClass:[NSDictionary class]] ||
                       !PCRCNonEmptyString([record objectForKey:@"outputExecutablePath"])) return nil;
        }
        [out addObject:record];
    }
    return out;
}
