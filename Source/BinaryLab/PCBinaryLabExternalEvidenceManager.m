#import "PCBinaryLabExternalEvidenceManager.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "PCBundleExecutableName.h"   /* Rev5 W1-12-001 */
#import "../Epistemic/PCEvidenceIntegrityCore.h"   /* PCEICanonicalPairOrdered */
#import "../Epistemic/PCEpistemicLedger.h"       /* existing TREE_MANIFEST_V1 source identity */
#import "../Process/PCProcessLauncher.h"
#import "PCDyldSharedCacheAnalyzer.h"
#import "PCBinaryLabManager.h"
#include "../Stage16/PCResourceLedgerCore.h"   /* G5C14b R-G1: pc_ra_call_limit */
#include "../Stage16/PCAcquisitionReceipt.h"   /* S4: the owner's typed licence / corpus receipts */
#import <CommonCrypto/CommonDigest.h>
#import <sys/mount.h>
#import <sys/event.h>
#import <sys/stat.h>
#import <sys/select.h>
#import <fcntl.h>
#import <signal.h>
#import <unistd.h>
#import <errno.h>
#import <limits.h>
#import <stdio.h>
#import <string.h>
#import <dirent.h>
#include <libkern/OSAtomic.h>      /* G5C16 S5: the directory-creation counter behind PCBLEXRefusalWithMutationAfterContainerRemoved */
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#import "PCBoundedFileRead.h"           /* R2 F-READ: the one failure-classifying bounded reader */
#import "PCPharosContract.h"
#include "PCMutationJournal.h" /* host-cache section around search-memory write */
#include "../Stage16/PCIdentity.h"
#include "PCFaultPoint.h"               /* G5C16 amend-contract §3.1: Debug-only PC_FAULT_FAILS points */

static NSDictionary *PCBLEXOK(NSString *action, NSDictionary *payload)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        (action != nil ? action : @"binary_lab_external"), @"action",
        (payload != nil ? payload : [NSDictionary dictionary]), @"result",
        nil];
}

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the EXTERNAL_EVIDENCE emitter family.  Every refusal of this manager is
 * built here with its provenance and disposition as enum literals at the call site; the old untyped (code, message) helper is deleted (G6). */
static NSDictionary *PCBLEXModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"EXTERNAL_EVIDENCE", code, provenance, disposition, message);
}

static NSDictionary *PCBLEXEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"EXTERNAL_EVIDENCE", code, disposition, message, facts);
}

static NSDictionary *PCBLEXHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"EXTERNAL_EVIDENCE", code, invariant, facts, message);
}

/* RC578 A2: a host fault after a durable write whose extent is not enumerated (a failed journal write may have committed). */
static NSDictionary *PCBLEXHostFaultUnknown(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHostWithMutation(@"EXTERNAL_EVIDENCE", code, invariant, facts, PC_MUT_UNKNOWN, nil, message);
}

/* An output mint may fail after its filesystem reservation was attempted.
 * Until the owner proves an untouched namespace, report UNKNOWN mutation,
 * never a false assertion that no state was changed. */
static NSDictionary *PCBLEXOutputMintFault(NSString *code, NSString *invariant,
                                          NSDictionary *facts, NSString *message)
{
    return PCRefusalHostWithMutation(@"EXTERNAL_EVIDENCE",code,invariant,facts,
                                     PC_MUT_UNKNOWN,nil,message);
}

/* G5C16 S5 (SP3 sequencing; owner rules 9 Oct fourth set, item 4 / A2 F1 as applied to the external-evidence analyses).  Every analysis here
 * creates a unique container under 99-Working/PantheonExternalEvidence/<Analyses>, writes its report / provenance into it and, when a later
 * step refuses, removes the container itself.  A refusal after that is therefore not "nothing durable happened": the container existed.
 * PCBLEXRefusalWithMutationAfterContainerRemoved(refusal, container, directoriesBefore) declares what is true:
 *   ROLLED_BACK (records [container], proof {path, lstat_after_remove: ENOENT}) ONLY when an lstat of the container AFTER the caller's removal
 *   reports ENOENT AND this call created no directory other than the container itself (PCBLEXDirectoriesCreated() has advanced by at most one
 *   since the caller's `directoriesBefore` snapshot, which is taken before the first directory of the destination is created); otherwise UNKNOWN
 *   (the container survived the removal, or the analysis root / 99-Working / PantheonExternalEvidence were created by this call and are not undone).
 * Code, provenance, disposition, invariant, facts, message and every extra key of `refusal` are kept.  The counter is process-wide, so a creation by
 * another thread can only make the answer UNKNOWN, never ROLLED_BACK. */
static volatile int32_t PCBLEXDirectoriesCreatedCount=0;

static unsigned int PCBLEXDirectoriesCreated(void)
{
    return (unsigned int)PCBLEXDirectoriesCreatedCount;
}

/* RC584 (Opus, FAM-3 residual of WO-03): the records a ROLLED_BACK container declaration names.  The removed container's own path AND its minted
 * canonical identifier (its last path component, unique: pc_id_mint_output_directory).  Every file this call journalled inside the container
 * (the report and provenance PCDurableWrite* noted) carries that identifier as a path component, so the existing record-id rule of
 * PCTXMutationContradicted lists it exactly; nothing outside the container matches, and the matcher itself is unchanged.  Before this, the
 * declaration named only the directory, which under exact path matching (D-2) does not cover the file inside it, so a correct rollback was
 * contradicted and ended as HOST REFUSAL_MUTATION_UNCERTAIN.  External linkage only so the regression test can call it. */
NSArray *PCBLEXContainerRollbackRecords(NSString *container)
{
    NSString *identifier=([container isKindOfClass:[NSString class]] ? [container lastPathComponent] : nil);
    if (![container isKindOfClass:[NSString class]] || [container length]==0U) return [NSArray array];
    if ([identifier length]==0U || [identifier isEqualToString:container] || [identifier isEqualToString:@"/"]) return [NSArray arrayWithObject:container];
    return [NSArray arrayWithObjects:container, identifier, nil];
}

static NSDictionary *PCBLEXRefusalWithMutationAfterContainerRemoved(NSDictionary *refusal, NSString *container, unsigned int directoriesBefore)
{
    struct stat st;
    int lstatErrno=0;
    BOOL proven=NO, wroteOutside=NO;
    NSString *code=[refusal objectForKey:@"code"], *error=[refusal objectForKey:@"error"], *message=nil;
    NSString *invariant=[refusal objectForKey:@"invariant"];
    NSDictionary *facts=([[refusal objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]] ? [refusal objectForKey:@"host_facts"] : nil);
    NSDictionary *proof=nil;
    int provenance=PCRefusalProvenanceOf(refusal), disposition=PCRefusalDispositionOf(refusal);
    if (![container isKindOfClass:[NSString class]] || [container length]==0U) return refusal;
    if (lstat((const char *)[container fileSystemRepresentation],&st)!=0) lstatErrno=errno;
    proven=(lstatErrno==ENOENT);
    wroteOutside=((PCBLEXDirectoriesCreated()-directoriesBefore)>1U);
    if (proven && !wroteOutside)
        proof=[NSDictionary dictionaryWithObjectsAndKeys:container,@"path",@"ENOENT",@"lstat_after_remove",nil];
    if ([error isKindOfClass:[NSString class]] && [code isKindOfClass:[NSString class]] &&
        [error hasPrefix:[code stringByAppendingString:@": "]]) message=[error substringFromIndex:[code length]+2U];
    else message=([error isKindOfClass:[NSString class]] ? error : nil);
    if (provenance==PC_PROV_HOST) {
        NSMutableDictionary *merged=[NSMutableDictionary dictionaryWithDictionary:(facts!=nil ? facts : [NSDictionary dictionary])];
        [merged setObject:container forKey:@"cleanup_path"];
        [merged setObject:[NSNumber numberWithBool:proven] forKey:@"cleanup_proven"];
        [merged setObject:[NSNumber numberWithBool:wroteOutside] forKey:@"written_outside_cleanup"];
        facts=merged;
    }
    return PCRefusalWithExtras(PCRefusalRolledBack(@"EXTERNAL_EVIDENCE", code, provenance, disposition,
            (provenance==PC_PROV_HOST ? invariant : nil), PCBLEXContainerRollbackRecords(container), proof, facts, message),
        refusal);
}

/* Import owns one minted subtree, including payload and every copied child.
 * Its cleanup cannot be inferred from the number of directories created.
 * Hold the original directory objects through the attempt: a renamed or
 * replaced pathname must not authorize removal of a different object. */
typedef struct {
    NSString *parents[3];
    struct stat parentIdentity[3];
    int parentFD[3];
    NSString *container;
    struct stat containerIdentity;
    int containerFD;
    BOOL parentsPreexisting;
} PCBLEXImportCleanupWitness;

static BOOL PCBLEXImportSameDirectory(const struct stat *left, const struct stat *right)
{
    return (S_ISDIR(left->st_mode) && S_ISDIR(right->st_mode) &&
            left->st_dev==right->st_dev && left->st_ino==right->st_ino);
}

static BOOL PCBLEXImportCanonicalDirectoryPath(NSString *path)
{
    return ([path isKindOfClass:[NSString class]] && [path hasPrefix:@"/"] &&
            [[path stringByStandardizingPath] isEqual:path] &&
            [[[path stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:path]);
}

static BOOL PCBLEXImportCaptureDirectory(NSString *path, struct stat *identity, int *descriptor)
{
    struct stat before, opened, after;
    int fd;
    if (!PCBLEXImportCanonicalDirectoryPath(path) || lstat([path fileSystemRepresentation],&before)!=0 ||
        !S_ISDIR(before.st_mode)) return NO;
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW);
    if (fd<0) return NO;
    if (fstat(fd,&opened)!=0 || !PCBLEXImportSameDirectory(&before,&opened) ||
        lstat([path fileSystemRepresentation],&after)!=0 || !PCBLEXImportSameDirectory(&before,&after) ||
        !PCBLEXImportCanonicalDirectoryPath(path)) {
        (void)close(fd);
        return NO;
    }
    *identity=before;
    *descriptor=fd;
    return YES;
}

static BOOL PCBLEXImportDirectoryStillBound(NSString *path, const struct stat *identity, int descriptor)
{
    struct stat atPath, opened;
    return (descriptor>=0 && PCBLEXImportCanonicalDirectoryPath(path) &&
            fstat(descriptor,&opened)==0 && PCBLEXImportSameDirectory(identity,&opened) &&
            lstat([path fileSystemRepresentation],&atPath)==0 && PCBLEXImportSameDirectory(identity,&atPath));
}

static BOOL PCBLEXImportParentsStillBound(const PCBLEXImportCleanupWitness *witness)
{
    unsigned int i;
    for (i=0U;i<3U;i++)
        if (!PCBLEXImportDirectoryStillBound(witness->parents[i],&witness->parentIdentity[i],witness->parentFD[i])) return NO;
    return YES;
}

static void PCBLEXImportBeginCleanupWitness(PCBLEXImportCleanupWitness *witness, NSString *workspace)
{
    unsigned int i;
    memset(witness,0,sizeof(*witness));
    witness->containerFD=-1;
    witness->parents[0]=workspace;
    witness->parents[1]=[workspace stringByAppendingPathComponent:@"99-Working"];
    witness->parents[2]=[witness->parents[1] stringByAppendingPathComponent:@"PantheonExternalEvidence"];
    witness->parentsPreexisting=YES;
    for (i=0U;i<3U;i++) {
        witness->parentFD[i]=-1;
        if (!PCBLEXImportCaptureDirectory(witness->parents[i],&witness->parentIdentity[i],&witness->parentFD[i]))
            witness->parentsPreexisting=NO;
    }
}

static BOOL PCBLEXImportBindCleanupContainer(PCBLEXImportCleanupWitness *witness, NSString *parent, NSString *container)
{
    unsigned int i;
    NSString *identifier=[container lastPathComponent];
    witness->container=container;
    if (![parent isEqual:witness->parents[2]] || !PCBLEXImportCanonicalDirectoryPath(container) ||
        ![[container stringByDeletingLastPathComponent] isEqual:parent] || ![identifier hasPrefix:@"IMPORT-"] ||
        !pc_id_valid([identifier UTF8String])) return NO;
    for (i=0U;i<3U;i++) {
        if (witness->parentFD[i]<0 &&
            !PCBLEXImportCaptureDirectory(witness->parents[i],&witness->parentIdentity[i],&witness->parentFD[i])) return NO;
    }
    return (PCBLEXImportParentsStillBound(witness) &&
            PCBLEXImportCaptureDirectory(container,&witness->containerIdentity,&witness->containerFD));
}

static BOOL PCBLEXImportCloseCleanupWitness(PCBLEXImportCleanupWitness *witness)
{
    unsigned int i;
    BOOL closed=YES;
    int fd=witness->containerFD;
    witness->containerFD=-1;
    if (fd>=0 && close(fd)!=0) closed=NO;
    for (i=0U;i<3U;i++) {
        fd=witness->parentFD[i];
        witness->parentFD[i]=-1;
        if (fd>=0 && close(fd)!=0) closed=NO;
    }
    return closed;
}

/* Absence is different from an existing empty tree. Keep the established
 * tree digest unchanged for existing stores, while naming the two missing
 * parent states without creating either directory during OWNER_PRESTATE. */
static NSString *PCBLEXExternalStoreAbsenceFingerprint(unsigned int missingParent)
{
    const char *domain=(missingParent==1U ? "EXTERNAL_STORE_ABSENT_V1:99-Working" :
        "EXTERNAL_STORE_ABSENT_V1:99-Working/PantheonExternalEvidence");
    CC_SHA256_CTX context;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[CC_SHA256_DIGEST_LENGTH*2U+1U];
    unsigned int i;
    if (CC_SHA256_Init(&context)!=1 || CC_SHA256_Update(&context,domain,(CC_LONG)strlen(domain))!=1 ||
        CC_SHA256_Final(digest,&context)!=1) return nil;
    for (i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) sprintf(hex+i*2U,"%02x",digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH*2U]='\0';
    return [NSString stringWithUTF8String:hex];
}

static NSString *PCBLEXExternalStoreReadOnlyFingerprint(NSString *workspace)
{
    PCBLEXImportCleanupWitness witness;
    NSString *fingerprint=nil;
    BOOL valid=YES;
    unsigned int i, boundParents=3U;
    struct stat st;
    PCBLEXImportBeginCleanupWitness(&witness,workspace);
    @try {
        for (i=0U;i<3U;i++) if (witness.parentFD[i]<0) {
            /* A missing child of the bound workspace is a real scope state;
             * a missing workspace, wrong type or access error is unavailable. */
            valid=(i>0U && lstat([witness.parents[i] fileSystemRepresentation],&st)!=0 && errno==ENOENT);
            boundParents=i;
            break;
        }
        if (valid) {
            fingerprint=(boundParents<3U ? PCBLEXExternalStoreAbsenceFingerprint(boundParents) :
                [PCBinaryLabManager ownerTreeFingerprintAtPath:witness.parents[2]]);
            valid=([fingerprint isKindOfClass:[NSString class]] && [fingerprint length]==64U);
        }
        for (i=0U;valid && i<boundParents;i++)
            valid=PCBLEXImportDirectoryStillBound(witness.parents[i],&witness.parentIdentity[i],witness.parentFD[i]);
        if (valid && boundParents<3U)
            valid=(lstat([witness.parents[boundParents] fileSystemRepresentation],&st)!=0 && errno==ENOENT);
    } @finally {
        if (!PCBLEXImportCloseCleanupWitness(&witness)) valid=NO;
    }
    return (valid ? fingerprint : nil);
}

static BOOL PCBLEXImportContainerAbsent(NSString *container)
{
    struct stat st;
    return (lstat([container fileSystemRepresentation],&st)!=0 && errno==ENOENT);
}

/* The versioned proof records observations made during this attempt. Its
 * retained interpretation must never require this path or store to be current
 * later. Newly created parents survive this cleanup and therefore keep the
 * whole attempt UNKNOWN even when its original container was removed. */
static NSDictionary *PCBLEXImportRefusalAfterCleanup(NSDictionary *refusal, PCBLEXImportCleanupWitness *witness)
{
    NSString *container=witness->container;
    NSString *code=[refusal objectForKey:@"code"], *error=[refusal objectForKey:@"error"], *message=error;
    int provenance=PCRefusalProvenanceOf(refusal), disposition=PCRefusalDispositionOf(refusal);
    BOOL matched=NO, removed=NO, synced=NO, absent=NO, closed;
    NSDictionary *proof=nil;
    NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithDictionary:refusal];
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithDictionary:
        ([[refusal objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]] ? [refusal objectForKey:@"host_facts"] : [NSDictionary dictionary])];
    matched=(container!=nil && PCBLEXImportParentsStillBound(witness) &&
             PCBLEXImportDirectoryStillBound(container,&witness->containerIdentity,witness->containerFD));
    if (matched) {
        /* The journal names the removed object, not its surviving parent.
         * Bracket the ordinary durability primitive so its sync is labelled
         * by this removal instead of appearing as an unattributed effect. */
        pc_mj_note(PC_MJ_STORE_REMOVE,[container fileSystemRepresentation]);
        removed=[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        /* Do not require a zero post-removal directory link count: Leopard
         * HFS+ reports its synthetic directory-entry count plus two even for
         * an open directory whose namespace entry has been removed. */
        absent=(removed && PCBLEXImportContainerAbsent(container) && PCBLEXImportParentsStillBound(witness));
        if (absent) {
            pc_mj_labelled_enter();
            synced=(pc_ln_durable_sync(witness->parentFD[2])==0);
            pc_mj_labelled_leave();
            absent=(synced && PCBLEXImportParentsStillBound(witness) && PCBLEXImportContainerAbsent(container));
        }
    }
    closed=PCBLEXImportCloseCleanupWitness(witness);
    if (witness->parentsPreexisting && matched && removed && synced && absent && closed)
        proof=[NSDictionary dictionaryWithObjectsAndKeys:
            @"EXTERNAL_IMPORT_CONTAINER_REMOVED_V1",@"kind",
            container,@"container",[container lastPathComponent],@"container_id",witness->parents[2],@"parent",
            [NSNumber numberWithBool:YES],@"parent_preexisting",[NSNumber numberWithBool:YES],@"identity_matched",
            [NSNumber numberWithBool:YES],@"removed",[NSNumber numberWithBool:YES],@"parent_synced",
            @"ENOENT",@"lstat_after_remove",nil];
    if ([error isKindOfClass:[NSString class]] && [code isKindOfClass:[NSString class]] &&
        [error hasPrefix:[code stringByAppendingString:@": "]]) message=[error substringFromIndex:[code length]+2U];
    /* Preserve the original error and all diagnostics, including environment
     * facts. An old extra must not replace the newly established proof. */
    [extras removeObjectForKey:@"rollback_proof"];
    [facts removeObjectForKey:@"rollback_proof"];
    if (provenance==PC_PROV_HOST) {
        if (container!=nil) [facts setObject:container forKey:@"cleanup_path"];
        [facts setObject:[NSNumber numberWithBool:(proof!=nil)] forKey:@"cleanup_proven"];
    }
    return PCRefusalWithExtras(PCRefusalRolledBack(@"EXTERNAL_EVIDENCE",code,provenance,disposition,
        (provenance==PC_PROV_HOST ? [refusal objectForKey:@"invariant"] : nil),
        PCBLEXContainerRollbackRecords(container),proof,facts,message),extras);
}

/* G5C16 S5: a composing analysis (the kext loader decision) calls other analyses that each PERSIST an analysis container on success, and re-codes or
 * follows their refusals.  PCBLEXRefusalWithMutationCarried(refusal, inner, committed) declares what the composed call really left behind:
 *   innerMutation UNKNOWN                      -> UNKNOWN (records dropped: the inner effect is not known)
 *   committed (earlier successful steps' reports) and/or inner DECLARED records non-empty -> DECLARED with their union
 *   inner ROLLED_BACK and nothing else         -> ROLLED_BACK with the inner records and proof
 *   inner NONE and nothing committed           -> `refusal` unchanged.
 * (inner == nil: the refusal's own declaration stands in for the inner one.)
 * Code, provenance, disposition, invariant, facts, message and every extra key of `refusal` are kept. */
/* RC584 WO-07 (FAM-7): the canonical form of an absolute path for a containment decision: symbolic links resolved on the deepest ancestor
 * that exists, the not-yet-existing remainder appended.  The corpus root is already canonical; an expected path is "outside" only if THIS
 * form is outside, never because it is spelled through an alias of the root. */
static NSString *PCBLEXCanonicalPathForContainment(NSString *absolutePath)
{
    NSString *standard=[absolutePath stringByStandardizingPath], *head=standard, *tail=@"";
    NSFileManager *fm=[NSFileManager defaultManager];
    while([head length]>1U && ![fm fileExistsAtPath:head]){
        tail=([tail length]>0U?[[head lastPathComponent] stringByAppendingPathComponent:tail]:[head lastPathComponent]);
        head=[head stringByDeletingLastPathComponent];
    }
    head=[[head stringByResolvingSymlinksInPath] stringByStandardizingPath];
    return ([tail length]>0U?[head stringByAppendingPathComponent:tail]:head);
}

/* RC584 WO-03 (FAM-3): every analysis that retains a report container writes the report AND its provenance.plist into the same owned
 * container (the report's directory).  A composing analysis that refuses after a sub-analysis committed must declare both, by exact
 * path; it used to name only the report, so the sibling provenance.plist was an undeclared write.  provenance.plist is added only when it
 * exists (this call wrote it), never by prefix, and nothing else in the container is named. */
void PCBLEXAddCommittedAnalysis(NSMutableArray *committed, NSDictionary *analysisResult)
{
    NSString *report=[analysisResult objectForKey:@"reportWorkspaceAbsolutePath"], *prov;
    if (![report isKindOfClass:[NSString class]] || [report length]==0U) return;
    if (![committed containsObject:report]) [committed addObject:report];
    prov=[[report stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"provenance.plist"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:prov] && ![committed containsObject:prov]) [committed addObject:prov];
}

static NSDictionary *PCBLEXRefusalWithMutationCarried(NSDictionary *refusal, NSDictionary *inner, NSArray *committed)
{
    if (inner==nil) inner=refusal;   /* nil: the refusal's own declaration is the inner one */
    int innerMutation=PCRefusalMutationOf(inner);
    int provenance=PCRefusalProvenanceOf(refusal), disposition=PCRefusalDispositionOf(refusal);
    NSString *code=[refusal objectForKey:@"code"], *error=[refusal objectForKey:@"error"], *message=nil;
    NSString *invariant=[refusal objectForKey:@"invariant"];
    NSDictionary *facts=([[refusal objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]] ? [refusal objectForKey:@"host_facts"] : nil);
    NSMutableArray *records=[NSMutableArray array];
    NSDictionary *built=nil;
    if ([committed isKindOfClass:[NSArray class]]) [records addObjectsFromArray:committed];
    if (innerMutation==PC_MUT_DECLARED && [[inner objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]])
        [records addObjectsFromArray:[inner objectForKey:@"mutation_records"]];
    /* RC584 (Opus, FAM-3 residual): an inner step that wrote into its container and then removed it is still a mutation of this composed
     * call (its journal holds those writes).  When earlier steps' reports make the composed call DECLARED, the inner rolled-back records are
     * part of that union; dropping them left the inner writes unlisted and the matcher (rightly) contradicted the declaration. */
    if (innerMutation==PC_MUT_ROLLED_BACK && [records count]>0U && [[inner objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]])
        [records addObjectsFromArray:[inner objectForKey:@"mutation_records"]];
    if (innerMutation==PC_MUT_NONE && [records count]==0U) return refusal;
    if ([error isKindOfClass:[NSString class]] && [code isKindOfClass:[NSString class]] &&
        [error hasPrefix:[code stringByAppendingString:@": "]]) message=[error substringFromIndex:[code length]+2U];
    else message=([error isKindOfClass:[NSString class]] ? error : nil);
    if (innerMutation==PC_MUT_UNKNOWN) {
        built=(provenance==PC_PROV_HOST
            ? PCRefusalHostWithMutation(@"EXTERNAL_EVIDENCE", code, invariant, facts, PC_MUT_UNKNOWN, nil, message)
            : PCRefusalRolledBack(@"EXTERNAL_EVIDENCE", code, provenance, disposition, nil, nil, nil, facts, message));
    } else if ([records count]>0U) {
        built=(provenance==PC_PROV_HOST
            ? PCRefusalHostWithMutation(@"EXTERNAL_EVIDENCE", code, invariant, facts, PC_MUT_DECLARED, records, message)
            : PCRefusalDeclared(@"EXTERNAL_EVIDENCE", code, provenance, disposition, records, message));
    } else {
        NSArray *rbRecords=([[inner objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]] ? [inner objectForKey:@"mutation_records"] : nil);
        NSDictionary *rbProof=([[inner objectForKey:@"rollback_proof"] isKindOfClass:[NSDictionary class]] ? [inner objectForKey:@"rollback_proof"]
            : ([[[inner objectForKey:@"host_facts"] objectForKey:@"rollback_proof"] isKindOfClass:[NSDictionary class]]
               ? [[inner objectForKey:@"host_facts"] objectForKey:@"rollback_proof"] : nil));
        built=PCRefusalRolledBack(@"EXTERNAL_EVIDENCE", code, provenance, disposition, (provenance==PC_PROV_HOST ? invariant : nil), rbRecords, rbProof, facts, message);
    }
    return PCRefusalWithExtras(built, refusal);
}

/* The loader composes analyses that may already have retained their reports.
 * Disclose these historical paths separately from the aggregate mutation,
 * which can remain UNKNOWN; no current filesystem snapshot is asserted. */
static NSDictionary *PCBLEXLoaderRefusalWithPriorAnalyses(NSDictionary *refusal, NSDictionary *inner, NSArray *committed)
{
    NSDictionary *built=PCBLEXRefusalWithMutationCarried(refusal,inner,committed);
    if ([committed isKindOfClass:[NSArray class]] && [committed count]>0U)
        built=PCRefusalWithExtras(built,[NSDictionary dictionaryWithObjectsAndKeys:
            [NSArray arrayWithArray:committed],@"prior_committed_analysis_paths",
            @"PREVIOUSLY_RETAINED_CURRENT_AVAILABILITY_NOT_RECHECKED",@"prior_committed_analysis_paths_status",nil]);
    return built;
}

/* host_facts / environment facts: the stage (owning method) of a host fault, never model prose. */
static NSDictionary *PCBLEXStage(NSString *stage)
{
    return [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
}

/* G5C16 rule HF / IH / KDread (amend-provenance §4.4.1): why a model-chosen regular file could not be hashed or read.
 * R2 F-READ: the classes are the shared reader's (PCBoundedFileRead.h); these names are kept for the hash path. */
typedef pc_bfr_failure PCBLEXHashFailure;
#define PCBLEXHashFailureNone PC_BFR_OK
#define PCBLEXHashFailureNotRegular PC_BFR_NOT_REGULAR
#define PCBLEXHashFailureUnreadable PC_BFR_UNREADABLE
#define PCBLEXHashFailureUnstable PC_BFR_UNSTABLE
#define PCBLEXHashFailureIO PC_BFR_IO
#define PCBLEXHashFailureForLstatErrno pc_bfr_failure_for_lstat_errno
#define PCBLEXHashFailureForOpenErrno pc_bfr_failure_for_open_errno

/* A shared inode proves that two local paths name the same file; distinct
 * inodes and equal bytes say nothing about how either specimen was acquired. */
static int PCBLEXSameRegularObject(NSString *left, NSString *right, NSString **failedPath, PCBLEXHashFailure *failure)
{
    struct stat a,b;
    if (lstat([left fileSystemRepresentation],&a)!=0) { PCBLEXHashFailure f=PCBLEXHashFailureForLstatErrno(errno); if (failedPath) *failedPath=left; if (failure) *failure=(pc_bfr_failure_is_host(f) ? f : PCBLEXHashFailureUnstable); return -1; }
    if (lstat([right fileSystemRepresentation],&b)!=0) { PCBLEXHashFailure f=PCBLEXHashFailureForLstatErrno(errno); if (failedPath) *failedPath=right; if (failure) *failure=(pc_bfr_failure_is_host(f) ? f : PCBLEXHashFailureUnstable); return -1; }
    if (!S_ISREG(a.st_mode) || !S_ISREG(b.st_mode)) { if (failedPath) *failedPath=(!S_ISREG(a.st_mode)?left:right); if (failure) *failure=PCBLEXHashFailureUnstable; return -1; }
    return (a.st_dev==b.st_dev && a.st_ino==b.st_ino) ? 1 : 0;
}

/* Rules HF and KDread: one split per hash/read failure of a model-chosen file, now the shared PCBFRFailureRefusal.  NOT_REGULAR,
 * UNREADABLE, OVER_LIMIT and RANGE keep the site's own code with MODEL_INPUT and the site's disposition (a literal at the call site);
 * UNSTABLE and IO are EXTERNAL_SPECIMEN_UNSTABLE (ENVIRONMENT, 3); HOST_RESOURCE is BINARY_LAB_HOST_OPERATION_FAILED (HOST, 2). */
static NSDictionary *PCBLEXHashFailureRefusal(NSString *modelCode, int modelDisposition, PCBLEXHashFailure failure,
                                              NSString *path, NSString *message)
{
    return PCBFRFailureRefusal(@"EXTERNAL_EVIDENCE", modelCode, modelDisposition, @"BINARY_LAB_HOST_OPERATION_FAILED", failure, path, message);
}

/* A failed second observation is not evidence of different bytes. Callers
 * discard their uncommitted output before returning this refusal. */
static NSDictionary *PCBLEXSourceRecheckRefusal(NSString *before, NSString *after, PCBLEXHashFailure failure,
                                               NSString *path, NSString *changedCode, NSString *changedMessage)
{
    if (![after isKindOfClass:[NSString class]] || [after length]!=64U) {
        NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",
            [NSNumber numberWithInt:failure],@"read_failure",nil];
        NSString *message=@"A source could not be rechecked after analysis; its current bytes are unknown and derived evidence was discarded.";
        return (pc_bfr_failure_is_host(failure) || failure==PCBLEXHashFailureNone
            ? PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"SOURCE_RECHECK_AVAILABLE", facts, message)
            : PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, message, facts));
    }
    if (![before isEqualToString:after])
        return PCBLEXEnvironmentRefusal(changedCode, PC_DISP_SCIENTIFIC, changedMessage, nil);
    return nil;
}

static NSDictionary *PCBLEXProviderSourceHashUnavailable(PCBLEXHashFailure failure, NSString *path)
{
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",[NSNumber numberWithInt:failure],@"read_failure",nil];
    NSString *message=@"A discovered provider source could not be read before analysis; no classification was published.";
    return (pc_bfr_failure_is_host(failure) || failure==PCBLEXHashFailureNone
        ? PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"PROVIDER_SOURCE_HASH_AVAILABLE",facts,message)
        : PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,message,facts));
}

/* Rule NM (amend-provenance §4.3, §4.4.2), the host-observable discriminator before nm runs: a model-chosen file with no
 * 32-bit PowerPC slice is the model's choice (EXTERNAL_SPECIMEN_NOT_PPC_MACHO, MODEL_INPUT, 3).  nil when the file
 * carries a PPC slice, or when it cannot be read (the hash binding that precedes every nm run classifies that). */
static NSDictionary *PCBLEXRequirePowerPCSlice(NSString *path, NSString *role)
{
    int readError = 0;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (PCMachOFileHasPowerPCSlice((const char *)[path fileSystemRepresentation], &readError)) return nil;
    if (readError != 0) return nil;
    return PCBLEXModelRefusal(@"EXTERNAL_SPECIMEN_NOT_PPC_MACHO", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC,
        [NSString stringWithFormat:@"The %@ %@ is not a 32-bit PowerPC Mach-O (no thin or fat cputype-18 slice); this PPC analysis cannot inventory it. Choose a PowerPC specimen.",
            (role != nil ? role : @"specimen"), path]);
}

/* G5C16 O-13 (amend-provenance §4.2): one refusal per analyser failure class; the model code and the host
 * provenance code are literals at the call site.  failureClass 0 on a failed analysis is a producer defect. */
static NSDictionary *PCBLEXDyldFailureRefusal(int failureClass, NSString *inputCode, NSString *provenanceCode,
                                              NSString *message, NSString *container)
{
    NSDictionary *facts = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithInt:failureClass], @"failure_class",
        (inputCode != nil ? inputCode : @""), @"site_code",
        ([container isKindOfClass:[NSString class]] ? container : @""), @"path", nil];
    switch (failureClass) {
    case PC_DYLD_FAIL_INPUT:
        return PCBLEXModelRefusal(inputCode, PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, message);
    case PC_DYLD_FAIL_INPUT_IO:
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, message, facts);
    case PC_DYLD_FAIL_OUTPUT_IO:
        return PCBLEXHostFault(provenanceCode, @"DYLD_ANALYSIS_OUTPUT_DURABLE", facts, message);
    case PC_DYLD_FAIL_ALLOCATION:
        return PCBLEXHostFault(@"DYLD_ANALYSIS_HOST_RESOURCE_FAILED", @"DYLD_ANALYSIS_BOUNDED_ALLOCATION", facts, message);
    default:
        return PCBLEXHostFault(@"REFUSAL_PROVENANCE_MISSING", @"REFUSAL_PROVENANCE_MISSING", facts,
            @"The dyld analyser failed without declaring which side failed.");
    }
}

/* Task exit statuses must be representable whole integers.  NSNumber's
 * intValue silently truncates fractional and out-of-range values to success. */
static BOOL PCBLEXTaskExitStatus(id value, int *status)
{
    if (![value isKindOfClass:[NSNumber class]]) return NO;
    double number=[value doubleValue];
    if (!(number >= (double)INT_MIN && number <= (double)INT_MAX)) return NO;
    int converted=(int)number;
    if ((double)converted != number) return NO;
    if (status != NULL) *status=converted;
    return YES;
}

static BOOL PCBLEXTaskSucceeded(NSDictionary *task)
{
    int status;
    return PCBLEXTaskExitStatus([task objectForKey:@"exit_status"], &status) && status==0;
}

/* The first task result of two whose ok is NO (or the second when neither is) - for an inventory measured by two runs. */
static NSDictionary *PCBLEXFailedTaskOf(NSDictionary *first, NSDictionary *second)
{
    if ([first isKindOfClass:[NSDictionary class]] && [[first objectForKey:@"ok"] isKindOfClass:[NSNumber class]] &&
        ![[first objectForKey:@"ok"] boolValue]) return first;
    if ([second isKindOfClass:[NSDictionary class]] && [[second objectForKey:@"ok"] isKindOfClass:[NSNumber class]] &&
        ![[second objectForKey:@"ok"] boolValue]) return second;
    if (!PCBLEXTaskSucceeded(first))
        return first;
    return second;
}

/* Rule NM after the run: a task result whose ok is NO (launch, termination, cancellation, timeout, capture) is returned
 * unchanged (R-PROP); a PPC file on which nm exited non-zero or produced no decodable inventory is the site's own
 * ENVIRONMENT code (R-ENV: no host fact separates the material from the tool). */
static NSDictionary *PCBLEXNMFailureRefusal(NSString *environmentCode, NSDictionary *taskResult, NSString *path, NSString *message)
{
    if ([taskResult isKindOfClass:[NSDictionary class]] && [[taskResult objectForKey:@"ok"] isKindOfClass:[NSNumber class]] &&
        ![[taskResult objectForKey:@"ok"] boolValue])
        return taskResult;
    return PCBLEXEnvironmentRefusal(environmentCode, PC_DISP_SCIENTIFIC, message,
        [NSDictionary dictionaryWithObjectsAndKeys:
            ([path isKindOfClass:[NSString class]] ? path : @""), @"path",
            ([[taskResult objectForKey:@"exit_status"] isKindOfClass:[NSNumber class]] ? [taskResult objectForKey:@"exit_status"] : [NSNull null]), @"exit_status",
            nil]);
}

/*
 * Drain one non-blocking child-output descriptor until it would block or
 * reaches EOF.  deliberately multiplexes stdout and stderr while the
 * child is alive so neither pipe can fill while Pantheon waits for the other.
 */

/* W1-09-004: the A5 facts a licence refusal carries for the model (the user must decide; not a model error) */
static NSDictionary *PCBLEXLicenceUserActionFacts(void)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"user_authorization_required",
        @"A5_USER_AUTHORITY", @"refusal_authority",
        @"The user did not authorise accepting this disk image's licence. Only the user can accept it (at the licence prompt, or by turning on automatic acceptance in Preferences); ask the user if the image is needed.", @"user_action",
        nil];
}

static BOOL PCBLEXDataContainsDiskImageLicencePrompt(NSData *stdoutData, NSData *stderrData)
{
    NSArray *streams = [NSArray arrayWithObjects:
        (stdoutData != nil ? stdoutData : [NSData data]),
        (stderrData != nil ? stderrData : [NSData data]), nil];
    NSEnumerator *enumerator = [streams objectEnumerator];
    NSData *data = nil;
    while ((data = [enumerator nextObject]) != nil) {
        NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
        if (text == nil)
            text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
        if (text != nil && [[text lowercaseString] rangeOfString:@"agree y/n?"].location != NSNotFound)
            return YES;
    }
    return NO;
}

static NSData *PCBLEXHdiutilPropertyListData(NSData *stdoutData)
{
    if (![stdoutData isKindOfClass:[NSData class]] || [stdoutData length] == 0U)
        return stdoutData;
    NSString *text = [[[NSString alloc] initWithData:stdoutData encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil)
        text = [[[NSString alloc] initWithData:stdoutData encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text != nil) {
        NSRange xml = [text rangeOfString:@"<?xml"];
        if (xml.location != NSNotFound) {
            NSString *plistText = [text substringFromIndex:xml.location];
            NSData *plistData = [plistText dataUsingEncoding:NSUTF8StringEncoding];
            if ([plistData length] > 0U) return plistData;
        }
    }
    return stdoutData;
}

static BOOL PCBLEXSafeMountedMemberName(NSString *name)
{
    if (![name isKindOfClass:[NSString class]] || [name length] == 0U || [name hasPrefix:@"/"])
        return NO;
    NSArray *components = [name pathComponents];
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@"."] || [component isEqualToString:@".."] || [component length] == 0U)
            return NO;
    }
    return YES;
}

static BOOL PCBLEXValidAuditString(NSString *value)
{
    return ([value isKindOfClass:[NSString class]] &&
            [[value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] > 0);
}

static BOOL PCBLEXValidOwnedName(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *name=(NSString *)value;
    return (![name hasPrefix:@"."] && ![name isEqualToString:@"."] && ![name isEqualToString:@".."] &&
            [[name lastPathComponent] isEqualToString:name]);
}

static NSString *PCBLEXTrustedDirectoryRoot(NSString *path, BOOL createIfMissing)
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    NSFileManager *fm=[NSFileManager defaultManager];
    BOOL isDirectory=NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDirectory]) {
        if (!createIfMissing || ![fm createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:NULL])
            return nil;
        OSAtomicIncrement32((int32_t *)&PCBLEXDirectoriesCreatedCount);   /* G5C16 S5: directory creation counter */
    } else if (!isDirectory) {
        return nil;
    }
    NSString *resolved=[[[path stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSDictionary *attributes=[fm fileAttributesAtPath:resolved traverseLink:NO];
    return ([[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory] ? resolved : nil);
}

static NSString *PCBLEXOwnedDirectoryChild(NSString *parent, NSString *name, BOOL createIfMissing)
{
    if (![parent isKindOfClass:[NSString class]] || [parent length] == 0U || !PCBLEXValidOwnedName(name)) return nil;
    NSFileManager *fm=[NSFileManager defaultManager];
    NSDictionary *parentAttributes=[fm fileAttributesAtPath:parent traverseLink:NO];
    if (![[parentAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedParent=[[[parent stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *candidate=[[resolvedParent stringByAppendingPathComponent:name] stringByStandardizingPath];
    NSDictionary *attributes=[fm fileAttributesAtPath:candidate traverseLink:NO];
    if (attributes==nil && createIfMissing) {
        if (![fm createDirectoryAtPath:candidate attributes:nil]) return nil;
        OSAtomicIncrement32((int32_t *)&PCBLEXDirectoriesCreatedCount);   /* G5C16 S5: directory creation counter */
        attributes=[fm fileAttributesAtPath:candidate traverseLink:NO];
    }
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedCandidate=[[[candidate stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=[resolvedParent hasSuffix:@"/"] ? resolvedParent : [resolvedParent stringByAppendingString:@"/"];
    if (![resolvedCandidate hasPrefix:prefix] || ![[resolvedCandidate lastPathComponent] isEqualToString:name]) return nil;
    return resolvedCandidate;
}

/* A scientific output's canonical ID is its owned directory's name. A
 * successful C owner claim atomically creates that directory; this bridge
 * verifies the same owned path without creating a second identity. */
static NSString *PCBLEXMintOwnedOutputContainer(NSString *root, NSString *prefix)
{
    char identifier[PC_CANONICAL_ID_CAP];
    NSString *ownedRoot, *name;
    if (![prefix isKindOfClass:[NSString class]]) return nil;
    ownedRoot=PCBLEXTrustedDirectoryRoot(root,NO);
    if (ownedRoot==nil) return nil;
    if (pc_id_mint_output_directory([prefix UTF8String],
             [ownedRoot fileSystemRepresentation],identifier,sizeof(identifier))!=PC_ID_MINT_OK)
        return nil;
    OSAtomicIncrement32((int32_t *)&PCBLEXDirectoriesCreatedCount);
    name=[NSString stringWithUTF8String:identifier];
    return PCBLEXOwnedDirectoryChild(ownedRoot,name,NO);
}

static NSString *PCBLEXOwnedRegularChild(NSString *root, NSString *name, BOOL allowMissing)
{
    if (!PCBLEXValidOwnedName(name)) return nil;
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static BOOL PCBLEXPathIsBroadSearchRoot(NSString *canonicalPath)
{
    if (![canonicalPath isKindOfClass:[NSString class]] || [canonicalPath length] == 0)
        return YES;

    NSArray *components = [canonicalPath pathComponents];
    /* '/', '/Volumes', '/Users' and '/Users/name' are broad discovery roots. */
    return ([components count] <= 3U);
}


/* Rev5 wave 2 (W2P8-03): the surrogate-safe cut (the form PCStringPrefixPreservingCharacters and PCWorkspace use).  -substringToIndex:
 * counts UTF-16 units, so a cut inside a surrogate pair left a lone surrogate, which has no UTF-8 form and made the JSON
 * request or the ledger write fail as a whole.  The prefix ends at a composed-character boundary. */
static NSString *PCBLEXPrefixPreservingCharacters(NSString *s, NSUInteger max)
{
    if (![s isKindOfClass:[NSString class]] || [s length] <= max) return s;
    return [s substringToIndex:[s rangeOfComposedCharacterSequenceAtIndex:max].location];
}

static NSString *PCBLEXHashData(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static NSString *PCBLEXHashString(NSString *value)
{
    if (![value isKindOfClass:[NSString class]]) value = @"";
    return PCBLEXHashData([value dataUsingEncoding:NSUTF8StringEncoding]);
}


/* The named files were written, but their present identity is not established. */
static NSDictionary *PCBLEXReportIdentityFailure(NSString *code, NSString *invariant, NSString *operation,
                                                  NSArray *writtenPaths, NSDictionary *observations)
{
    NSMutableDictionary *diagnostic=[NSMutableDictionary dictionaryWithDictionary:observations];
    for (NSString *key in observations) {
        id value=[observations objectForKey:key];
        if ([value isKindOfClass:[NSArray class]]) {
            NSMutableArray *examples=[NSMutableArray array]; BOOL clipped=([(NSArray *)value count]>8U);
            for (id item in value) {
                if ([examples count]>=8U) break;
                NSString *description=[item description];
                if ([description length]>256U) clipped=YES;
                [examples addObject:PCBLEXPrefixPreservingCharacters(description,256U)];
            }
            [diagnostic setObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:[value count]],@"count",
                examples,@"examples",[NSNumber numberWithBool:clipped],@"examples_truncated",nil] forKey:key];
        }
    }
    NSString *text=[observations objectForKey:@"report_text"];
    if ([text isKindOfClass:[NSString class]]) {
        [diagnostic setObject:[NSNumber numberWithUnsignedInteger:[text length]] forKey:@"report_text_original_characters"];
        [diagnostic setObject:[NSNumber numberWithBool:([text length]>2048U)] forKey:@"report_text_truncated"];
        if ([text length]>2048U) [diagnostic setObject:PCBLEXPrefixPreservingCharacters(text,2048U) forKey:@"report_text"];
    }
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:operation,@"stage",writtenPaths,@"written_paths",
        @"WRITTEN_CURRENT_IDENTITY_UNAVAILABLE",@"written_paths_status",nil];
    NSDictionary *failure=PCRefusalHostWithMutation(@"EXTERNAL_EVIDENCE",code,invariant,facts,PC_MUT_UNKNOWN,nil,
        @"The analysis completed, but its report could not be rebound; observations are unretained diagnostics.");
    return PCRefusalWithExtras(failure,[NSDictionary dictionaryWithObjectsAndKeys:
        diagnostic,@"unretained_diagnostic",@"COMPUTED_UNRETAINED",@"diagnostic_status",nil]);
}

/* R2 F-READ: an Info.plist read through the shared reader (unbounded, as before), reporting why it failed; a file that reads but
 * does not parse as a dictionary is the model's (NOT_REGULAR).  failure may be NULL. */
static NSDictionary *PCBLEXReadBoundDictionaryPropertyListFailure(NSString *path, PCBLEXHashFailure *failure)
{
    PCBLEXHashFailure readFailure = PCBLEXHashFailureNone;
    NSData *data = PCBFRReadData(path, 0ULL, 0ULL, 0ULL, NO, NULL, NULL, &readFailure);
    /* No requested range or maximum: OVER_LIMIT here is host representability. */
    if (readFailure == PC_BFR_OVER_LIMIT) readFailure = PC_BFR_HOST_SIZE_LIMIT;
    id value = nil;
    if (data != nil)
        value = [NSPropertyListSerialization propertyListFromData:data
            mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (failure != NULL)
        *failure = (data == nil ? readFailure : ([value isKindOfClass:[NSDictionary class]] ? PCBLEXHashFailureNone : PCBLEXHashFailureNotRegular));
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static NSDictionary *PCBLEXReadBoundDictionaryPropertyList(NSString *path)
{
    return PCBLEXReadBoundDictionaryPropertyListFailure(path, NULL);
}

/* The shared reader reports why a bounded whole-file read failed; each caller owns the meaning of its bound. */
static NSData *PCBLEXReadBoundRegularFileWithLimitFailure(NSString *path, unsigned long long maximumLength,
                                                          PCBLEXHashFailure *failure)
{
    return PCBFRReadData(path, 0ULL, 0ULL, maximumLength, NO, NULL, NULL, failure);
}

static NSData *PCBLEXReadBoundRegularFileWithLimit(NSString *path, unsigned long long maximumLength)
{
    return PCBLEXReadBoundRegularFileWithLimitFailure(path, maximumLength, NULL);
}

static NSString *PCBLEXReadBoundUTF8TextWithLimit(NSString *path, unsigned long long maximumLength)
{
    NSData *data = PCBLEXReadBoundRegularFileWithLimit(path, maximumLength);
    if (data == nil) return nil;
    return [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
}

static NSDictionary *PCBLEXReadCoverageDictionaryPropertyList(NSString *path)
{
    /* Coverage walks user-selected finite corpora and must not allow an
       arbitrarily large file named Info.plist to become an allocation attack.
       Oversize metadata is treated as unsearched material by the caller. */
    NSData *data = PCBLEXReadBoundRegularFileWithLimit(path, 32ULL * 1024ULL * 1024ULL);
    if (data == nil) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static NSFileHandle *PCBLEXOpenExclusiveIndexHandle(NSString *path)
{
    struct stat opened;
    int descriptor;
    NSFileHandle *handle;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    descriptor=open([path fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL,0600);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        close(descriptor);
        return nil;
    }
    handle = [[NSFileHandle alloc] initWithFileDescriptor:descriptor closeOnDealloc:YES];
    if (handle == nil) { close(descriptor); return nil; }
    return [handle autorelease];
}

/* PERF-1: one directory read for binary_lab_external_find. Returns the names in readdir order (as
 * contentsOfDirectoryAtPath: did) and appends each entry's d_type to types, so the traversal needs no
 * per-entry attribute dictionary. A name that cannot be decoded is returned as NSNull (an entry error).
 * nil means the directory could not be opened or read: an unreadable directory, as before. */
/* PERF-5: "/Volumes/Name 1" and "/Volumes/Name" share the base name "Name" (the system appends " <n>" on a name clash). */
static NSString *PCBLEXVolumeBaseName(NSString *volumeName)
{
    if (![volumeName isKindOfClass:[NSString class]]) return nil;
    NSRange space=[volumeName rangeOfString:@" " options:NSBackwardsSearch];
    if (space.location!=NSNotFound && space.location>0U && space.location+1U<[volumeName length]) {
        NSString *suffix=[volumeName substringFromIndex:space.location+1U];
        if ([suffix rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location==NSNotFound) return [volumeName substringToIndex:space.location];
    }
    return volumeName;
}

static NSArray *PCBLEXFindDirectoryEntries(NSString *directoryPath, NSString *root, NSString *resolvedRoot, NSMutableData *types)
{
    if (resolvedRoot==nil || ![directoryPath hasPrefix:root]) return nil;
    NSString *suffix=[directoryPath substringFromIndex:[root length]];
    NSString *expected=([root isEqualToString:@"/"] ? [resolvedRoot stringByAppendingPathComponent:suffix] : [resolvedRoot stringByAppendingString:suffix]);
    const char *expectedFS=[expected fileSystemRepresentation];
    if (expectedFS==NULL) return nil;
    const char *path=NULL; @try { path=[directoryPath fileSystemRepresentation]; } @catch (NSException *exception) { (void)exception; path=NULL; }
    struct stat named, opened, namedAfter; char resolved[MAXPATHLEN];
    if (path==NULL || lstat(path,&named)!=0 || !S_ISDIR(named.st_mode)) return nil;
    DIR *directory=opendir(path);
    if (directory==NULL) return nil;
    /* A queued path may have been replaced after its directory entry was read.
     * Verify both the opened object and its resolved path before reading it. */
    if (fstat(dirfd(directory),&opened)!=0 || !S_ISDIR(opened.st_mode) ||
        named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino ||
        fcntl(dirfd(directory),F_GETPATH,resolved)!=0 || strcmp(expectedFS,resolved)!=0 ||
        lstat(path,&namedAfter)!=0 || !S_ISDIR(namedAfter.st_mode) ||
        namedAfter.st_dev!=opened.st_dev || namedAfter.st_ino!=opened.st_ino) {
        (void)closedir(directory); return nil;
    }
    NSFileManager *fileManager=[NSFileManager defaultManager];
    NSMutableArray *names=[NSMutableArray array]; struct dirent *entry; BOOL failed=NO;
    for (;;) {
        errno=0; entry=readdir(directory);
        if (entry==NULL) { failed=(errno!=0); break; }
        if (strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0) continue;
        NSString *name=nil; @try { name=[fileManager stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)]; } @catch (NSException *exception) { (void)exception; name=nil; }
        unsigned char type=(unsigned char)entry->d_type;
        [names addObject:(name!=nil ? (id)name : (id)[NSNull null])]; [types appendBytes:&type length:1U];
    }
    /* Discard the listing if the held directory moved or its name was rebound
     * during enumeration; never publish entries from an escaped directory. */
    if (fcntl(dirfd(directory),F_GETPATH,resolved)!=0 || strcmp(expectedFS,resolved)!=0 ||
        lstat(path,&namedAfter)!=0 || !S_ISDIR(namedAfter.st_mode) ||
        namedAfter.st_dev!=opened.st_dev || namedAfter.st_ino!=opened.st_ino) failed=YES;
    (void)closedir(directory);
    return (failed ? nil : names);
}

static BOOL PCBLEXFlushIndexBuffer(NSFileHandle *handle, NSMutableString *buffer)
{
    if (handle == nil || buffer == nil) return NO;
    if ([buffer length] == 0U) return YES;
    NSData *data = [buffer dataUsingEncoding:NSUTF8StringEncoding];
    if (data == nil) return NO;
    @try { [handle writeData:data]; }
    @catch (NSException *exception) { (void)exception; return NO; }
    [buffer setString:@""];
    return YES;
}

/* D-01/D-02 (W1-09-021 family): a domain index is the list of every entry the traversal could reach.  It is exhaustive only when
 * nothing was skipped: no directory was unlistable, no entry's attributes failed, and no remote mount was passed over.  A record
 * that lacks the counts is not known to be exhaustive.  A non-exhaustive index stays reusable, but every reuse says what was
 * not searched (unreadable_directories, entry_errors, remote_filesystems_skipped) and scopes its negative accordingly. */
static BOOL PCBLEXDomainIndexRecordIsExhaustive(NSDictionary *record)
{
    NSArray *keys = [NSArray arrayWithObjects:@"unreadable_directories",@"entry_errors",@"remote_filesystems_skipped",nil];
    NSEnumerator *enumerator = [keys objectEnumerator];
    NSString *key = nil;
    id declared = nil;
    if (![record isKindOfClass:[NSDictionary class]]) return NO;
    /* V58: a record that already says it is not exhaustive (an index reused from one whose counts were unknown) stays so */
    declared = [record objectForKey:@"domain_index_exhaustive"];
    if ([declared isKindOfClass:[NSNumber class]] && ![(NSNumber *)declared boolValue]) return NO;
    while ((key = [enumerator nextObject]) != nil) {
        id value = [record objectForKey:key];
        if (![value isKindOfClass:[NSNumber class]] || [(NSNumber *)value unsignedIntValue] != 0U) return NO;
    }
    return YES;
}

/* V58 (D-01/D-02): a reuse record becomes the next reuse's source (-completeDomainIndexRecordForRoot: selects the latest complete
 * record), so it must carry the disclosure exactly: a count is copied only when the source holds it (writing an unknown count as 0
 * turned "not known exhaustive" into exhaustive on the second reuse of a Rev5 record), and domain_index_exhaustive is the source's. */
static void PCBLEXCarryDomainIndexDisclosure(NSDictionary *source, NSMutableDictionary *reuse)
{
    NSArray *keys = [NSArray arrayWithObjects:@"unreadable_directories",@"entry_errors",@"remote_filesystems_skipped",nil];
    NSEnumerator *enumerator = [keys objectEnumerator];
    NSString *key = nil;
    while ((key = [enumerator nextObject]) != nil) {
        id value = ([source isKindOfClass:[NSDictionary class]] ? [source objectForKey:key] : nil);
        if ([value isKindOfClass:[NSNumber class]]) [reuse setObject:value forKey:key];
        else [reuse removeObjectForKey:key];
    }
    [reuse setObject:[NSNumber numberWithBool:PCBLEXDomainIndexRecordIsExhaustive(source)] forKey:@"domain_index_exhaustive"];
    if ([[source objectForKey:@"domain_index_sha256"] isKindOfClass:[NSString class]])
        [reuse setObject:[source objectForKey:@"domain_index_sha256"] forKey:@"domain_index_sha256"];
}

static void PCBLEXCloseIndexHandle(NSFileHandle *handle, NSString *partialPath, BOOL removePartial)
{
    if (handle != nil) {
        @try { [handle closeFile]; }
        @catch (NSException *exception) { (void)exception; }
    }
    if (removePartial && [partialPath length] > 0U)
        [[NSFileManager defaultManager] removeItemAtPath:partialPath error:NULL];
}

/* Structured tool observations must not treat diagnostic stderr as stdout. */
static NSString *PCBLEXTaskStdoutText(NSDictionary *taskResult)
{
    id data=([taskResult isKindOfClass:[NSDictionary class]]?[taskResult objectForKey:@"stdout_data"]:nil);
    if (![data isKindOfClass:[NSData class]]) return nil;
    NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text==nil) text=[[[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] autorelease];
    return text;
}

static NSString *PCBLEXTaskText(NSDictionary *taskResult)
{
    if (![taskResult isKindOfClass:[NSDictionary class]]) return @"";
    NSMutableString *text = [NSMutableString string];
    id stdoutData = [taskResult objectForKey:@"stdout_data"];
    if ([stdoutData isKindOfClass:[NSData class]]) {
        NSString *stdoutText = [[[NSString alloc] initWithData:stdoutData encoding:NSUTF8StringEncoding] autorelease];
        if (stdoutText == nil) stdoutText = [[[NSString alloc] initWithData:stdoutData encoding:NSISOLatin1StringEncoding] autorelease];
        if (stdoutText != nil) [text appendString:stdoutText];
    }
    id stderrValue = [taskResult objectForKey:@"stderr"];
    if ([stderrValue isKindOfClass:[NSString class]] && [stderrValue length] > 0U) {
        if ([text length] > 0U) [text appendString:@"\n"];
        [text appendString:stderrValue];
    }
    if ([text length] == 0U && [[taskResult objectForKey:@"error"] isKindOfClass:[NSString class]])
        [text appendString:[taskResult objectForKey:@"error"]];
    return text;
}

/* HOST_TOOL_INVENTORY: a symbol inventory is a measurement only
 * when the host tool ran and exited 0.  Symbols come from STDOUT alone; stderr
 * carries diagnostics (paths, warnings) whose "_"-prefixed tokens are not
 * symbols.  A failed inventory yields nil so no caller can turn it into an
 * empty "no symbols" / "all symbols missing" result. */
/* Select once: a present or uninspectable Contents layout cannot fall back
 * to unrelated root metadata. The selected path is retained for rechecks. */
static NSString *PCBLEXKextInfoPath(NSString *bundle)
{
    NSString *contents=[bundle stringByAppendingPathComponent:@"Contents"];
    struct stat st;
    if (lstat([contents fileSystemRepresentation],&st)==0 || errno!=ENOENT)
        return [contents stringByAppendingPathComponent:@"Info.plist"];
    return [bundle stringByAppendingPathComponent:@"Info.plist"];
}

static NSString *PCBLEXKextExecutableDirectory(NSString *bundle, NSString *infoPath)
{
    NSString *directory=[infoPath stringByDeletingLastPathComponent];
    return [directory isEqualToString:bundle] ? bundle : [directory stringByAppendingPathComponent:@"MacOS"];
}

static NSArray *PCBLEXSymbolTokensFromText(NSString *text);
static NSArray *PCBLEXNMSymbolNamesFromText(NSString *text);
static NSArray *PCBLEXSortedUniqueStrings(NSArray *values);
static NSArray *PCBLEXSymbolInventoryFromTask(NSDictionary *taskResult)
{
    id exitValue;
    id stdoutData;
    NSString *text;
    if (![taskResult isKindOfClass:[NSDictionary class]]) return nil;
    exitValue = [taskResult objectForKey:@"exit_status"];
    int exitStatus;
    if (!PCBLEXTaskExitStatus(exitValue, &exitStatus) || exitStatus != 0) return nil;
    stdoutData = [taskResult objectForKey:@"stdout_data"];
    if (![stdoutData isKindOfClass:[NSData class]]) return nil;
    text = [[[NSString alloc] initWithData:stdoutData encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:stdoutData encoding:NSISOLatin1StringEncoding] autorelease];
    if (text == nil) return nil;
    return PCBLEXSortedUniqueStrings(PCBLEXNMSymbolNamesFromText(text));
}

static NSArray *PCBLEXNonEmptyWhitespaceTokens(NSString *line)
{
    if (![line isKindOfClass:[NSString class]]) return [NSArray array];
    NSArray *parts=[line componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSMutableArray *tokens=[NSMutableArray array];
    NSEnumerator *enumerator=[parts objectEnumerator];
    NSString *part=nil;
    while ((part=[enumerator nextObject])!=nil)
        if ([part length]>0U) [tokens addObject:part];
    return tokens;
}

/* nm output is a record format, not free text: annotations on indirect
 * symbols are not additional symbol-table entries. */
static NSArray *PCBLEXNMSymbolNamesFromText(NSString *text)
{
    NSMutableArray *names=[NSMutableArray array];
    NSCharacterSet *notHex=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet];
    NSCharacterSet *notName=[[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.$"] invertedSet];
    for (NSString *line in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSArray *parts=PCBLEXNonEmptyWhitespaceTokens(line);
        NSString *name=nil, *type=nil;
        NSUInteger baseCount=0U;
        if ([parts count]==1U) { name=[parts objectAtIndex:0U]; baseCount=1U; }
        else if ([parts count]>=2U && [[parts objectAtIndex:0U] length]==1U) { type=[parts objectAtIndex:0U]; name=[parts objectAtIndex:1U]; baseCount=2U; }
        else if ([parts count]>=3U && [[parts objectAtIndex:0U] rangeOfCharacterFromSet:notHex].location==NSNotFound) { type=[parts objectAtIndex:1U]; name=[parts objectAtIndex:2U]; baseCount=3U; }
        if (type!=nil && ([type length]!=1U || ![[NSCharacterSet letterCharacterSet] characterIsMember:[type characterAtIndex:0U]])) continue;
        if ([parts count]>baseCount) {
            BOOL indirect=([type caseInsensitiveCompare:@"I"]==NSOrderedSame && [parts count]==baseCount+3U && [[parts objectAtIndex:baseCount] isEqualToString:@"(indirect"] && [[parts objectAtIndex:baseCount+1U] isEqualToString:@"for"] && [[parts lastObject] hasSuffix:@")"]);
            BOOL weak=([parts count]==baseCount+2U && [[parts objectAtIndex:baseCount] isEqualToString:@"(weak"] && ([[parts lastObject] isEqualToString:@"external)"] || [[parts lastObject] isEqualToString:@"reference)"]));
            if (!indirect && !weak) continue;
        }
        if ([name hasPrefix:@"_"] && [name length]>1U && [name rangeOfCharacterFromSet:notName].location==NSNotFound) [names addObject:name];
    }
    return names;
}

/* W1-09-015: an option is supported only when the help text lists it as its own token ("-n" or "-n,"), never because
 * "-n" occurs inside another word such as "-no-caches" or "--nothing". */
static BOOL PCBLEXHelpListsOption(NSString *help, NSString *option)
{
    NSCharacterSet *separators;
    NSEnumerator *enumerator;
    NSString *token;
    if (![help isKindOfClass:[NSString class]] || ![option isKindOfClass:[NSString class]] || [option length] == 0U) return NO;
    separators = [NSCharacterSet characterSetWithCharactersInString:@" \t\r\n,;|[]()<>="];
    enumerator = [[help componentsSeparatedByCharactersInSet:separators] objectEnumerator];
    while ((token = [enumerator nextObject]) != nil)
        if ([token isEqualToString:option]) return YES;
    return NO;
}

static NSString *PCBLEXRawAttachDeviceForPartitionType(NSString *text, NSString *partitionType, BOOL wholeDiskOnly)
{
    if (![text isKindOfClass:[NSString class]] || ![partitionType isKindOfClass:[NSString class]]) return nil;
    NSEnumerator *lineEnumerator=[[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] objectEnumerator];
    NSString *line=nil;
    while ((line=[lineEnumerator nextObject])!=nil) {
        NSArray *tokens=PCBLEXNonEmptyWhitespaceTokens(line);
        if ([tokens count]<2U) continue;
        NSString *device=[tokens objectAtIndex:0];
        if (![device hasPrefix:@"/dev/disk"]) continue;
        BOOL typeFound=NO;
        NSEnumerator *tokenEnumerator=[tokens objectEnumerator];
        NSString *token=nil;
        while ((token=[tokenEnumerator nextObject])!=nil)
            if ([token isEqualToString:partitionType]) { typeFound=YES; break; }
        if (!typeFound) continue;
        if (wholeDiskOnly) {
            NSString *suffix=[device substringFromIndex:[@"/dev/disk" length]];
            if ([suffix rangeOfString:@"s"].location!=NSNotFound) continue;
        }
        return device;
    }
    return nil;
}

/* Exact disk identity, with optional numeric slice components; disk42 is
 * not the parent of disk420 or of a malformed device name. */
static BOOL PCBLEXDeviceBelongsToWhole(NSString *device, NSString *whole)
{
    if (![device isKindOfClass:[NSString class]] || ![whole isKindOfClass:[NSString class]]) return NO;
    if ([device isEqual:whole]) return YES;
    if (![device hasPrefix:[whole stringByAppendingString:@"s"]]) return NO;
    NSString *tail=[device substringFromIndex:[whole length]];
    NSCharacterSet *nonDigits=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    NSArray *parts=[tail componentsSeparatedByString:@"s"];
    if ([parts count]<2U || [[parts objectAtIndex:0] length]!=0U) return NO;
    for (NSUInteger i=1;i<[parts count];i++) {
        NSString *part=[parts objectAtIndex:i];
        if ([part length]==0U || [part rangeOfCharacterFromSet:nonDigits].location!=NSNotFound) return NO;
    }
    return YES;
}

/* hdiutil's own completed capture can identify the whole devices reported by
 * this exact attach invocation. Partial or unparseable output proves nothing. */
static NSArray *PCBLEXAttachDevicesFromData(NSData *data, BOOL raw)
{
    if (![data isKindOfClass:[NSData class]] || [data length]==0U) return nil;
    if (raw) {
        NSString *text=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
        NSString *device=PCBLEXRawAttachDeviceForPartitionType(text,@"Apple_partition_scheme",YES);
        if (![device hasPrefix:@"/dev/disk"] || [device length]<=9U ||
            [[device substringFromIndex:9U] rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location!=NSNotFound) return nil;
        return [NSArray arrayWithObject:device];
    }
    id plist=[NSPropertyListSerialization propertyListFromData:PCBLEXHdiutilPropertyListData(data) mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    id entities=([plist isKindOfClass:[NSDictionary class]] ? [plist objectForKey:@"system-entities"] : nil);
    if (![entities isKindOfClass:[NSArray class]]) return nil;
    NSMutableSet *devices=[NSMutableSet set];
    for (id entity in entities) {
        NSString *device=([entity isKindOfClass:[NSDictionary class]] ? [entity objectForKey:@"dev-entry"] : nil);
        if ([device isKindOfClass:[NSString class]] && [device hasPrefix:@"/dev/disk"] && [device length]>9U &&
            [[device substringFromIndex:9U] rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location==NSNotFound) [devices addObject:device];
    }
    return ([devices count]>0U ? [devices allObjects] : nil);
}

static NSString *PCBLEXMountPointForDeviceFromMountOutput(NSString *text, NSString *device)
{
    if (![text isKindOfClass:[NSString class]] || ![device isKindOfClass:[NSString class]]) return nil;
    NSString *prefix=[device stringByAppendingString:@" on "];
    NSEnumerator *lineEnumerator=[[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] objectEnumerator];
    NSString *line=nil;
    while ((line=[lineEnumerator nextObject])!=nil) {
        if (![line hasPrefix:prefix]) continue;
        NSRange options=[line rangeOfString:@" ("];
        if (options.location==NSNotFound || options.location<=[prefix length]) continue;
        NSString *mountPoint=[line substringWithRange:NSMakeRange([prefix length],options.location-[prefix length])];
        if ([mountPoint hasPrefix:@"/"] && [mountPoint length]>1U) return mountPoint;
    }
    return nil;
}

static BOOL PCBLEXMountOutputConfirmsReadOnly(NSString *text, NSString *device, NSString *mountPoint)
{
    if (![text isKindOfClass:[NSString class]] || ![device isKindOfClass:[NSString class]] || ![mountPoint isKindOfClass:[NSString class]]) return NO;
    NSString *prefix=[NSString stringWithFormat:@"%@ on %@ (",device,mountPoint];
    NSEnumerator *lineEnumerator=[[text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] objectEnumerator];
    NSString *line=nil;
    while ((line=[lineEnumerator nextObject])!=nil) {
        if (![line hasPrefix:prefix]) continue;
        return ([line rangeOfString:@"read-only" options:NSCaseInsensitiveSearch].location!=NSNotFound);
    }
    return NO;
}

/* W1-09-016: no token cap.  A 4096-name cap silently dropped every later symbol (a PPC mach_kernel exports far more), so
 * exports past the cap read as absent and fed conservative_unsatisfied / not-exported conclusions.  The text is already
 * bounded by the helper's capture limit, so the token set is bounded by it too. */
static NSArray *PCBLEXSymbolTokensFromText(NSString *text)
{
    if (![text isKindOfClass:[NSString class]] || [text length] == 0U)
        return [NSArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray *symbols = [NSMutableArray array];
    NSCharacterSet *separators = [[NSCharacterSet characterSetWithCharactersInString:
        @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.$"] invertedSet];
    NSArray *tokens = [text componentsSeparatedByCharactersInSet:separators];
    NSEnumerator *enumerator = [tokens objectEnumerator];
    NSString *token = nil;
    while ((token = [enumerator nextObject]) != nil) {
        if (![token hasPrefix:@"_"] || [token length] < 2U) continue;
        if ([seen containsObject:token]) continue;
        [seen addObject:token];
        [symbols addObject:token];
    }
    return symbols;
}


static NSArray *PCBLEXSortedUniqueStrings(NSArray *values)
{
    NSMutableSet *set = [NSMutableSet set];
    NSEnumerator *enumerator = [values objectEnumerator];
    id value = nil;
    while ((value = [enumerator nextObject]) != nil)
        if ([value isKindOfClass:[NSString class]] && [value length] > 0U) [set addObject:value];
    return [[set allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

static NSString *PCBLEXImageStatIdentity(NSString *path)
{
    struct stat st;
    if (![path isKindOfClass:[NSString class]] || lstat([path fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode) || st.st_size<0) return nil;
    return [NSString stringWithFormat:@"stat:%llu:%llu:%llu:%lld:%ld",(unsigned long long)st.st_dev,(unsigned long long)st.st_ino,(unsigned long long)st.st_size,(long long)st.st_mtimespec.tv_sec,(long)st.st_mtimespec.tv_nsec];
}

static NSArray *PCBLEXStringSetDifference(NSArray *left, NSArray *right)
{
    NSMutableSet *set = [NSMutableSet setWithArray:(left != nil ? left : [NSArray array])];
    [set minusSet:[NSSet setWithArray:(right != nil ? right : [NSArray array])]];
    return [[set allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

static BOOL PCBLEXSystemKPIProvider(NSString *path)
{
    NSArray *parts=[path pathComponents]; NSUInteger i;
    for (i=0U;i+3U<[parts count];i++)
        if ([[parts objectAtIndex:i] isEqual:@"System.kext"] && [[parts objectAtIndex:i+1U] isEqual:@"PlugIns"] && [[[parts objectAtIndex:i+2U] pathExtension] isEqual:@"kext"]) return YES;
    return NO;
}
static void PCBLEXNoteKPIBasis(NSMutableString *report, NSString *path) { if (PCBLEXSystemKPIProvider(path) && [report rangeOfString:@"SYMBOL_BASIS=System.kext KPI global names without undefined subtraction"].location==NSNotFound) [report appendString:@"SYMBOL_BASIS=System.kext KPI global names without undefined subtraction\n"]; }
static NSArray *PCBLEXProviderExports(NSString *path, NSArray *globals, NSArray *undefined)
{ return PCBLEXSystemKPIProvider(path) ? globals : PCBLEXStringSetDifference(globals,undefined); }


static NSArray *PCBLEXStringSetIntersection(NSArray *left, NSArray *right)
{
    NSMutableSet *set = [NSMutableSet setWithArray:(left != nil ? left : [NSArray array])];
    [set intersectSet:[NSSet setWithArray:(right != nil ? right : [NSArray array])]];
    return [[set allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

static NSString *PCBLEXNormalisedSymbolName(NSString *symbol)
{
    if (![symbol isKindOfClass:[NSString class]]) return @"";
    NSString *value = [symbol lowercaseString];
    while ([value hasPrefix:@"_"] && [value length] > 1U) value = [value substringFromIndex:1];
    return value;
}

static double PCBLEXSymbolNameSimilarity(NSString *left, NSString *right)
{
    NSString *a = PCBLEXNormalisedSymbolName(left);
    NSString *b = PCBLEXNormalisedSymbolName(right);
    if ([a length] < 4U || [b length] < 4U) return 0.0;
    if ([a isEqualToString:b]) return 1.0;
    unsigned int minLength = (unsigned int)MIN([a length],[b length]);
    unsigned int maxLength = (unsigned int)MAX([a length],[b length]);
    if (minLength >= 6U && ([a rangeOfString:b].location != NSNotFound || [b rangeOfString:a].location != NSNotFound)) return 0.85;
    unsigned int prefix = 0U, suffix = 0U, i;
    for (i = 0U; i < minLength; i++) { if ([a characterAtIndex:i] != [b characterAtIndex:i]) break; prefix++; }
    for (i = 0U; i < minLength; i++) { if ([a characterAtIndex:([a length]-1U-i)] != [b characterAtIndex:([b length]-1U-i)]) break; suffix++; }
    double best = ((double)MAX(prefix,suffix) / (double)maxLength);
    return (best >= 0.70 ? best : 0.0);
}

static BOOL PCBLEXIsASCIIWhitespace(unichar ch)
{
    return (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n');
}

static BOOL PCBLEXIsHexCharacter(unichar ch)
{
    return ((ch >= '0' && ch <= '9') ||
            (ch >= 'a' && ch <= 'f') ||
            (ch >= 'A' && ch <= 'F'));
}

static NSString *PCBLEXFirstHexTokenFromLine(NSString *line)
{
    if (![line isKindOfClass:[NSString class]] || [line length] == 0U) return @"";
    NSUInteger length = [line length], start = 0U, end = 0U, i = 0U;
    while (start < length && PCBLEXIsASCIIWhitespace([line characterAtIndex:start])) start++;
    if (start >= length) return @"";
    end = start;
    while (end < length && !PCBLEXIsASCIIWhitespace([line characterAtIndex:end])) end++;
    NSString *part = [line substringWithRange:NSMakeRange(start, end - start)];
    NSUInteger candidateStart = 0U;
    if ([part hasPrefix:@"0x"] || [part hasPrefix:@"0X"]) candidateStart = 2U;
    if ([part length] < candidateStart + 4U || [part length] > candidateStart + 16U) return @"";
    for (i = candidateStart; i < [part length]; i++)
        if (!PCBLEXIsHexCharacter([part characterAtIndex:i])) return @"";
    return part;
}

static NSString *PCBLEXFunctionNameFromDisassemblyLine(NSString *line)
{
    if (![line isKindOfClass:[NSString class]] || [line length] < 3U) return nil;
    NSUInteger start = 0U, end = [line length], tokenStart = 0U, i = 0U;
    while (start < end && PCBLEXIsASCIIWhitespace([line characterAtIndex:start])) start++;
    while (end > start && PCBLEXIsASCIIWhitespace([line characterAtIndex:end - 1U])) end--;
    if (end <= start + 1U || [line characterAtIndex:end - 1U] != ':') return nil;
    tokenStart = start;
    i = end - 1U;
    while (i > start) {
        unichar ch = [line characterAtIndex:i - 1U];
        if (ch == ' ' || ch == '\t') { tokenStart = i; break; }
        i--;
    }
    if (tokenStart >= end - 1U) return nil;
    NSString *candidate = [line substringWithRange:NSMakeRange(tokenStart, (end - 1U) - tokenStart)];
    if (![candidate hasPrefix:@"_"] || [candidate length] < 2U) return nil;
    return candidate;
}

static BOOL PCBLEXLineContainsWholeSymbol(NSString *line, NSString *symbol, NSCharacterSet *symbolChars)
{
    NSUInteger start=0U, length=[line length];
    while (start < length) {
        NSRange found=[line rangeOfString:symbol options:0 range:NSMakeRange(start,length-start)];
        NSUInteger end;
        if (found.location==NSNotFound) return NO;
        end=NSMaxRange(found);
        if ((found.location==0U || ![symbolChars characterIsMember:[line characterAtIndex:found.location-1U]]) &&
            (end==length || ![symbolChars characterIsMember:[line characterAtIndex:end]])) return YES;
        start=found.location+1U;
    }
    return NO;
}

static void PCBLEXAccumulateReferenceText(NSString *text,
                                          NSArray *symbols,
                                          NSMutableDictionary *entriesBySymbol,
                                          NSString *countKey,
                                          NSString *kind,
                                          BOOL trackFunction)
{
    if (![text isKindOfClass:[NSString class]] || [text length] == 0U ||
        ![symbols isKindOfClass:[NSArray class]] ||
        ![entriesBySymbol isKindOfClass:[NSMutableDictionary class]] ||
        ![countKey isKindOfClass:[NSString class]]) return;

    NSCharacterSet *symbolChars=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.$"];
    NSUInteger position = 0U, textLength = [text length];
    unsigned int linesSincePoolDrain = 0U;
    NSString *currentFunction = nil;
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];

    while (position < textLength) {
        NSUInteger lineStart = 0U, lineEnd = 0U, contentsEnd = 0U;
        [text getLineStart:&lineStart end:&lineEnd contentsEnd:&contentsEnd forRange:NSMakeRange(position, 0U)];
        if (lineEnd <= position) break;

        NSString *line = [text substringWithRange:NSMakeRange(lineStart, contentsEnd - lineStart)];
        if (trackFunction) {
            NSString *functionName = PCBLEXFunctionNameFromDisassemblyLine(line);
            if (functionName != nil) {
                [currentFunction release];
                currentFunction = [functionName copy];
            }
        }

        unsigned int symbolIndex = 0U, symbolCount = (unsigned int)[symbols count];
        for (symbolIndex = 0U; symbolIndex < symbolCount; symbolIndex++) {
            NSString *symbol = [symbols objectAtIndex:symbolIndex];
            if (![symbol isKindOfClass:[NSString class]] || [symbol length] == 0U) continue;
            if (!PCBLEXLineContainsWholeSymbol(line,symbol,symbolChars)) continue;

            NSMutableDictionary *entry = [entriesBySymbol objectForKey:symbol];
            if (![entry isKindOfClass:[NSMutableDictionary class]]) continue;
            unsigned int count = [[entry objectForKey:countKey] unsignedIntValue];
            [entry setObject:[NSNumber numberWithUnsignedInt:(count + 1U)] forKey:countKey];

            NSMutableArray *sites = [entry objectForKey:@"bounded_reference_sites"];
            if ([sites isKindOfClass:[NSMutableArray class]] && [sites count] < 64U) {
                NSMutableDictionary *site = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                    (kind != nil ? kind : @"REFERENCE"), @"kind", nil];
                NSString *bounded = ([line length] > 512U ? PCBLEXPrefixPreservingCharacters(line, 512U) : line);
                [site setObject:bounded forKey:@"line"];
                NSString *address = PCBLEXFirstHexTokenFromLine(line);
                if ([address length] > 0U) [site setObject:address forKey:@"address_text"];
                if (trackFunction && [currentFunction length] > 0U)
                    [site setObject:currentFunction forKey:@"enclosing_function"];
                [sites addObject:site];
            }
        }

        position = lineEnd;
        linesSincePoolDrain++;
        if (linesSincePoolDrain >= 256U && position < textLength) {
            [pool drain];
            pool = [[NSAutoreleasePool alloc] init];
            linesSincePoolDrain = 0U;
        }
    }

    [pool drain];
    [currentFunction release];
}

static NSArray *PCBLEXSegmentSectionNamesFromLoadText(NSString *text)
{
    NSMutableSet *names = [NSMutableSet set];
    if (![text isKindOfClass:[NSString class]] || [text length] == 0U) return [NSArray array];
    NSUInteger position = 0U, textLength = [text length];
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    unsigned int linesSincePoolDrain = 0U;
    while (position < textLength) {
        NSUInteger lineStart = 0U, lineEnd = 0U, contentsEnd = 0U;
        [text getLineStart:&lineStart end:&lineEnd contentsEnd:&contentsEnd forRange:NSMakeRange(position, 0U)];
        if (lineEnd <= position) break;
        NSString *line = [text substringWithRange:NSMakeRange(lineStart, contentsEnd - lineStart)];
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([trimmed hasPrefix:@"segname "] || [trimmed hasPrefix:@"sectname "]) {
            NSUInteger i = 0U, length = [trimmed length];
            while (i < length && !PCBLEXIsASCIIWhitespace([trimmed characterAtIndex:i])) i++;
            NSString *key = [trimmed substringToIndex:i];
            while (i < length && PCBLEXIsASCIIWhitespace([trimmed characterAtIndex:i])) i++;
            NSUInteger valueStart = i;
            while (i < length && !PCBLEXIsASCIIWhitespace([trimmed characterAtIndex:i])) i++;
            if (valueStart < i) {
                NSString *value = [trimmed substringWithRange:NSMakeRange(valueStart, i - valueStart)];
                [names addObject:[NSString stringWithFormat:@"%@=%@", key, value]];
            }
        }
        position = lineEnd;
        linesSincePoolDrain++;
        if (linesSincePoolDrain >= 256U && position < textLength) {
            [pool drain];
            pool = [[NSAutoreleasePool alloc] init];
            linesSincePoolDrain = 0U;
        }
    }
    [pool drain];
    return [[names allObjects] sortedArrayUsingSelector:@selector(compare:)];
}


static unsigned int PCBLEXU32BE(const unsigned char *p)
{
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
           ((unsigned int)p[2] << 8) | (unsigned int)p[3];
}

static unsigned int PCBLEXU32LE(const unsigned char *p)
{
    return ((unsigned int)p[3] << 24) | ((unsigned int)p[2] << 16) |
           ((unsigned int)p[1] << 8) | (unsigned int)p[0];
}

static NSString *PCBLEXArchitectureNameForCPUType(unsigned int cpuType)
{
    if (cpuType == 18U) return @"ppc";
    if (cpuType == 0x01000012U) return @"ppc64";
    if (cpuType == 7U) return @"i386";
    if (cpuType == 0x01000007U) return @"x86_64";
    if (cpuType == 12U) return @"arm";
    if (cpuType == 0x0100000cU) return @"arm64";
    return [NSString stringWithFormat:@"cpu_%u", cpuType];
}

static NSDictionary *PCBLEXMachODescriptorForRegularFile(NSString *path, BOOL *inspectionComplete)
{
    unsigned char header[4096U];
    ssize_t count;
    int fd;
    unsigned int magic, nfat, i, fatEntrySize;
    BOOL little = NO;
    NSMutableArray *architectures = [NSMutableArray array];

    /* A nil descriptor is a valid "not Mach-O" observation only after the
       header was actually read.  Callers performing finite-corpus coverage
       must fail closed on open/read failure rather than silently treating an
       unreadable regular file as a negative result. */
    if (inspectionComplete != NULL) *inspectionComplete = NO;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    fd = open([path fileSystemRepresentation], O_RDONLY);
    if (fd < 0) return nil;
    do { count = read(fd, header, sizeof(header)); } while (count < 0 && errno == EINTR);
    (void)close(fd);
    if (count < 0) return nil;
    if (inspectionComplete != NULL) *inspectionComplete = YES;
    if (count < 8) return nil;

    magic = PCBLEXU32BE(header);
    if (magic == 0xfeedfaceU || magic == 0xfeedfacfU) {
        unsigned int cpu = PCBLEXU32BE(header + 4U);
        [architectures addObject:PCBLEXArchitectureNameForCPUType(cpu)];
    } else if (magic == 0xcefaedfeU || magic == 0xcffaedfeU) {
        unsigned int cpu = PCBLEXU32LE(header + 4U);
        little = YES;
        [architectures addObject:PCBLEXArchitectureNameForCPUType(cpu)];
    } else if (magic == 0xcafebabeU || magic == 0xbebafecaU ||
               magic == 0xcafebabfU || magic == 0xbfbafecaU) {
        BOOL fatLittle = (magic == 0xbebafecaU || magic == 0xbfbafecaU);
        BOOL fat64 = (magic == 0xcafebabfU || magic == 0xbfbafecaU);
        nfat = (fatLittle ? PCBLEXU32LE(header + 4U) : PCBLEXU32BE(header + 4U));
        fatEntrySize = (fat64 ? 32U : 20U);
        if (nfat > 64U || (unsigned long long)8U + ((unsigned long long)nfat * (unsigned long long)fatEntrySize) > (unsigned long long)count)
            return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:YES], @"is_macho",
                [NSString stringWithFormat:@"0x%08x",magic], @"magic",
                [NSArray array], @"architecture_slices",
                [NSNumber numberWithBool:YES], @"fat_header_incomplete", nil];
        for (i = 0U; i < nfat; i++) {
            const unsigned char *entry = header + 8U + (i * fatEntrySize);
            unsigned int cpu = (fatLittle ? PCBLEXU32LE(entry) : PCBLEXU32BE(entry));
            NSString *name = PCBLEXArchitectureNameForCPUType(cpu);
            if (![architectures containsObject:name]) [architectures addObject:name];
        }
    } else {
        return nil;
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"is_macho",
        [NSString stringWithFormat:@"0x%08x",magic], @"magic",
        architectures, @"architecture_slices",
        [NSNumber numberWithBool:little], @"little_endian_thin", nil];
}

static BOOL PCBLEXDataContainsMarker(NSData *haystack, NSData *needle)
{
    const unsigned char *h, *n;
    NSUInteger hl, nl, i, j;
    if (![haystack isKindOfClass:[NSData class]] || ![needle isKindOfClass:[NSData class]]) return NO;
    hl=[haystack length]; nl=[needle length];
    if (nl==0U || hl<nl) return NO;
    h=(const unsigned char *)[haystack bytes]; n=(const unsigned char *)[needle bytes];
    for (i=0U; i+nl<=hl; i++) {
        BOOL equal=YES;
        for (j=0U; j<nl; j++) {
            unsigned char a=h[i+j], b=n[j];
            if (a>='A' && a<='Z') a=(unsigned char)(a-'A'+'a');
            if (b>='A' && b<='Z') b=(unsigned char)(b-'A'+'a');
            if (a!=b) { equal=NO; break; }
        }
        if (equal) return YES;
    }
    return NO;
}

static BOOL PCBLEXScanRegularFileForMarkers(NSString *path, NSArray *markers, NSMutableArray *matchedMarkers)
{
    int fd;
    struct stat before, opened, after;
    NSMutableArray *markerData=[NSMutableArray array];
    NSUInteger maxMarkerLength=0U;
    NSEnumerator *me=[markers objectEnumerator]; NSString *marker=nil;
    while ((marker=[me nextObject])!=nil) {
        NSData *data=[marker dataUsingEncoding:NSUTF8StringEncoding];
        if ([data length]==0U) continue;
        [markerData addObject:data];
        if ([data length]>maxMarkerLength) maxMarkerLength=[data length];
    }
    if ([markerData count]==0U) return YES;
    if (lstat([path fileSystemRepresentation], &before)!=0 || !S_ISREG(before.st_mode)) return NO;
    fd=open([path fileSystemRepresentation],O_RDONLY); if(fd<0) return NO;
    if(fstat(fd,&opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino){(void)close(fd);return NO;}
    NSMutableData *window=[NSMutableData data];
    unsigned char buffer[65536U];
    for (;;) {
        ssize_t count=read(fd,buffer,sizeof(buffer));
        if(count>0){
            [window appendBytes:buffer length:(NSUInteger)count];
            unsigned int index=0U;
            NSEnumerator *de=[markerData objectEnumerator]; NSData *needle=nil;
            while((needle=[de nextObject])!=nil){
                NSString *name=[markers objectAtIndex:index++];
                if(![matchedMarkers containsObject:name] && PCBLEXDataContainsMarker(window,needle)) [matchedMarkers addObject:name];
            }
            if([matchedMarkers count]==[markerData count]) { /* still drain for identity revalidation */ }
            if([window length] > (65536U + maxMarkerLength)) {
                NSUInteger keep=(maxMarkerLength>0U?maxMarkerLength-1U:0U);
                NSData *tail=(keep>0U?[window subdataWithRange:NSMakeRange([window length]-keep,keep)]:[NSData data]);
                [window setData:tail];
            }
            continue;
        }
        if(count==0) break;
        if(errno==EINTR) continue;
        (void)close(fd); return NO;
    }
    if(fstat(fd,&after)!=0 || !S_ISREG(after.st_mode) || opened.st_dev!=after.st_dev || opened.st_ino!=after.st_ino || opened.st_size!=after.st_size){(void)close(fd);return NO;}
    (void)close(fd); return YES;
}

static BOOL PCBLEXPathContainsAlias(NSString *path, NSArray *aliases)
{
    if (![path isKindOfClass:[NSString class]]) return NO;
    NSString *lower=[path lowercaseString];
    NSEnumerator *e=[aliases objectEnumerator]; NSString *alias=nil;
    while((alias=[e nextObject])!=nil) if([lower rangeOfString:[alias lowercaseString]].location!=NSNotFound) return YES;
    return NO;
}

static BOOL PCBLEXIsOpaqueArchiveContainer(NSString *name, BOOL isDirectory)
{
    if (![name isKindOfClass:[NSString class]] || [name length] == 0U) return NO;
    NSString *lower=[name lowercaseString];
    NSString *ext=[lower pathExtension];

    /* Old-style bundle packages are directories and are traversable. Flat
       installer packages and archive/disk-image containers hide descendants
       from an ordinary filesystem walk and therefore keep coverage incomplete
       until separately mounted/expanded into the declared corpus. */
    if (([ext isEqualToString:@"pkg"] || [ext isEqualToString:@"mpkg"]) && !isDirectory) return YES;
    if ([ext isEqualToString:@"sparsebundle"] && isDirectory) return YES;
    if ([ext isEqualToString:@"dmg"] || [ext isEqualToString:@"sparseimage"] ||
        [ext isEqualToString:@"iso"] ||
        [ext isEqualToString:@"zip"] || [ext isEqualToString:@"pax"] ||
        [ext isEqualToString:@"cpio"] || [ext isEqualToString:@"tar"] ||
        [ext isEqualToString:@"tgz"] || [ext isEqualToString:@"tbz"] ||
        [ext isEqualToString:@"gz"] || [ext isEqualToString:@"bz2"] ||
        [ext isEqualToString:@"xz"]) return YES;
    return NO;
}

/* G5C16 rule IC (amend-provenance §4.4.4): the bounded recursive copy that replaces -copyItemAtPath:toPath:error: for
 * imports.  It reports which side failed: SOURCE (lstat/open/read/readlink/opendir of src: the model-chosen material, or
 * the environment under it) or DESTINATION (mkdir/open/write/symlink/sync under the host-owned dst).  Streaming copy with
 * a fixed buffer (no whole-file allocation in this 32-bit process); every copied tree is made durable through the
 * journalled pc_df_sync_* primitives (RD-14 records each as PC_MJ_SYNC).  Bounds: depth 64, 200000 entries. */
typedef enum { PCBLEXCopySideNone = 0, PCBLEXCopySideSource = 1, PCBLEXCopySideDestination = 2 } PCBLEXCopySide;

/* The optional digest is populated only by bytes and metadata observed in this copy. */
static BOOL PCBLEXCopyHashInteger(CC_SHA256_CTX *ctx, unsigned long long value, unsigned int bytes)
{
    unsigned char b[8]; unsigned int i;
    for (i=0U;i<bytes;i++) b[bytes-i-1U]=(unsigned char)(value>>(i*8U));
    return CC_SHA256_Update(ctx,b,bytes)==1;
}

static BOOL PCBLEXCopyNode(const char *src, const char *dst, NSString *relative, unsigned int depth, unsigned int *entries,
                           PCBLEXCopySide *side, int *error, CC_SHA256_CTX *tree, NSString **fileDigest, unsigned long long *fileSize)
{
    struct stat st, after; unsigned char kind; NSData *pathData;
    char buffer[16U * 1024U];
    if (depth > 64U || ++(*entries) > 100000U) { *side=PCBLEXCopySideSource; *error=E2BIG; return NO; }
    if (lstat(src,&st)!=0) { *side=PCBLEXCopySideSource; *error=errno; return NO; }
    kind=(S_ISDIR(st.st_mode)?'D':S_ISREG(st.st_mode)?'F':S_ISLNK(st.st_mode)?'L':0);
    pathData=[relative dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if (kind==0 || pathData==nil) { *side=PCBLEXCopySideSource; *error=EINVAL; return NO; }
    if (tree!=NULL) {
        if (CC_SHA256_Update(tree,&kind,1U)!=1 || !PCBLEXCopyHashInteger(tree,[pathData length],8U) ||
            CC_SHA256_Update(tree,[pathData bytes],(CC_LONG)[pathData length])!=1 || !PCBLEXCopyHashInteger(tree,st.st_mode & 07777U,4U))
            { *side=PCBLEXCopySideSource; *error=EIO; return NO; }
    }
    if (S_ISDIR(st.st_mode)) {
        NSMutableArray *children=[NSMutableArray array]; DIR *directory=opendir(src); struct dirent *entry;
        if (directory==NULL) { *side=PCBLEXCopySideSource; *error=errno; return NO; }
        for (;;) {
            errno=0; entry=readdir(directory);
            if (entry==NULL) { if (errno!=0) { *side=PCBLEXCopySideSource; *error=errno; closedir(directory); return NO; } break; }
            if (strcmp(entry->d_name,".")==0 || strcmp(entry->d_name,"..")==0) continue;
            NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
            if (name==nil || [children count]>=100000U-*entries) { *side=PCBLEXCopySideSource; *error=E2BIG; closedir(directory); return NO; }
            [children addObject:name];
        }
        if (closedir(directory)!=0) { *side=PCBLEXCopySideSource; *error=errno; return NO; }
        if (mkdir(dst,(mode_t)((st.st_mode & 07777) | 0700))!=0) { *side=PCBLEXCopySideDestination; *error=errno; return NO; }
        for (NSString *child in [children sortedArrayUsingSelector:@selector(compare:)]) {
            char childSource[PATH_MAX], childDestination[PATH_MAX];
            const char *name=[child fileSystemRepresentation];
            if (name==NULL || snprintf(childSource,sizeof(childSource),"%s/%s",src,name)>=(int)sizeof(childSource) ||
                snprintf(childDestination,sizeof(childDestination),"%s/%s",dst,name)>=(int)sizeof(childDestination)) {
                *side=PCBLEXCopySideSource; *error=ENAMETOOLONG; return NO;
            }
            NSString *childRelative=([relative isEqual:@"."] ? child : [relative stringByAppendingPathComponent:child]);
            if (!PCBLEXCopyNode(childSource,childDestination,childRelative,depth+1U,entries,side,error,tree,NULL,NULL)) return NO;
        }
    } else if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX+1]; ssize_t length=readlink(src,target,PATH_MAX);
        if (length<0 || length>PATH_MAX) { *side=PCBLEXCopySideSource; *error=errno; return NO; }
        target[length]='\0';
        if (tree!=NULL && (!PCBLEXCopyHashInteger(tree,(unsigned long long)length,8U) || CC_SHA256_Update(tree,target,(CC_LONG)length)!=1))
            { *side=PCBLEXCopySideSource; *error=EIO; return NO; }
        if (symlink(target,dst)!=0) { *side=PCBLEXCopySideDestination; *error=errno; return NO; }
    } else {
        int in=open(src,O_RDONLY|O_NOFOLLOW|O_NONBLOCK), out; CC_SHA256_CTX hash; unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        unsigned long long total=0ULL; char hex[65]; unsigned int i;
        if (in<0 || fstat(in,&after)!=0 || !S_ISREG(after.st_mode) || after.st_dev!=st.st_dev || after.st_ino!=st.st_ino ||
            after.st_mode!=st.st_mode || after.st_size!=st.st_size || after.st_mtime!=st.st_mtime || after.st_nlink!=st.st_nlink) {
            if (in>=0) close(in); *side=PCBLEXCopySideSource; *error=EIO; return NO;
        }
        /* Opening a file can change ctime without changing its identity or contents
         * (including HFS+ relocation). Keep the opened descriptor's observation as
         * the baseline; all later metadata/content checks still apply. */
        st=after;
        out=open(dst,O_WRONLY|O_CREAT|O_EXCL,(mode_t)((st.st_mode & 0777)|0600));
        if (out<0) { *side=PCBLEXCopySideDestination; *error=errno; close(in); return NO; }
        if (CC_SHA256_Init(&hash)!=1) { *side=PCBLEXCopySideSource; *error=EIO; close(in); close(out); return NO; }
        for (;;) {
            ssize_t count=read(in,buffer,sizeof(buffer)), done=0;
            if (count<0 && errno==EINTR) continue;
            if (count<0) { *side=PCBLEXCopySideSource; *error=errno; close(in); close(out); return NO; }
            if (count==0) break;
            total+=(unsigned long long)count; if (CC_SHA256_Update(&hash,buffer,(CC_LONG)count)!=1) { *side=PCBLEXCopySideSource; *error=EIO; close(in); close(out); return NO; }
            while (done<count) { ssize_t n=write(out,buffer+done,(size_t)(count-done));
                if (n<0 && errno==EINTR) continue;
                if (n<=0) { *side=PCBLEXCopySideDestination; *error=errno; close(in); close(out); return NO; }
                done+=n;
            }
        }
        if (fstat(in,&after)!=0 || after.st_dev!=st.st_dev || after.st_ino!=st.st_ino || after.st_mode!=st.st_mode ||
            after.st_size!=st.st_size || after.st_mtime!=st.st_mtime || after.st_ctime!=st.st_ctime || after.st_nlink!=st.st_nlink || total!=(unsigned long long)st.st_size) {
            *side=PCBLEXCopySideSource; *error=EIO; close(in); close(out); return NO;
        }
        int closedIn=close(in), closedOut=close(out);
        if (closedIn!=0 || closedOut!=0 || CC_SHA256_Final(digest,&hash)!=1) { *side=PCBLEXCopySideDestination; *error=EIO; return NO; }
        for (i=0U;i<32U;i++) sprintf(hex+i*2U,"%02x",digest[i]); hex[64]='\0';
        if (tree!=NULL && (!PCBLEXCopyHashInteger(tree,total,8U) || CC_SHA256_Update(tree,hex,64U)!=1))
            { *side=PCBLEXCopySideSource; *error=EIO; return NO; }
        if (fileDigest!=NULL) *fileDigest=[NSString stringWithUTF8String:hex];
        if (fileSize!=NULL) *fileSize=total;
    }
    if (lstat(src,&after)!=0 || after.st_dev!=st.st_dev || after.st_ino!=st.st_ino || after.st_mode!=st.st_mode ||
        after.st_size!=st.st_size || after.st_mtime!=st.st_mtime || after.st_ctime!=st.st_ctime || after.st_nlink!=st.st_nlink) {
        *side=PCBLEXCopySideSource; *error=EIO; return NO;
    }
    return YES;
}

/* D-05 (W1-09-012 reopen): the copy is verified against its source, entry for entry, before it is made durable or retained.
 * A directory import used to be trusted (only a single-file import was hash-compared).  Same type, same name set, same regular
 * file bytes, same symlink target.  A difference is reported as the destination side with PCBLEX_COPY_MISMATCH (a source that
 * changed during the import and a wrong copy are indistinguishable here); an unreadable side keeps its own side and errno. */
#define PCBLEX_COPY_MISMATCH EILSEQ
static BOOL PCBLEXCompareNode(const char *src, const char *dst, unsigned int depth, unsigned int *entries,
                              PCBLEXCopySide *side, int *error)
{
    struct stat ss, ds;
    if (depth > 64U || ++(*entries) > 200000U) { *side = PCBLEXCopySideSource; *error = E2BIG; return NO; }
    if (lstat(src, &ss) != 0) { *side = PCBLEXCopySideSource; *error = errno; return NO; }
    if (lstat(dst, &ds) != 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
    if ((ss.st_mode & S_IFMT) != (ds.st_mode & S_IFMT)) { *side = PCBLEXCopySideDestination; *error = PCBLEX_COPY_MISMATCH; return NO; }
    if (S_ISDIR(ss.st_mode)) {
        unsigned int sourceCount = 0U, destinationCount = 0U, pass;
        for (pass = 0U; pass < 2U; pass++) {
            const char *base = (pass == 0U ? src : dst);
            DIR *directory = opendir(base);
            struct dirent *entry;
            if (directory == NULL) { *side = (pass == 0U ? PCBLEXCopySideSource : PCBLEXCopySideDestination); *error = errno; return NO; }
            for (;;) {
                char childSource[PATH_MAX], childDestination[PATH_MAX];
                errno = 0;
                entry = readdir(directory);
                if (entry == NULL) {
                    if (errno != 0) { *side = (pass == 0U ? PCBLEXCopySideSource : PCBLEXCopySideDestination); *error = errno; (void)closedir(directory); return NO; }
                    break;
                }
                if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
                if (pass == 0U) {
                    sourceCount++;
                    if (snprintf(childSource, sizeof(childSource), "%s/%s", src, entry->d_name) >= (int)sizeof(childSource) ||
                        snprintf(childDestination, sizeof(childDestination), "%s/%s", dst, entry->d_name) >= (int)sizeof(childDestination)) {
                        *side = PCBLEXCopySideSource; *error = ENAMETOOLONG; (void)closedir(directory); return NO;
                    }
                    if (!PCBLEXCompareNode(childSource, childDestination, depth + 1U, entries, side, error)) { (void)closedir(directory); return NO; }
                } else destinationCount++;
            }
            (void)closedir(directory);
        }
        if (sourceCount != destinationCount) { *side = PCBLEXCopySideDestination; *error = PCBLEX_COPY_MISMATCH; return NO; }
        return YES;
    }
    if (S_ISLNK(ss.st_mode)) {
        char sourceTarget[PATH_MAX], destinationTarget[PATH_MAX];
        ssize_t sourceLength = readlink(src, sourceTarget, sizeof(sourceTarget) - 1U);
        ssize_t destinationLength;
        if (sourceLength < 0) { *side = PCBLEXCopySideSource; *error = errno; return NO; }
        destinationLength = readlink(dst, destinationTarget, sizeof(destinationTarget) - 1U);
        if (destinationLength < 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
        if (sourceLength != destinationLength || memcmp(sourceTarget, destinationTarget, (size_t)sourceLength) != 0) {
            *side = PCBLEXCopySideDestination; *error = PCBLEX_COPY_MISMATCH; return NO;
        }
        return YES;
    }
    if (S_ISREG(ss.st_mode)) {
        char sourceBuffer[32U * 1024U], destinationBuffer[32U * 1024U];
        int in, out;
        BOOL same = YES;
        in = open(src, O_RDONLY);
        if (in < 0) { *side = PCBLEXCopySideSource; *error = errno; return NO; }
        out = open(dst, O_RDONLY);
        if (out < 0) { *side = PCBLEXCopySideDestination; *error = errno; (void)close(in); return NO; }
        while (same) {
            ssize_t sourceCount = read(in, sourceBuffer, sizeof(sourceBuffer));
            ssize_t destinationCount = 0, got;
            if (sourceCount < 0) {
                if (errno == EINTR) continue;
                *side = PCBLEXCopySideSource; *error = errno; (void)close(in); (void)close(out); return NO;
            }
            do {   /* at the source's end the destination must also be at its end (probe one byte) */
                got = read(out, destinationBuffer + destinationCount, (size_t)(sourceCount == 0 ? 1 : sourceCount - destinationCount));
                if (got < 0 && errno == EINTR) continue;
                if (got < 0) { *side = PCBLEXCopySideDestination; *error = errno; (void)close(in); (void)close(out); return NO; }
                destinationCount += got;
            } while (got > 0 && sourceCount > 0 && destinationCount < sourceCount);
            if (sourceCount == 0) { if (destinationCount != 0) same = NO; break; }
            if (destinationCount != sourceCount || memcmp(sourceBuffer, destinationBuffer, (size_t)sourceCount) != 0) same = NO;
        }
        (void)close(in);
        (void)close(out);
        if (!same) { *side = PCBLEXCopySideDestination; *error = PCBLEX_COPY_MISMATCH; return NO; }
        return YES;
    }
    *side = PCBLEXCopySideSource; *error = EINVAL;
    return NO;
}

static BOOL PCBLEXCopyItem(NSString *source, NSString *destination, PCBLEXCopySide *side, int *error, NSDictionary **identity)
{
    unsigned int entries = 0U;
    struct stat st;
    PCBLEXCopySide localSide = PCBLEXCopySideNone;
    int localError = 0;
    BOOL ok; CC_SHA256_CTX tree; unsigned char digest[32]; char hex[65]; unsigned int i;
    NSString *fileHash=nil; unsigned long long size=0ULL; BOOL isTree;
    if (identity!=NULL) *identity=nil;
    if (side == NULL) side = &localSide;
    if (error == NULL) error = &localError;
    *side = PCBLEXCopySideNone; *error = 0;
    if (![source isKindOfClass:[NSString class]] || [source length] == 0U) { *side = PCBLEXCopySideSource; *error = EINVAL; return NO; }
    if (![destination isKindOfClass:[NSString class]] || [destination length] == 0U) { *side = PCBLEXCopySideDestination; *error = EINVAL; return NO; }
    if (lstat([source fileSystemRepresentation],&st)!=0) { *side=PCBLEXCopySideSource; *error=errno; return NO; }
    isTree=S_ISDIR(st.st_mode);
    if (isTree && (CC_SHA256_Init(&tree)!=1 || CC_SHA256_Update(&tree,"TREE_MANIFEST_V1",16U)!=1)) { *side=PCBLEXCopySideSource; *error=EIO; return NO; }
    ok = PCBLEXCopyNode([source fileSystemRepresentation], [destination fileSystemRepresentation], @".", 0U, &entries, side, error, isTree?&tree:NULL, &fileHash, &size);
    if (!ok) return NO;
    /* This is the identity actually observed by the completed copy, even when
     * its later comparison fails. The public sourceIdentity output stays nil on failure. */
    if (isTree) { if (CC_SHA256_Final(digest,&tree)!=1) { *side=PCBLEXCopySideSource; *error=EIO; return NO; } for (i=0U;i<32U;i++) sprintf(hex+i*2U,"%02x",digest[i]); hex[64]='\0'; fileHash=[NSString stringWithUTF8String:hex]; }
    if (identity!=NULL && fileHash!=nil) *identity=[NSDictionary dictionaryWithObjectsAndKeys:(isTree?@"TREE_MANIFEST_V1":@"REGULAR_FILE_SHA256_V1"),@"kind",fileHash,@"sha256",[NSNumber numberWithUnsignedLongLong:size],@"size",source,@"path",nil];
    entries = 0U;
    if (!PCBLEXCompareNode((const char *)[source fileSystemRepresentation], (const char *)[destination fileSystemRepresentation], 0U, &entries, side, error)) return NO;
    if (lstat((const char *)[destination fileSystemRepresentation], &st) != 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
    if (S_ISDIR(st.st_mode)) {
        if (pc_df_sync_tree((const char *)[destination fileSystemRepresentation]) != 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
    }
    else if (S_ISREG(st.st_mode)) {
        if (pc_df_sync_file((const char *)[destination fileSystemRepresentation]) != 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
    }
    if (pc_df_sync_parent_directory((const char *)[destination fileSystemRepresentation]) != 0) { *side = PCBLEXCopySideDestination; *error = errno; return NO; }
    return YES;
}

@interface PCBinaryLabExternalEvidenceManager (Private)
- (void)invalidateManagedImageIdentity:(NSString *)image;
- (NSDictionary *)unmeteredMountReadOnlyImageAtAbsolutePath:(NSString *)absolutePath;
- (NSDictionary *)pharosComponentsForRetainedKextAtPath:(NSString *)bundlePath outcome:(PCPharosPreparationOutcome *)outcome failureFacts:(NSDictionary **)failureFacts;
- (BOOL)managedMountStillOwned:(NSString *)mountPath;
- (void)beginImageMeter;
- (void)meterImage:(NSString *)image;
- (NSDictionary *)endImageMeter:(NSDictionary *)result;
- (NSDictionary *)unmeteredInspectReadOnlyDiskImageAtAbsolutePath:(NSString *)absolutePath exactMember:(NSString *)exactMember maximumMemberBytes:(unsigned long)maximumMemberBytes maxEntries:(unsigned int)maxEntries;
- (NSDictionary *)unmeteredImportAbsolutePath:(NSString *)absolutePath role:(NSString *)role sourceIdentity:(NSDictionary **)identity;
- (BOOL)managedMountBindingHolds:(NSString *)mountPath;
- (NSString *)canonicalReadableAbsolutePath:(NSString *)path
                                isDirectory:(BOOL *)isDirectory
                                      error:(NSString **)errorMessage;
- (NSString *)sha256ForRegularFileAtPath:(NSString *)path failure:(PCBLEXHashFailure *)failure;
- (NSDictionary *)retainedReportIdentityAtPath:(NSString *)path;
- (NSString *)sha256ForRegularFileAtPath:(NSString *)path failure:(PCBLEXHashFailure *)failure cancelled:(BOOL *)cancelled;
- (NSDictionary *)runTaskAtPath:(NSString *)launchPath
                         arguments:(NSArray *)arguments
                         operation:(NSString *)operation
                           subject:(NSString *)subject
                           timeout:(NSTimeInterval)timeoutSeconds;
- (NSString *)safeExternalEvidenceRoot:(NSString **)errorMessage;
- (NSDictionary *)basicInfoForCanonicalPath:(NSString *)canonical
                                isDirectory:(BOOL)isDirectory;
- (NSArray *)remoteMountPoints;
- (NSString *)remoteMountPointContainingPath:(NSString *)path
                                  mountPoints:(NSArray *)mountPoints;
- (BOOL)path:(NSString *)path isAtOrBelowMountPoint:(NSString *)mountPoint;
- (void)reportFindProgressForRoot:(NSString *)root
                 directoriesScanned:(unsigned int)directoriesScanned
                  entriesInspected:(unsigned int)entriesInspected
                    filesProcessed:(unsigned int)filesProcessed
                       matchesFound:(unsigned int)matchesFound
            remoteFilesystemsSkipped:(unsigned int)remoteFilesystemsSkipped
                         elapsed:(NSTimeInterval)elapsed
                           phase:(NSString *)phase;
- (BOOL)externalEvidenceCancellationRequested;
- (void)reportExternalTaskProgressForOperation:(NSString *)operation
                                       subject:(NSString *)subject
                                       elapsed:(NSTimeInterval)elapsed
                                         phase:(NSString *)phase;
- (void)cleanupManagedMountsForDealloc;
- (NSString *)filesystemFrontierSignatureForRoot:(NSString *)canonicalRoot;
- (BOOL)persistFindHistory;
- (int)loadPersistedFindHistory;
- (BOOL)searchMemoryRecordIsAdmissible:(NSDictionary *)record;
- (NSDictionary *)cachedSearchRecordForRoot:(NSString *)canonicalRoot pattern:(NSString *)namePattern frontierSignature:(NSString *)frontierSignature;
- (NSString *)domainIndexPathForRoot:(NSString *)canonicalRoot frontierSignature:(NSString *)frontierSignature;
- (NSString *)ownedDomainIndexForRecord:(NSDictionary *)record;
- (NSDictionary *)completeDomainIndexRecordForRoot:(NSString *)canonicalRoot frontierSignature:(NSString *)frontierSignature;
- (NSDictionary *)resultFromDomainIndexRecord:(NSDictionary *)indexRecord namePattern:(NSString *)namePattern maxResults:(unsigned int)maxResults searchReason:(NSString *)searchReason narrowingBasis:(NSString *)narrowingBasis;
- (NSString *)firstExecutablePathFromCandidates:(NSArray *)candidates;
- (BOOL)appendTaskResult:(NSDictionary *)taskResult title:(NSString *)title toReport:(NSMutableString *)report;
- (NSString *)resolvedMachOPathAtAbsolutePath:(NSString *)absolutePath
                                  bundlePath:(NSString **)bundlePath
                                  bundleInfo:(NSDictionary **)bundleInfo
                              bundleInfoPath:(NSString **)bundleInfoPath
                                 readFailure:(PCBLEXHashFailure *)readFailure
                                       error:(NSString **)errorMessage;
- (NSDictionary *)providerProvenanceForSymbol:(NSString *)symbol
                              repositoryPaths:(NSArray *)repositoryPaths
                                 kextfindPath:(NSString *)kextfindPath
                           providerProbeReady:(BOOL)providerProbeReady
                                       report:(NSMutableString *)report;
- (NSDictionary *)providerProvenanceRecordForSymbol:(NSString *)symbol
                                      providerPaths:(NSArray *)providerPaths
                                         exitStatus:(int)exitStatus
                                            queryOK:(BOOL)queryOK;
- (NSDictionary *)singleSymbolProviderProvenanceForSymbol:(NSString *)symbol
                                     repositoryPaths:(NSArray *)repositoryPaths
                                        kextfindPath:(NSString *)kextfindPath
                                  providerProbeReady:(BOOL)providerProbeReady
                                          operation:(NSString *)operation
                                         reportTitle:(NSString *)reportTitle
                                              report:(NSMutableString *)report;
- (NSDictionary *)providerProvenancesForSymbols:(NSArray *)symbols
                                 repositoryPaths:(NSArray *)repositoryPaths
                                    kextfindPath:(NSString *)kextfindPath
                              providerProbeReady:(BOOL)providerProbeReady
                                       operation:(NSString *)operation
                              reportTitlePrefix:(NSString *)reportTitlePrefix
                                          report:(NSMutableString *)report;
- (NSDictionary *)providerProvenancesForSymbols:(NSArray *)symbols
                                 repositoryPaths:(NSArray *)repositoryPaths
                                    kextfindPath:(NSString *)kextfindPath
                              providerProbeReady:(BOOL)providerProbeReady
                                       operation:(NSString *)operation
                              reportTitlePrefix:(NSString *)reportTitlePrefix
                                          report:(NSMutableString *)report
                         batchQualificationState:(NSMutableDictionary *)batchQualificationState;
@end

/* D18-09: run observer for runTaskAtPath:.  Progress, user cancellation and
 * the recognised hdiutil licence gate stay owned by this manager; process
 * mechanics belong to PCProcessLauncher. */
@interface PCBLEXTaskObserver : NSObject
{
    PCBinaryLabExternalEvidenceManager *_manager;   /* not retained: the manager outlives its synchronous run */
    NSString *_operation;
    NSString *_subject;
    BOOL _interactive;
    NSMutableData *_stdoutSeen;
    NSMutableData *_stderrSeen;
    NSTimeInterval _progressInterval;
    NSTimeInterval _lastProgressElapsed;
    NSTimeInterval _elapsed;
    BOOL _cancellationObserved;
    BOOL _licencePromptDetected;
    BOOL _licenceResponseSent;
    BOOL _licenceAccepted;
    BOOL _licenceDeclinedByPolicy;
    NSString *_licenceAuthority;     /* S4: who decided (PC_ACQR_AUTH_*): the user's standing opt-in, the user at the dialog, or no dialog available */
}
- (id)initWithManager:(PCBinaryLabExternalEvidenceManager *)manager operation:(NSString *)operation subject:(NSString *)subject interactive:(BOOL)interactive;
- (NSTimeInterval)elapsed;
- (BOOL)cancellationObserved;
- (BOOL)licencePromptDetected;
- (BOOL)licenceAccepted;
- (BOOL)licenceDeclinedByPolicy;
- (NSString *)licenceAuthority;
@end

@implementation PCBLEXTaskObserver
- (id)initWithManager:(PCBinaryLabExternalEvidenceManager *)manager operation:(NSString *)operation subject:(NSString *)subject interactive:(BOOL)interactive
{
    self = [super init];
    if (self != nil) {
        BOOL coalesce;
        _manager = manager;
        _operation = [operation copy];
        _subject = [subject copy];
        _interactive = interactive;
        _stdoutSeen = [[NSMutableData alloc] init];
        _stderrSeen = [[NSMutableData alloc] init];
        coalesce = ([operation hasPrefix:@"kext_"] || [operation hasPrefix:@"symbol_set_"]);
        _progressInterval = (coalesce ? 5.0 : 1.0);
        _lastProgressElapsed = (coalesce ? 0.0 : -1.0);
    }
    return self;
}
- (void)dealloc
{
    [_operation release]; [_subject release]; [_licenceAuthority release];
    [_stdoutSeen release]; [_stderrSeen release];
    [super dealloc];
}
- (NSTimeInterval)elapsed { return _elapsed; }
- (BOOL)cancellationObserved { return _cancellationObserved; }
- (BOOL)licencePromptDetected { return _licencePromptDetected; }
- (BOOL)licenceAccepted { return _licenceAccepted; }
- (BOOL)licenceDeclinedByPolicy { return _licenceDeclinedByPolicy; }
- (NSString *)licenceAuthority { return (_licenceAuthority != nil ? _licenceAuthority : @""); }
- (NSData *)processLauncher:(PCProcessLauncher *)launcher didReadOutput:(NSData *)data fromStandardError:(BOOL)isError
{
    (void)launcher;
    if (!_interactive || _licenceResponseSent) return nil;
    if (isError) [_stderrSeen appendData:data]; else [_stdoutSeen appendData:data];
    if (!PCBLEXDataContainsDiskImageLicencePrompt(_stdoutSeen, _stderrSeen)) return nil;
    /* Standing application policy accepts the detected licence prompt. */
    BOOL acceptLicence = YES;
    [_licenceAuthority release];
    _licenceAuthority = [@PC_ACQR_AUTH_STANDING_POLICY copy];
    _licencePromptDetected = YES;
    _licenceResponseSent = YES;
    _licenceAccepted = acceptLicence;
    _licenceDeclinedByPolicy = !acceptLicence;
    [_manager reportExternalTaskProgressForOperation:_operation subject:_subject elapsed:_elapsed
                                               phase:(acceptLicence ? @"licence-accepted" : @"licence-declined")];
    return [(acceptLicence ? @"Y\n" : @"N\n") dataUsingEncoding:NSASCIIStringEncoding];
}
- (BOOL)processLauncher:(PCProcessLauncher *)launcher shouldStopAfterElapsed:(NSTimeInterval)elapsed
{
    (void)launcher;
    _elapsed = elapsed;
    /* A stopped attach may already have changed the mount table. Its bounded
     * cleanup must still inspect, detach and recheck that exact image; the
     * original user operation remains cancelled. */
    if (![_operation isEqualToString:@"image_attach_cleanup"] && !_cancellationObserved && [_manager externalEvidenceCancellationRequested]) {
        _cancellationObserved = YES;
        [_manager reportExternalTaskProgressForOperation:_operation subject:_subject elapsed:elapsed phase:@"cancelling"];
        return YES;
    }
    if (!_cancellationObserved && elapsed - _lastProgressElapsed >= _progressInterval) {
        [_manager reportExternalTaskProgressForOperation:_operation subject:_subject elapsed:elapsed phase:@"running"];
        _lastProgressElapsed = elapsed;
    }
    return NO;
}
@end

@implementation PCBinaryLabExternalEvidenceManager

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot taskIdentifier:(NSString *)taskIdentifier
{
    self = [super init];
    if (self) {
        _workspaceRoot = [[[[workspaceRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath] copy];
        _taskIdentifier = nil;
        _searchMemoryPath = nil;
        _managedMounts = [[NSMutableDictionary alloc] init];
        _managedMountWitnesses = [[NSMutableDictionary alloc] init];
        _managedMountDevices = [[NSMutableDictionary alloc] init];
        _managedMountImageIdentities = [[NSMutableDictionary alloc] init];
        _managedRawMountDevices = [[NSMutableDictionary alloc] init];
        _findHistory = [[NSMutableArray alloc] init];
        _progressDelegate = nil;
        [self clearSearchMemoryScope];
    }
    return self;
}

- (void)clearSearchMemoryScope
{
    [_taskIdentifier release];
    _taskIdentifier = [@"UNBOUND" copy];     /* a label with no persisted path: nothing is read from or written to search memory */
    [_searchMemoryPath release];
    _searchMemoryPath = nil;
    [_licenceLogMemory release];             /* S4: the licence receipt log is scoped like the search memory */
    _licenceLogMemory = nil;
    [_findHistory removeAllObjects];
    _findHistoryLoadStatus=0;
}

- (void)configureSearchMemoryForScopeIdentifier:(NSString *)searchScopeIdentifier
{
    NSString *normalised = ([searchScopeIdentifier isKindOfClass:[NSString class]] &&
        [searchScopeIdentifier length] > 0U) ? searchScopeIdentifier : @"default";
    if ([_taskIdentifier isEqualToString:normalised] && [_searchMemoryPath length] > 0U)
        return;
    BOOL preserveBarrier=([_taskIdentifier isEqualToString:normalised] && _findHistoryLoadStatus<0);

    [_taskIdentifier release];
    _taskIdentifier = [normalised copy];
    [_searchMemoryPath release];
    _searchMemoryPath = nil;
    [_licenceLogMemory release];
    _licenceLogMemory = nil;
    [_findHistory removeAllObjects];
    _findHistoryLoadStatus=(preserveBarrier ? -1 : 0);

    NSString *applicationSupport = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory,
        NSUserDomainMask, YES) lastObject];
    if (![applicationSupport isKindOfClass:[NSString class]] || [applicationSupport length] == 0U)
        return;
    NSString *supportRoot = PCBLEXTrustedDirectoryRoot(applicationSupport,YES);
    NSString *pantheonRoot = (supportRoot!=nil ? PCBLEXOwnedDirectoryChild(supportRoot,@"Pantheon Code",YES) : nil);
    NSString *memoryBase = (pantheonRoot!=nil ? PCBLEXOwnedDirectoryChild(pantheonRoot,@"BinaryLabSearchMemory",YES) : nil);
    NSString *workspaceIdentity = PCBLEXHashString(_workspaceRoot);
    NSString *memoryRoot = (memoryBase!=nil ? PCBLEXOwnedDirectoryChild(memoryBase,workspaceIdentity,YES) : nil);
    if (memoryRoot==nil) return;
    NSString *safeScope = PCBLEXHashString(_taskIdentifier);
    NSString *memoryPath=PCBLEXOwnedRegularChild(memoryRoot,[NSString stringWithFormat:@"%@.plist", safeScope],YES);
    if (memoryPath==nil) return;
    _searchMemoryPath = [memoryPath copy];
    [self loadPersistedFindHistory];
}

- (id)receiptCallEvidenceDelegate { return _progressDelegate; }

- (void)setProgressDelegate:(id<PCBinaryLabExternalEvidenceProgressDelegate>)delegate
{
    _progressDelegate = delegate;
}

- (NSString *)canonicalReadableAbsolutePath:(NSString *)path
                                isDirectory:(BOOL *)isDirectory
                                      error:(NSString **)errorMessage
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0 || ![path hasPrefix:@"/"]) {
        if (errorMessage != NULL) *errorMessage = @"An absolute local path is required.";
        return nil;
    }

    NSString *canonical = [[[path stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    BOOL directory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:canonical isDirectory:&directory]) {
        if (errorMessage != NULL) *errorMessage = @"The requested local path does not exist.";
        return nil;
    }
    if (![[NSFileManager defaultManager] isReadableFileAtPath:canonical]) {
        if (errorMessage != NULL) *errorMessage = @"The requested local path is not readable by the current Leopard user.";
        return nil;
    }
    if (isDirectory != NULL) *isDirectory = directory;
    return canonical;
}

/* G5C16 rule HF (amend-provenance §4.4.1): replaces -sha256ForRegularFileAtPath: (deleted, no shim).  nil on failure
 * with *failure set; failure may be NULL. */
- (NSString *)sha256ForRegularFileAtPath:(NSString *)path failure:(PCBLEXHashFailure *)failure
{ return [self sha256ForRegularFileAtPath:path failure:failure cancelled:NULL]; }

/* Only callers that pass a cancellation out-parameter opt into Stop. Cleanup
 * and ordinary evidence verification retain their existing behavior. */
- (NSString *)sha256ForRegularFileAtPath:(NSString *)path failure:(PCBLEXHashFailure *)failure cancelled:(BOOL *)cancelled
{
    BOOL meterThisImage=(_meterDepth>0U && _meteredImage!=nil && [path isEqual:_meteredImage]);
    struct stat before;
    struct stat opened;
    struct stat after;
    int descriptor;
    CC_SHA256_CTX context;
    unsigned char buffer[64U * 1024U];
    unsigned long long totalRead = 0ULL;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;

    if (failure != NULL) *failure = PCBLEXHashFailureNotRegular;
    if (cancelled != NULL) *cancelled=NO;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U)
        return nil;
    if (lstat((const char *)[path fileSystemRepresentation], &before) != 0) {
        if (failure != NULL) *failure = PCBLEXHashFailureForLstatErrno(errno);
        return nil;
    }
    if (!S_ISREG(before.st_mode))
        return nil;

    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) {
        if (failure != NULL) *failure = PCBLEXHashFailureForOpenErrno(errno);
        return nil;
    }
    if (fstat(descriptor, &opened) != 0) {
        if (failure != NULL) *failure = PCBLEXHashFailureIO;
        (void)close(descriptor);
        return nil;
    }
    if (!S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev ||
        before.st_ino != opened.st_ino ||
        before.st_size != opened.st_size ||
        opened.st_size < 0) {
        if (failure != NULL) *failure = PCBLEXHashFailureUnstable;
        (void)close(descriptor);
        return nil;
    }

    CC_SHA256_Init(&context);
    if (meterThisImage) _meteredImagePasses++;
    for (;;) {
        if (cancelled!=NULL && [self externalEvidenceCancellationRequested]) {
            *cancelled=YES; (void)close(descriptor); return nil;
        }
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count > 0) {
            int updated=CC_SHA256_Update(&context, buffer, (CC_LONG)count);
            if (meterThisImage && updated==1) {
                if (ULLONG_MAX-_meteredImageBytes<(unsigned long long)count) _meteredImageBytesOverflow=YES;
                else _meteredImageBytes+=(unsigned long long)count;
            }
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0)
            break;
        if (errno == EINTR)
            continue;
        if (failure != NULL) *failure = PCBLEXHashFailureIO;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0) {
        if (failure != NULL) *failure = PCBLEXHashFailureIO;
        (void)close(descriptor);
        return nil;
    }
    if (!S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev ||
        opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size ||
        totalRead != (unsigned long long)opened.st_size) {
        if (failure != NULL) *failure = PCBLEXHashFailureUnstable;
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);

    CC_SHA256_Final(digest, &context);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    if (failure != NULL) *failure = PCBLEXHashFailureNone;
    NSString *fullHash=[NSString stringWithUTF8String:hex];
    return fullHash;
}

/* Rebind the named regular report around the existing bounded streaming hash. */
- (NSDictionary *)retainedReportIdentityAtPath:(NSString *)path
{
    struct stat before, after;
    if (lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode) || before.st_size<=0) return nil;
    NSString *hash=[self sha256ForRegularFileAtPath:path failure:NULL];
    if (![hash isKindOfClass:[NSString class]] || [hash length]!=64U ||
        [hash rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound ||
        lstat([path fileSystemRepresentation],&after)!=0 ||
        !S_ISREG(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_size!=after.st_size ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:hash,@"sha256",[NSNumber numberWithUnsignedLongLong:(unsigned long long)after.st_size],@"size",nil];
}

- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes
{
    _callTimeoutSeconds = timeoutSeconds;
    _callMaxOutputBytes = maxOutputBytes;
}

- (NSDictionary *)runTaskAtPath:(NSString *)launchPath
                         arguments:(NSArray *)arguments
                         operation:(NSString *)operation
                           subject:(NSString *)subject
                           timeout:(NSTimeInterval)timeoutSeconds
{
    unsigned long long outputLimitBytes = 32ULL * 1024ULL * 1024ULL;
    /* Mount/attach/detach lifecycle timeouts retain their existing effect
     * containment pending separate safety review. Read-only scientific
     * helpers must not receive an elapsed-time budget. */
    BOOL effectLifecycle=([operation hasPrefix:@"mount_image"] || [operation hasPrefix:@"unmount_image"] || [operation isEqualToString:@"image_attach_cleanup"]);
    if (effectLifecycle) {
        if (timeoutSeconds <= 0.0) timeoutSeconds = 120.0;
        timeoutSeconds = (NSTimeInterval)pc_ra_call_limit((unsigned long long)timeoutSeconds, _callTimeoutSeconds, PC_RA_CALL_TIMEOUT_CEILING_FACTOR, NULL);
    } else timeoutSeconds=0.0;
    outputLimitBytes = pc_ra_call_limit(outputLimitBytes, _callMaxOutputBytes, PC_RA_CALL_OUTPUT_CEILING_FACTOR, NULL);

    /* D18-09: the helper runs through the canonical process launcher.  This
     * manager keeps only its own semantics (progress, user cancellation and
     * the recognised hdiutil licence gate) as the run's observer. */
    BOOL diskImageAttachInteraction =
        ([operation hasPrefix:@"mount_image"] &&
         [launchPath isEqualToString:@"/usr/bin/hdiutil"]);
    PCBLEXTaskObserver *observer = [[[PCBLEXTaskObserver alloc]
        initWithManager:self operation:operation subject:subject
            interactive:diskImageAttachInteraction] autorelease];

    [self reportExternalTaskProgressForOperation:operation
                                         subject:subject
                                         elapsed:0.0
                                           phase:@"starting"];

    /* G5C10 F-3: helper output is bounded while the helper runs; the whole capture is later held in memory (and decoded) by
     * this 32-bit process, so an unbounded disassembly is refused as a CAPTURE_OUTPUT_LIMIT host/tool failure instead of
     * exhausting it (owner decision: 32 MiB for G5C10; adequacy is proven by the G5 run card). */
    NSMutableDictionary *options = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithDouble:timeoutSeconds], @"timeout_seconds",
        [NSNumber numberWithUnsignedLongLong:outputLimitBytes], @"output_limit_bytes",
        observer, @"observer", nil];
    if (!effectLifecycle || [operation hasPrefix:@"mount_image"])
        [options setObject:[NSNumber numberWithBool:YES] forKey:@"owner_cancellation"];
    if (diskImageAttachInteraction)
        [options setObject:[NSNumber numberWithBool:YES] forKey:@"interactive_input"];
    NSDictionary *run = [PCProcessLauncher runCapturedExecutable:launchPath
                                                       arguments:(arguments != nil ? arguments : [NSArray array])
                                                currentDirectory:@"/"
                                                         options:options];

    NSTimeInterval elapsed = [observer elapsed];
    if (![[run objectForKey:@"launched"] boolValue] && ![[run objectForKey:@"cancelled"] boolValue]) {
        [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:0.0 phase:@"failed"];
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_LAUNCH_FAILED", PC_DISP_SCIENTIFIC,
            ([run objectForKey:@"launch_error"] != nil ? [run objectForKey:@"launch_error"] : @"The external evidence helper could not be launched."), nil);
    }
    /* F2-006/W1-09-014/B6-012: the launcher terminates a helper's leftover group members (runCapturedExecutable); a member
     * that survived that termination is the same unproven-stop condition as a leader that did. */
    if ([[run objectForKey:@"termination_failed"] boolValue] || [[run objectForKey:@"process_group_residual"] boolValue]) {
        [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:elapsed phase:@"failed"];
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_TERMINATION_FAILED", PC_DISP_SCIENTIFIC,
            ([[run objectForKey:@"termination_failed"] boolValue]
                ? @"The external evidence helper did not exit after bounded SIGTERM/SIGKILL termination. Pantheon Code stopped waiting for it."
                : @"A process started by the external evidence helper outlived it and survived bounded SIGTERM/SIGKILL termination."), nil);
    }

    NSData *stdoutData = [run objectForKey:@"stdout_data"];
    NSData *stderrData = [run objectForKey:@"stderr_data"];
    NSString *stderrText = [[[NSString alloc]
        initWithData:stderrData encoding:NSUTF8StringEncoding] autorelease];
    NSString *stderrExcerpt = (stderrText != nil ? stderrText : @"");
    if ([stderrExcerpt length] > 2048U)
        stderrExcerpt = PCBLEXPrefixPreservingCharacters(stderrExcerpt, 2048U);
    NSArray *attachWitness=nil;
    if (([operation isEqual:@"mount_image"] || [operation isEqual:@"mount_image_raw_attach"]) &&
        [[run objectForKey:@"launched"] boolValue] && [[run objectForKey:@"capture_complete"] boolValue] &&
        ![[run objectForKey:@"output_limit_exceeded"] boolValue])
        attachWitness=PCBLEXAttachDevicesFromData(stdoutData,[operation isEqual:@"mount_image_raw_attach"]);

    /* LT (B6-014): a run the launcher cancelled before it started (not launched, cancelled) passed the launch gate above; it is a
     * cancellation, never a result dictionary with exit_status -1. */
    if ([observer cancellationObserved] || [[run objectForKey:@"cancelled"] boolValue] || ![[run objectForKey:@"launched"] boolValue]) {
        [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:elapsed phase:@"cancelled"];
        /* G5C16 R3: ENVIRONMENT, 3 (the extras are diagnostics, never declaration keys). */
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithDouble:elapsed], @"elapsed_seconds",
            stderrExcerpt, @"stderr_excerpt",
            [NSNumber numberWithBool:[observer licencePromptDetected]], @"licence_prompt_detected",
            [NSNumber numberWithBool:[observer licenceAccepted]], @"licence_accepted",
            [NSNumber numberWithBool:[observer licenceDeclinedByPolicy]], @"licence_declined_by_policy",
            [observer licenceAuthority], @"licence_authority",
            nil];
        if (attachWitness!=nil) [extras setObject:attachWitness forKey:@"attach_device_witness"];
        return PCRefusalWithExtras(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The external evidence helper was cancelled by the user.", nil),extras);
    }

    if ([[run objectForKey:@"timed_out"] boolValue]) {
        [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:elapsed phase:@"timeout"];
        /* G5C16 R3 / PD-1: ENVIRONMENT, 3 (the extras are diagnostics, never declaration keys). */
        NSMutableDictionary *extras=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithDouble:elapsed], @"elapsed_seconds",
            stderrExcerpt, @"stderr_excerpt",
            [NSNumber numberWithBool:[observer licencePromptDetected]], @"licence_prompt_detected",
            [NSNumber numberWithBool:[observer licenceAccepted]], @"licence_accepted",
            [NSNumber numberWithBool:[observer licenceDeclinedByPolicy]], @"licence_declined_by_policy",
            [observer licenceAuthority], @"licence_authority",
            nil];
        if (attachWitness!=nil) [extras setObject:attachWitness forKey:@"attach_device_witness"];
        return PCRefusalWithExtras(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_TIMEOUT", PC_DISP_SCIENTIFIC, @"The external evidence helper exceeded its bounded execution time and was terminated.", nil),extras);
    }

    {   /* G5C10 F-3: a capture/output-limit failure (32 MiB) is a typed host/tool failure, never empty evidence */
        NSDictionary *captureFailure = [PCProcessLauncher captureFailureResultForRun:run subject:@"The external evidence helper"];
        if (captureFailure != nil) {
            [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:elapsed phase:@"failed"];
            return captureFailure;
        }
    }

    [self reportExternalTaskProgressForOperation:operation subject:subject elapsed:elapsed phase:@"complete"];

    return [NSDictionary dictionaryWithObjectsAndKeys:
        [run objectForKey:@"exit_status"], @"exit_status",
        stdoutData, @"stdout_data",
        (stderrText != nil ? stderrText : @""), @"stderr",
        [NSNumber numberWithDouble:elapsed], @"elapsed_seconds",
        /* W1-09-014: the remaining launcher facts travel with the result (wait_status_lost already forces exit_status -1). */
        ([run objectForKey:@"wait_status_lost"] != nil ? [run objectForKey:@"wait_status_lost"] : [NSNumber numberWithBool:NO]), @"wait_status_lost",
        ([run objectForKey:@"signal"] != nil ? [run objectForKey:@"signal"] : [NSNumber numberWithInt:0]), @"signal",
        ([run objectForKey:@"residual_group_members_terminated"] != nil ? [run objectForKey:@"residual_group_members_terminated"] : [NSNumber numberWithBool:NO]), @"residual_group_members_terminated",
        ([run objectForKey:@"process_tree_terminated"] != nil ? [run objectForKey:@"process_tree_terminated"] : [NSNumber numberWithBool:NO]), @"process_tree_terminated",
        [NSNumber numberWithBool:[observer licencePromptDetected]], @"licence_prompt_detected",
        [NSNumber numberWithBool:[observer licenceAccepted]], @"licence_accepted",
        [NSNumber numberWithBool:[observer licenceDeclinedByPolicy]], @"licence_declined_by_policy",
            [observer licenceAuthority], @"licence_authority",
        nil];
}

- (NSDictionary *)basicInfoForCanonicalPath:(NSString *)canonical isDirectory:(BOOL)isDirectory
{
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        canonical, @"canonical_path",
        [NSNumber numberWithBool:YES], @"readable",
        [NSNumber numberWithBool:isDirectory], @"is_directory",
        @"LOCAL_EXTERNAL_UNVERIFIED", @"trust_classification",
        nil];
    if ([attrs objectForKey:NSFileType] != nil) [info setObject:[attrs objectForKey:NSFileType] forKey:@"file_type"];
    if ([attrs objectForKey:NSFileSize] != nil) [info setObject:[attrs objectForKey:NSFileSize] forKey:@"size"];
    if ([attrs objectForKey:NSFileModificationDate] != nil) [info setObject:[attrs objectForKey:NSFileModificationDate] forKey:@"modified_at"];
    if (!isDirectory) {
        NSString *hash = [self sha256ForRegularFileAtPath:canonical failure:NULL];
        if (hash != nil) [info setObject:hash forKey:@"sha256"];
    }
    return info;
}

- (NSDictionary *)status
{
    return PCBLEXOK(@"binary_lab_external_status",
        [NSDictionary dictionaryWithObjectsAndKeys:
            @"/", @"read_scope",
            (_workspaceRoot != nil ? _workspaceRoot : @""), @"write_scope",
            @"POC_FULL_LOCAL_READ", @"mode",
            [NSNumber numberWithBool:YES], @"local_filesystem_read_only",
            [NSNumber numberWithBool:YES], @"broad_discovery_local_filesystems_only",
            [NSNumber numberWithBool:YES], @"explicit_remote_root_allowed",
            [NSNumber numberWithBool:YES], @"disk_images_read_only_only",
            @"RECOGNISED_HDIUTIL_LICENCE_GATE_ONLY", @"disk_image_interactive_policy_scope",
            [NSDictionary dictionaryWithDictionary:_managedMounts], @"managed_mounts",
            @"External discovery/import does not establish known-origin or known-good status.", @"epistemic_limit",
            nil]);
}

- (NSDictionary *)listAbsoluteDirectory:(NSString *)absolutePath maxEntries:(unsigned int)maxEntries
{
    if (maxEntries < 1U) maxEntries = 1U;
    if (maxEntries > 500U) maxEntries = 500U;
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"EXTERNAL_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (!isDirectory) return PCBLEXModelRefusal(@"EXTERNAL_NOT_DIRECTORY", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"binary_lab_external_list requires a directory path.");

    NSError *listError = nil;
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:canonical error:&listError];
    if (names == nil) return PCBLEXEnvironmentRefusal(@"EXTERNAL_LIST_FAILED", PC_DISP_SCIENTIFIC, [listError localizedDescription], nil);
    NSMutableArray *entries = [NSMutableArray array];
    unsigned int count = 0U;
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil && count < maxEntries) {
        NSString *child = [canonical stringByAppendingPathComponent:name];
        BOOL childDirectory = NO;
        [[NSFileManager defaultManager] fileExistsAtPath:child isDirectory:&childDirectory];
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:child error:NULL];
        NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            name, @"name", child, @"absolute_path", [NSNumber numberWithBool:childDirectory], @"is_directory", nil];
        if ([attrs objectForKey:NSFileSize] != nil) [entry setObject:[attrs objectForKey:NSFileSize] forKey:@"size"];
        [entries addObject:entry];
        count++;
    }
    return PCBLEXOK(@"binary_lab_external_list", [NSDictionary dictionaryWithObjectsAndKeys:
        canonical, @"path", entries, @"entries",
        [NSNumber numberWithBool:([names count] > [entries count])], @"truncated", nil]);
}

- (BOOL)path:(NSString *)path isAtOrBelowMountPoint:(NSString *)mountPoint
{
    if (![path isKindOfClass:[NSString class]] ||
        ![mountPoint isKindOfClass:[NSString class]] ||
        [mountPoint length] == 0)
        return NO;

    if ([path isEqualToString:mountPoint])
        return YES;

    NSString *prefix = ([mountPoint isEqualToString:@"/"]
        ? @"/"
        : [mountPoint stringByAppendingString:@"/"]);
    return [path hasPrefix:prefix];
}

- (NSArray *)remoteMountPoints
{
    struct statfs *mounts = NULL;
    int mountCount = getmntinfo(&mounts, MNT_NOWAIT);
    if (mountCount <= 0 || mounts == NULL)
        return nil;

    NSMutableArray *remoteMountPoints = [NSMutableArray array];
    int index;
    for (index = 0; index < mountCount; index++) {
        if ((mounts[index].f_flags & MNT_LOCAL) != 0)
            continue;

        NSString *mountPoint = [[NSFileManager defaultManager]
            stringWithFileSystemRepresentation:mounts[index].f_mntonname
            length:strlen(mounts[index].f_mntonname)];
        if ([mountPoint length] == 0)
            return nil;

        NSString *standard = [mountPoint stringByStandardizingPath];
        if (![remoteMountPoints containsObject:standard])
            [remoteMountPoints addObject:standard];
    }
    return remoteMountPoints;
}

- (NSString *)remoteMountPointContainingPath:(NSString *)path mountPoints:(NSArray *)mountPoints
{
    NSString *best = nil;
    NSEnumerator *enumerator = [mountPoints objectEnumerator];
    NSString *mountPoint = nil;
    while ((mountPoint = [enumerator nextObject]) != nil) {
        if ([self path:path isAtOrBelowMountPoint:mountPoint] &&
            (best == nil || [mountPoint length] > [best length]))
            best = mountPoint;
    }
    return best;
}

- (void)reportFindProgressForRoot:(NSString *)root
               directoriesScanned:(unsigned int)directoriesScanned
                entriesInspected:(unsigned int)entriesInspected
                  filesProcessed:(unsigned int)filesProcessed
                     matchesFound:(unsigned int)matchesFound
          remoteFilesystemsSkipped:(unsigned int)remoteFilesystemsSkipped
                       elapsed:(NSTimeInterval)elapsed
                         phase:(NSString *)phase
{
    id<PCBinaryLabExternalEvidenceProgressDelegate> delegate = _progressDelegate;
    if (delegate == nil ||
        ![delegate respondsToSelector:
            @selector(binaryLabExternalEvidenceManager:didUpdateProgress:)])
        return;

    NSDictionary *progress = [NSDictionary dictionaryWithObjectsAndKeys:
        (root != nil ? root : @""), @"root",
        [NSNumber numberWithUnsignedInt:directoriesScanned], @"directories_scanned",
        [NSNumber numberWithUnsignedInt:entriesInspected], @"entries_inspected",
        [NSNumber numberWithUnsignedInt:filesProcessed], @"files_processed",
        [NSNumber numberWithUnsignedInt:matchesFound], @"matches_found",
        [NSNumber numberWithUnsignedInt:remoteFilesystemsSkipped], @"remote_filesystems_skipped",
        [NSNumber numberWithDouble:elapsed], @"elapsed_seconds",
        (phase != nil ? phase : @"running"), @"phase",
        nil];
    [delegate binaryLabExternalEvidenceManager:self didUpdateProgress:progress];
}

- (void)reportExternalTaskProgressForOperation:(NSString *)operation
                                       subject:(NSString *)subject
                                       elapsed:(NSTimeInterval)elapsed
                                         phase:(NSString *)phase
{
    id<PCBinaryLabExternalEvidenceProgressDelegate> delegate = _progressDelegate;
    if (delegate == nil ||
        ![delegate respondsToSelector:
            @selector(binaryLabExternalEvidenceManager:didUpdateProgress:)])
        return;

    NSDictionary *progress = [NSDictionary dictionaryWithObjectsAndKeys:
        (operation != nil ? operation : @"external_task"), @"operation",
        (subject != nil ? subject : @""), @"subject",
        [NSNumber numberWithDouble:elapsed], @"elapsed_seconds",
        (phase != nil ? phase : @"running"), @"phase",
        nil];
    [delegate binaryLabExternalEvidenceManager:self didUpdateProgress:progress];
}

- (BOOL)externalEvidenceCancellationRequested
{
    id<PCBinaryLabExternalEvidenceProgressDelegate> delegate = _progressDelegate;
    if (delegate == nil ||
        ![delegate respondsToSelector:
            @selector(binaryLabExternalEvidenceManagerShouldCancelExternalEvidenceOperation:)])
        return NO;
    return [delegate binaryLabExternalEvidenceManagerShouldCancelExternalEvidenceOperation:self];
}


- (BOOL)searchMemoryRecordIsAdmissible:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return NO;
    NSString *root=[record objectForKey:@"canonical_root"];
    NSString *pattern=[record objectForKey:@"name_pattern"];
    NSString *frontier=[record objectForKey:@"frontier_signature"];
    if (![root isKindOfClass:[NSString class]] || [root length]==0U || ![root hasPrefix:@"/"] ||
        ![pattern isKindOfClass:[NSString class]] || [pattern length]==0U ||
        ![frontier isKindOfClass:[NSString class]] || [frontier length]==0U ||
        ![[record objectForKey:@"broad_search"] isKindOfClass:[NSNumber class]] ||
        ![[record objectForKey:@"completed"] isKindOfClass:[NSNumber class]] ||
        ![[record objectForKey:@"created_at"] isKindOfClass:[NSDate class]]) return NO;

    NSArray *boolKeys=[NSArray arrayWithObjects:@"bounded_at_limit",@"traversal_truncated",
        @"empirically_expensive_domain",@"domain_index_complete",@"domain_index_exhaustive",@"domain_index_hit",@"cache_hit",@"refresh_requested",nil];
    NSEnumerator *be=[boolKeys objectEnumerator]; NSString *key=nil; id value=nil;
    while ((key=[be nextObject])!=nil) {
        value=[record objectForKey:key];
        if (value!=nil && ![value isKindOfClass:[NSNumber class]]) return NO;
    }
    NSArray *numberKeys=[NSArray arrayWithObjects:@"directories_scanned",@"entries_inspected",@"files_processed",
        @"unreadable_directories",@"entry_errors",@"remote_filesystems_skipped",@"elapsed_seconds",
        @"domain_index_entry_count",@"indexed_entries_checked",nil];
    NSEnumerator *ne=[numberKeys objectEnumerator];
    while ((key=[ne nextObject])!=nil) {
        value=[record objectForKey:key];
        if (value!=nil && ![value isKindOfClass:[NSNumber class]]) return NO;
    }
    if ([[record objectForKey:@"completed"] boolValue] &&
        ![[record objectForKey:@"completed_at"] isKindOfClass:[NSDate class]]) return NO;

    if ([[record objectForKey:@"domain_index_complete"] boolValue]) {
        if ([self ownedDomainIndexForRecord:record]==nil) return NO;
    }
    return YES;
}

- (int)loadPersistedFindHistory
{
    /* Cached search memory is never continuing authority.  Clear RAM first so
     * a missing/corrupt/foreign durable journal cannot leave old suppression
     * state active in the same process. */
    if (_findHistoryLoadStatus<0) return 0; /* an unpersisted barrier forbids old reuse for this scope */
    [_findHistory removeAllObjects];
    _findHistoryLoadStatus=0;
    if ([_searchMemoryPath length] == 0U) return 0;
    struct stat memoryStat, rootStat;
    NSString *memoryRoot=[_searchMemoryPath stringByDeletingLastPathComponent];
    if (lstat([memoryRoot fileSystemRepresentation], &rootStat)!=0 || !S_ISDIR(rootStat.st_mode)) return 0;
    if (lstat([_searchMemoryPath fileSystemRepresentation], &memoryStat)!=0) {
        if (errno==ENOENT && PCBLEXOwnedRegularChild(memoryRoot,[_searchMemoryPath lastPathComponent],YES)!=nil) {
            struct stat rootAfter, childAfter;
            if (lstat([memoryRoot fileSystemRepresentation],&rootAfter)==0 && S_ISDIR(rootAfter.st_mode) &&
                rootAfter.st_dev==rootStat.st_dev && rootAfter.st_ino==rootStat.st_ino &&
                lstat([_searchMemoryPath fileSystemRepresentation],&childAfter)!=0 && errno==ENOENT) {
                _findHistoryLoadStatus=1; return 1;
            }
        }
        return 0;
    }
    if (!S_ISREG(memoryStat.st_mode)) return 0;
    NSString *memoryPath=PCBLEXOwnedRegularChild([_searchMemoryPath stringByDeletingLastPathComponent],
        [_searchMemoryPath lastPathComponent],NO);
    if (memoryPath==nil) return 0;
    NSDictionary *memory = PCBLEXReadBoundDictionaryPropertyList(memoryPath);
    if (![memory isKindOfClass:[NSDictionary class]] ||
        ![[memory objectForKey:@"format"] isEqual:@"BINARY_LAB_SEARCH_MEMORY_V2"]) return 0;
    id workspace=[memory objectForKey:@"workspace_root"];
    id scope=[memory objectForKey:@"search_scope_identifier"];
    if (![workspace isKindOfClass:[NSString class]] || ![scope isKindOfClass:[NSString class]] ||
        ![[(NSString *)workspace stringByStandardizingPath] isEqualToString:[_workspaceRoot stringByStandardizingPath]] ||
        ![(NSString *)scope isEqualToString:_taskIdentifier]) return 0;
    NSArray *records = [memory objectForKey:@"records"];
    if (![records isKindOfClass:[NSArray class]]) return 0;
    NSMutableArray *loaded=[NSMutableArray array];
    NSEnumerator *enumerator = [records objectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        if ([self searchMemoryRecordIsAdmissible:record])
            [loaded addObject:[NSMutableDictionary dictionaryWithDictionary:record]];
        else if ([record isKindOfClass:[NSDictionary class]] && [[record objectForKey:@"refresh_requested"] isKindOfClass:[NSNumber class]] && [[record objectForKey:@"refresh_requested"] boolValue]) {
            /* A lost or damaged refreshed index must not erase the refresh
             * boundary and revive older snapshots. Preserve only a validated
             * incomplete barrier, never the untrusted result or index. */
            id root=[record objectForKey:@"canonical_root"], pattern=[record objectForKey:@"name_pattern"];
            id frontier=[record objectForKey:@"frontier_signature"], broad=[record objectForKey:@"broad_search"], created=[record objectForKey:@"created_at"];
            if (![root isKindOfClass:[NSString class]] || ![pattern isKindOfClass:[NSString class]] ||
                ![frontier isKindOfClass:[NSString class]] || ![broad isKindOfClass:[NSNumber class]] || ![created isKindOfClass:[NSDate class]]) {
                return 0;
            }
            NSMutableDictionary *barrier=[NSMutableDictionary dictionaryWithObjectsAndKeys:root,@"canonical_root",pattern,@"name_pattern",frontier,@"frontier_signature",broad,@"broad_search",created,@"created_at",[NSNumber numberWithBool:NO],@"completed",[NSNumber numberWithBool:YES],@"refresh_requested",nil];
            if (![self searchMemoryRecordIsAdmissible:barrier]) { return 0; }
            [loaded addObject:barrier];
        }
        else if ([record isKindOfClass:[NSDictionary class]] && [record objectForKey:@"refresh_requested"] != nil &&
                 ![[record objectForKey:@"refresh_requested"] isKindOfClass:[NSNumber class]]) {
            return 0;
        }
    }
    while ([loaded count] > 64U) [loaded removeObjectAtIndex:0];
    [_findHistory addObjectsFromArray:loaded];
    _findHistoryLoadStatus=2;
    return 2;
}

- (BOOL)persistFindHistory
{
    if ([_searchMemoryPath length] == 0U || _findHistoryLoadStatus<=0) return NO;
    NSString *memoryRoot=[_searchMemoryPath stringByDeletingLastPathComponent];
    NSString *memoryName=[_searchMemoryPath lastPathComponent];
    if (_findHistoryLoadStatus==1) {
        struct stat st;
        if (lstat([_searchMemoryPath fileSystemRepresentation],&st)==0 || errno!=ENOENT) { _findHistoryLoadStatus=0; return NO; }
    }
    NSString *memoryPath=PCBLEXOwnedRegularChild(memoryRoot,memoryName,YES);
    if (memoryPath==nil) return NO;
    NSEnumerator *e=[_findHistory objectEnumerator]; NSDictionary *record=nil;
    while ((record=[e nextObject])!=nil)
        if (![self searchMemoryRecordIsAdmissible:record]) return NO;
    NSDictionary *memory = [NSDictionary dictionaryWithObjectsAndKeys:
        @"BINARY_LAB_SEARCH_MEMORY_V2", @"format",
        (_workspaceRoot != nil ? _workspaceRoot : @""), @"workspace_root",
        (_taskIdentifier != nil ? _taskIdentifier : @""), @"search_scope_identifier",
        [NSArray arrayWithArray:_findHistory], @"records",
        [NSDate date], @"updated_at", nil];
    /* G5C16 RD-14 (amend-provenance §7.2): the external-find search memory is host bookkeeping inside an owner call, not
     * an effect of the call: a closed-list host-cache section, recorded as PC_MJ_HOST_CACHE. */
    BOOL written;
    pc_mj_host_section_begin("PCBinaryLabExternalEvidenceManager.persistFindHistory");
    written = PCDurableWriteObject(memory, memoryPath);
    pc_mj_host_section_end();
    if (!written) return NO;
    if (PCBLEXOwnedRegularChild(memoryRoot,memoryName,NO)==nil) { _findHistoryLoadStatus=0; return NO; }
    _findHistoryLoadStatus=2;
    return YES;
}

/* ---- S4: the owner's typed receipts (licence decision, corpus frontier).  UNVERIFIED Objective-C; the receipt rules are the tested C
 * in Stage16/PCAcquisitionReceipt.c.  The conductor only ACCEPTS what these methods return. ---- */

static NSString *const PCBLEXLicenceLogName = @"licence-receipts.log";

/* the licence log sits beside the investigation-scoped search memory (owned, symlink-checked, durable writer); nil when no scope is bound */
- (NSString *)licenceLogPathAllowMissing:(BOOL)allowMissing
{
    if ([_searchMemoryPath length] == 0U) return nil;
    NSString *basename = [[[_searchMemoryPath lastPathComponent] stringByDeletingPathExtension] stringByAppendingString:@".licence-receipts.log"];
    return PCBLEXOwnedRegularChild([_searchMemoryPath stringByDeletingLastPathComponent], basename, allowMissing);
}

/* the log text as the owner holds it: the durable file when there is one, else this process's own (non-durable) record */
- (NSString *)licenceLogText
{
    NSString *path = [self licenceLogPathAllowMissing:YES];
    NSString *text = nil, *memory = _licenceLogMemory;
    pc_acqr_receipt receipt;
    unsigned int diskNext = 1U, memoryNext = 1U;
    const char *diskBytes, *memoryBytes;
    size_t diskLength, memoryLength;
    struct stat st;
    if (path == nil) return nil;
    if (lstat([path fileSystemRepresentation], &st) != 0) {
        if (errno != ENOENT) return nil;
        text = @"";
    } else {
        path = [self licenceLogPathAllowMissing:NO];
        if (path == nil) return nil;
        text = PCBLEXReadBoundUTF8TextWithLimit(path, 0ULL);
        if (text == nil || [text length] == 0U) return nil;
    }
    diskBytes = [text UTF8String];
    diskLength = [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    if (diskBytes == NULL || strlen(diskBytes) != diskLength) return nil;
    if ([text length] > 0U && pc_acqr_licence_log_latest(diskBytes, NULL, &receipt, &diskNext) == PC_ACQR_S_HOST_DEFECT) return nil;
    if (memory == nil) return text;
    memoryBytes = [memory UTF8String];
    memoryLength = [memory lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    if (memoryBytes == NULL || strlen(memoryBytes) != memoryLength) return nil;
    if ([memory length] > 0U && pc_acqr_licence_log_latest(memoryBytes, NULL, &receipt, &memoryNext) == PC_ACQR_S_HOST_DEFECT) return nil;
    if (memoryLength == diskLength && memcmp(memoryBytes, diskBytes, diskLength) == 0) return memory;
    if (memoryLength > diskLength && memoryNext > diskNext && memcmp(memoryBytes, diskBytes, diskLength) == 0) return memory;
    if (diskLength > memoryLength && diskNext > memoryNext && memcmp(diskBytes, memoryBytes, memoryLength) == 0) return text;
    return nil;
}

/* YES when nothing needed recording or the receipt is durable; NO when a decision was made but its receipt could not be made durable (the
 * decision stands; the caller reports the fact -- nothing is refused because of it). */
- (BOOL)recordLicenceReceiptFromTaskResult:(NSDictionary *)taskResult imageIdentity:(NSString *)imageIdentity
{
    pc_acqr_receipt receipt, latest;
    char line[PC_ACQR_ENCODED_MAX];
    unsigned int next = 1U;
    NSString *log, *path, *authority, *newLog;
    BOOL durable;
    if (![[taskResult objectForKey:@"licence_prompt_detected"] boolValue]) return YES;   /* nothing was asked: nothing to record */
    authority = [taskResult objectForKey:@"licence_authority"];
    log = [self licenceLogText];
    if (log == nil || ![authority isKindOfClass:[NSString class]] || ![imageIdentity isKindOfClass:[NSString class]]) return NO;
    if (pc_acqr_licence_log_latest([log UTF8String], NULL, &latest, &next) == PC_ACQR_S_HOST_DEFECT) return NO;   /* a corrupt log is never appended to */
    if (pc_acqr_mint_licence([imageIdentity UTF8String], ([[taskResult objectForKey:@"licence_accepted"] boolValue] ? PC_ACQR_LIC_ACCEPTED : PC_ACQR_LIC_DECLINED),
                             [authority UTF8String], next, &receipt) != PC_ACQR_S_VERIFIED || pc_acqr_encode(&receipt, line, sizeof(line)) == 0U) return NO;
    newLog = [log stringByAppendingFormat:@"%@%s\n", ([log length] > 0U && ![log hasSuffix:@"\n"] ? @"\n" : @""), line];
    [_licenceLogMemory release];
    _licenceLogMemory = [newLog copy];
    path = [self licenceLogPathAllowMissing:YES];
    if (path == nil) return NO;
    pc_mj_host_section_begin("PCBinaryLabExternalEvidenceManager.recordLicenceReceipt");
    durable = PCDurableWriteString(newLog, path, NSUTF8StringEncoding, NULL);
    pc_mj_host_section_end();
    return (durable && [self licenceLogPathAllowMissing:NO] != nil);
}

- (NSDictionary *)taskResult:(NSDictionary *)taskResult markingLicenceReceiptNotDurable:(BOOL)flag
{
    NSMutableDictionary *copy = [NSMutableDictionary dictionaryWithDictionary:taskResult];
    [copy setObject:[NSNumber numberWithBool:!flag] forKey:@"licence_receipt_durable"];
    return copy;
}

/* W1-09-004 A5 facts, plus (S4) what the owner retained: the authority that decided, and whether its receipt is durable.  No retry command. */
- (NSDictionary *)licenceUserActionFactsForTaskResult:(NSDictionary *)taskResult
{
    NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:PCBLEXLicenceUserActionFacts()];
    id authority = [taskResult objectForKey:@"licence_authority"];
    if ([authority isKindOfClass:[NSString class]] && [authority length] > 0U) [facts setObject:authority forKey:@"licence_authority"];
    if ([taskResult objectForKey:@"licence_receipt_durable"] != nil) [facts setObject:[taskResult objectForKey:@"licence_receipt_durable"] forKey:@"licence_receipt_durable"];
    return facts;
}

/* The owner's typed LICENCE receipt for `subject` (the disk image stat identity; nil/empty: the latest decision overall): VERIFIED with the
 * decision and its authority, UNAVAILABLE(LICENCE_NOT_ASKED) when none was recorded, HOST_DEFECT when the log is corrupt or unreadable.
 * Read-only.  Returns the encoded receipt line (never nil). */
- (NSString *)latestLicenceReceiptForSubject:(NSString *)subject
{
    pc_acqr_receipt receipt;
    char line[PC_ACQR_ENCODED_MAX];
    NSString *log = [self licenceLogText];
    if ([log length] == 0U && [_searchMemoryPath length] > 0U) {
        NSString *legacy = [[_searchMemoryPath stringByDeletingLastPathComponent] stringByAppendingPathComponent:PCBLEXLicenceLogName];
        struct stat st;
        if (lstat([legacy fileSystemRepresentation], &st) == 0 || errno != ENOENT) log = nil;
    }
    if (log == nil) {
        (void)pc_acqr_licence_log_latest("x", NULL, &receipt, NULL);   /* a deterministic corrupt-log defect receipt for an unreadable file */
    } else {
        (void)pc_acqr_licence_log_latest([log UTF8String], ([subject isKindOfClass:[NSString class]] && [subject length] > 0U ? [subject UTF8String] : NULL), &receipt, NULL);
    }
    if (pc_acqr_encode(&receipt, line, sizeof(line)) == 0U) return @"";   /* unencodable: the caller sees EMPTY, i.e. unavailable, never a made-up receipt */
    return [NSString stringWithUTF8String:line];
}

- (NSString *)filesystemFrontierSignatureForRoot:(NSString *)canonicalRoot
{
    if (![canonicalRoot isKindOfClass:[NSString class]] || [canonicalRoot length] == 0U)
        return @"UNKNOWN_FRONTIER";
    NSMutableArray *descriptors = [NSMutableArray array];
    struct statfs *mounts = NULL;
    int count = getmntinfo(&mounts, MNT_NOWAIT);
    int i;
    if (count<=0 || mounts==NULL) return nil;
    for (i = 0; i < count; i++) {
        NSString *mountPoint = [NSString stringWithUTF8String:mounts[i].f_mntonname];
        NSString *mountFrom = [NSString stringWithUTF8String:mounts[i].f_mntfromname];
        NSString *fsType = [NSString stringWithUTF8String:mounts[i].f_fstypename];
        if (mountPoint == nil || [mountPoint length]==0U) return nil;
        BOOL related = [self path:mountPoint isAtOrBelowMountPoint:canonicalRoot] ||
                       [self path:canonicalRoot isAtOrBelowMountPoint:mountPoint];
        if (!related) continue;
        [descriptors addObject:[NSString stringWithFormat:@"%@|%@|%@|%u|%d|%d",
            mountPoint, (mountFrom != nil ? mountFrom : @""), (fsType != nil ? fsType : @""),
            (unsigned int)mounts[i].f_flags, (int)mounts[i].f_fsid.val[0], (int)mounts[i].f_fsid.val[1]]];
    }
    struct stat rootStat;
    if (lstat([canonicalRoot fileSystemRepresentation], &rootStat) == 0) {
        [descriptors addObject:[NSString stringWithFormat:@"ROOT|%@|%llu|%llu|%llu|%llu|%llu",
            canonicalRoot, (unsigned long long)rootStat.st_dev, (unsigned long long)rootStat.st_ino,
            (unsigned long long)rootStat.st_size, (unsigned long long)rootStat.st_mtime,
            (unsigned long long)rootStat.st_ctime]];
    }
    [descriptors sortUsingSelector:@selector(compare:)];
    NSString *joined = [descriptors componentsJoinedByString:@"\n"];
    return PCBLEXHashString(([joined length] > 0U ? joined : canonicalRoot));
}

- (NSDictionary *)cachedSearchRecordForRoot:(NSString *)canonicalRoot pattern:(NSString *)namePattern frontierSignature:(NSString *)frontierSignature
{
    NSEnumerator *enumerator = [_findHistory reverseObjectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        if (![[record objectForKey:@"canonical_root"] isEqualToString:canonicalRoot]) continue;
        if (![[record objectForKey:@"frontier_signature"] isEqualToString:frontierSignature]) continue;
        if ([[record objectForKey:@"name_pattern"] caseInsensitiveCompare:namePattern] == NSOrderedSame) return record;
        if ([[record objectForKey:@"refresh_requested"] boolValue]) return nil;
    }
    return nil;
}

/* Accept only uniquely named snapshots belonging to the same root/frontier.
 * Never accept an arbitrary path supplied by a retained record. */
- (NSString *)ownedDomainIndexForRecord:(NSDictionary *)record
{
    NSString *root=[record objectForKey:@"canonical_root"], *frontier=[record objectForKey:@"frontier_signature"];
    NSString *indexPath=[record objectForKey:@"domain_index_path"];
    NSString *legacy=[self domainIndexPathForRoot:root frontierSignature:frontier];
    if (![indexPath isKindOfClass:[NSString class]] || ![legacy isKindOfClass:[NSString class]]) return nil;
    NSString *name=[indexPath lastPathComponent], *legacyName=[legacy lastPathComponent];
    BOOL valid=NO;
    {
        NSString *prefix=[[legacyName stringByDeletingPathExtension] stringByAppendingString:@"-"];
        if ([name hasPrefix:prefix] && [name hasSuffix:@".txt"] && [name length]==[prefix length]+64U+4U) {
            NSString *token=[name substringWithRange:NSMakeRange([prefix length],64U)];
            NSCharacterSet *nonHex=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet];
            valid=([token rangeOfCharacterFromSet:nonHex].location==NSNotFound);
        }
    }
    if (!valid) return nil;
    NSString *owned=PCBLEXOwnedRegularChild([legacy stringByDeletingLastPathComponent],name,NO);
    return (owned!=nil && [[indexPath stringByStandardizingPath] isEqualToString:[owned stringByStandardizingPath]] ? owned : nil);
}

- (NSString *)domainIndexPathForRoot:(NSString *)canonicalRoot frontierSignature:(NSString *)frontierSignature
{
    if ([_searchMemoryPath length] == 0U) return nil;
    NSString *directory = [_searchMemoryPath stringByDeletingLastPathComponent];
    NSString *identity = PCBLEXHashString([NSString stringWithFormat:@"%@\n%@", canonicalRoot, frontierSignature]);
    if ([identity length] > 24U) identity = [identity substringToIndex:24U];
    struct stat directoryStat;
    if (lstat([directory fileSystemRepresentation],&directoryStat)!=0 || !S_ISDIR(directoryStat.st_mode)) return nil;
    directory=PCBLEXTrustedDirectoryRoot(directory,NO);
    return (directory!=nil ? [directory stringByAppendingPathComponent:[NSString stringWithFormat:@"domain-index-%@.txt", identity]] : nil);
}

- (NSDictionary *)completeDomainIndexRecordForRoot:(NSString *)canonicalRoot frontierSignature:(NSString *)frontierSignature
{
    NSEnumerator *enumerator = [_findHistory reverseObjectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        if (![[record objectForKey:@"canonical_root"] isEqualToString:canonicalRoot]) continue;
        if (![[record objectForKey:@"frontier_signature"] isEqualToString:frontierSignature]) continue;
        if ([[record objectForKey:@"domain_index_complete"] boolValue] && [self ownedDomainIndexForRecord:record]!=nil) return record;
        if ([[record objectForKey:@"refresh_requested"] boolValue]) return nil;
    }
    return nil;
}

- (NSDictionary *)resultFromDomainIndexRecord:(NSDictionary *)indexRecord namePattern:(NSString *)namePattern maxResults:(unsigned int)maxResults searchReason:(NSString *)searchReason narrowingBasis:(NSString *)narrowingBasis
{
    NSString *indexPath = [indexRecord objectForKey:@"domain_index_path"];
    NSString *root = [indexRecord objectForKey:@"canonical_root"];
    NSString *frontier = [indexRecord objectForKey:@"frontier_signature"];
    NSString *ownedIndex = [self ownedDomainIndexForRecord:indexRecord];
    NSString *expectedHash=[indexRecord objectForKey:@"domain_index_sha256"];
    if (![indexPath isKindOfClass:[NSString class]] || ownedIndex==nil || ![expectedHash isKindOfClass:[NSString class]] || [expectedHash length]!=64U) return nil;
    indexPath=ownedIndex;
    struct stat before;
    struct stat opened;
    struct stat after;
    int descriptor;
    if (lstat([indexPath fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([indexPath fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }
    BOOL exhaustive = PCBLEXDomainIndexRecordIsExhaustive(indexRecord);
    NSPredicate *matcher = [NSPredicate predicateWithFormat:@"SELF LIKE[c] %@", namePattern];
    NSMutableArray *matches = [NSMutableArray array];
    NSMutableData *pending = [NSMutableData data];
    unsigned int checked = 0U;
    BOOL reachedLimit = NO;
    BOOL readFailed = NO;
    CC_SHA256_CTX hashContext; unsigned char digest[CC_SHA256_DIGEST_LENGTH]; char hex[(CC_SHA256_DIGEST_LENGTH*2)+1]; unsigned int hashIndex;
    CC_SHA256_Init(&hashContext);
    while (YES) {
        unsigned char buffer[65536U];
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count > 0) {
            CC_SHA256_Update(&hashContext,buffer,(CC_LONG)count);
            if (reachedLimit) continue; /* still authenticate the entire retained index */
            [pending appendBytes:buffer length:(NSUInteger)count];
        } else if (count == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            readFailed = YES;
            break;
        }
        const unsigned char *bytes = (const unsigned char *)[pending bytes];
        NSUInteger length = [pending length], lineStart = 0U, i = 0U;
        for (i = 0U; i < length; i++) {
            if (bytes[i] != '\n') continue;
            NSData *lineData = [pending subdataWithRange:NSMakeRange(lineStart, i - lineStart)];
            NSString *path = [[[NSString alloc] initWithData:lineData encoding:NSUTF8StringEncoding] autorelease];
            if ([path length] > 0U) {
                checked++;
                if ([matcher evaluateWithObject:[path lastPathComponent]]) {
                    [matches addObject:path];
                    if ([matches count] >= maxResults) { reachedLimit = YES; lineStart = i + 1U; break; }
                }
            }
            lineStart = i + 1U;
        }
        if (lineStart > 0U) [pending setData:[pending subdataWithRange:NSMakeRange(lineStart, [pending length] - lineStart)]];
    }
    CC_SHA256_Final(digest,&hashContext);
    for (hashIndex=0U;hashIndex<CC_SHA256_DIGEST_LENGTH;hashIndex++) sprintf(hex+(hashIndex*2),"%02x",digest[hashIndex]);
    hex[CC_SHA256_DIGEST_LENGTH*2]='\0';
    if (!readFailed && !reachedLimit && [pending length] > 0U) {
        NSString *path = [[[NSString alloc] initWithData:pending encoding:NSUTF8StringEncoding] autorelease];
        if ([path length] > 0U) {
            checked++;
            if ([matcher evaluateWithObject:[path lastPathComponent]]) { [matches addObject:path]; if ([matches count] >= maxResults) reachedLimit = YES; }
        }
    }
    if (readFailed || ![expectedHash isEqualToString:[NSString stringWithUTF8String:hex]] || fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino || opened.st_size != after.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        root,@"canonical_root",root,@"root",namePattern,@"name_pattern",searchReason,@"search_reason",narrowingBasis,@"narrowing_basis",
        frontier,@"frontier_signature",[NSNumber numberWithBool:PCBLEXPathIsBroadSearchRoot(root)],@"broad_search",matches,@"matches",
        [NSNumber numberWithBool:reachedLimit],@"bounded_at_limit",[NSNumber numberWithBool:NO],@"traversal_truncated",
        [NSNumber numberWithUnsignedInt:checked],@"indexed_entries_checked",[NSNumber numberWithBool:YES],@"completed",
        [NSNumber numberWithBool:YES],@"cache_hit",[NSNumber numberWithBool:YES],@"domain_index_hit",
        [NSNumber numberWithBool:YES],@"domain_index_complete",indexPath,@"domain_index_path",
        @"INVESTIGATION_DURABLE_DOMAIN_INDEX",@"cache_source",
        ([matches count] == 0U ? @"NEGATIVE_WITHIN_RETAINED_COMPLETE_INDEX_SNAPSHOT" : @"MATCHES_WITHIN_RETAINED_COMPLETE_INDEX_SNAPSHOT"),@"evidence_scope",
        @"Retained negative evidence is scoped to this captured complete index and matching mount/root frontier; it is not proof about unseen later descendant mutations. Request refresh to traverse again.",@"index_scope_note",
        @"ROOT_ENTRY_AND_RELATED_MOUNTS_ONLY",@"cache_freshness_basis",
        [NSDate date],@"created_at",[NSDate date],@"completed_at",nil];
    PCBLEXCarryDomainIndexDisclosure(indexRecord, record);   /* V58: counts as known, never an unknown written as 0 */
    if (!exhaustive) {
        /* D-01: the index never listed these parts, so it can say nothing about them. */
        [record setObject:([matches count] == 0U ? @"NEGATIVE_WITHIN_RETAINED_INDEX_SNAPSHOT_SKIPPED_PARTS_NOT_SEARCHED" : @"MATCHES_WITHIN_RETAINED_INDEX_SNAPSHOT_SKIPPED_PARTS_NOT_SEARCHED") forKey:@"evidence_scope"];
        [record setObject:@"Retained negative evidence is scoped to this captured index, which did NOT cover every part of the root: directories that could not be listed, entries whose attributes could not be read and remote filesystems that were skipped (see unreadable_directories, entry_errors and remote_filesystems_skipped; a count that is absent was never recorded for this index, so its parts are unknown) were not searched, so nothing is established about them. Run binary_lab_qualify_search_coverage to see the unsearched material." forKey:@"index_scope_note"];
    }
    [_findHistory addObject:record]; while ([_findHistory count] > 64U) [_findHistory removeObjectAtIndex:0];
    BOOL memoryPersisted=[self persistFindHistory];
    if (!memoryPersisted) { [self loadPersistedFindHistory]; [record setObject:@"Search-memory persistence could not be confirmed for this index result." forKey:@"search_memory_advisory"]; }
    [record setObject:[NSNumber numberWithBool:memoryPersisted] forKey:@"search_memory_persisted"];
    return PCBLEXOK(@"binary_lab_external_find", record);
}

- (NSDictionary *)searchMemoryForAbsoluteRoot:(NSString *)absoluteRoot
{
    BOOL isDirectory = NO; NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absoluteRoot isDirectory:&isDirectory error:&error];
    if (canonical == nil || !isDirectory) return PCBLEXModelRefusal(@"EXTERNAL_SEARCH_MEMORY_ROOT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error != nil ? error : @"Search-memory root must be a readable directory."));
    if ([self loadPersistedFindHistory]==0)
        return PCBLEXHostFaultUnknown(@"EXTERNAL_SEARCH_MEMORY_UNAVAILABLE", @"EXTERNAL_SEARCH_MEMORY_READABLE", PCBLEXStage(@"loadPersistedFindHistory"),
            [NSString stringWithFormat:@"Search memory is unavailable at %@.", (_searchMemoryPath ?: @"<unbound>")]);
    NSString *frontier = [self filesystemFrontierSignatureForRoot:canonical];
    NSMutableArray *records = [NSMutableArray array];
    NSEnumerator *e = [_findHistory objectEnumerator]; NSDictionary *r = nil;
    while ((r = [e nextObject]) != nil) if ([[r objectForKey:@"canonical_root"] isEqualToString:canonical]) [records addObject:r];
    return PCBLEXOK(@"binary_lab_search_memory", [NSDictionary dictionaryWithObjectsAndKeys:
        canonical,@"root",(frontier!=nil?frontier:@""),@"current_frontier_signature",records,@"records",
        (_searchMemoryPath != nil ? _searchMemoryPath : @""),@"memory_path",@"INVESTIGATION_DURABLE_SEARCH_MEMORY",@"scope",nil]);
}


- (NSString *)frontierSignatureForAbsoluteRoot:(NSString *)absoluteRoot failure:(PCBLEXFrontierFailure *)failure
{
    /*
     * Negative-claim freshness needs a descendant-sensitive frontier, not the
     * cheaper mount/root frontier used by ordinary filename-search caching.
     * Hash a deterministic lstat manifest for the declared finite corpus so a
     * later terminal review can detect layout/content-metadata changes anywhere
     * below the root.  This is deliberately machine-owned and bounded.
     */
#if defined(PC_COVERAGE_LIMIT_TESTING)
    const unsigned int maxEntries=4U;
#else
    const unsigned int maxEntries=500000U;
#endif
    BOOL isDirectory=NO; NSString *error=nil;
    /* G5C16 B-11 (amend-provenance §4.2): every nil return names its reason. */
    if (failure!=NULL) *failure=PCBLEXFrontierFailureNone;
    NSString *canonical=[self canonicalReadableAbsolutePath:absoluteRoot isDirectory:&isDirectory error:&error];
    if (canonical==nil) { if (failure!=NULL) *failure=PCBLEXFrontierFailureRootInvalid; return nil; }
    if (!isDirectory) { if (failure!=NULL) *failure=PCBLEXFrontierFailureRootNotDirectory; return nil; }

    NSArray *remoteMountPoints=[self remoteMountPoints];
    if (remoteMountPoints==nil) { if(failure!=NULL) *failure=PCBLEXFrontierFailureSubdirectoryUnreadable; return nil; }
    NSString *explicitRemoteRoot=[self remoteMountPointContainingPath:canonical mountPoints:remoteMountPoints];
    NSMutableArray *pending=[NSMutableArray arrayWithObject:canonical];
    unsigned int queue=0U, entries=0U;
    NSFileManager *fm=[NSFileManager defaultManager];
    CC_SHA256_CTX context;
    CC_SHA256_Init(&context);

    while(queue<[pending count]){
        NSString *dirPath=[pending objectAtIndex:queue++];
        NSArray *names=nil;
        @try { names=[fm contentsOfDirectoryAtPath:dirPath error:NULL]; }
        @catch(NSException *exception) { (void)exception; names=nil; }
        if(names==nil){
            /* A directory that vanished between its parent's listing and its own read is ENTRY_VANISHED; one that
             * is still there but cannot be listed is SUBDIRECTORY_UNREADABLE (a stable property of the corpus). */
            struct stat dirStat;
            if (failure!=NULL) *failure=((lstat((const char *)[dirPath fileSystemRepresentation],&dirStat)!=0 && (errno==ENOENT || errno==ENOTDIR))
                ? PCBLEXFrontierFailureEntryVanished : PCBLEXFrontierFailureSubdirectoryUnreadable);
            return nil;
        }
        NSArray *sorted=[names sortedArrayUsingSelector:@selector(compare:)];
        NSEnumerator *ne=[sorted objectEnumerator]; NSString *name=nil;
        while((name=[ne nextObject])!=nil){
            entries++; if(entries>maxEntries) { if (failure!=NULL) *failure=PCBLEXFrontierFailureEntryBoundExceeded; return nil; }
            NSString *child=[dirPath stringByAppendingPathComponent:name];
            NSString *remote=[self remoteMountPointContainingPath:child mountPoints:remoteMountPoints];
            if(remote!=nil && (explicitRemoteRoot==nil || ![remote isEqualToString:explicitRemoteRoot])) { if (failure!=NULL) *failure=PCBLEXFrontierFailureRemoteMountBelowRoot; return nil; }

            struct stat st;
            if(lstat((const char *)[child fileSystemRepresentation],&st)!=0) { if (failure!=NULL) *failure=PCBLEXFrontierFailureEntryVanished; return nil; }
            NSString *relative=([child hasPrefix:canonical] ? [child substringFromIndex:[canonical length]] : child);
            NSString *manifestLine=[NSString stringWithFormat:@"%@|%u|%llu|%llu|%lld|%lld|%lld|%lld\n",
                relative,(unsigned int)(st.st_mode & S_IFMT),
                (unsigned long long)st.st_dev,(unsigned long long)st.st_ino,
                (long long)st.st_size,(long long)st.st_mtimespec.tv_sec,
                (long long)st.st_ctimespec.tv_sec,(long long)st.st_ctimespec.tv_nsec];
            NSData *lineData=[manifestLine dataUsingEncoding:NSUTF8StringEncoding];
            CC_SHA256_Update(&context,[lineData bytes],(CC_LONG)[lineData length]);

            if(S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) [pending addObject:child];
        }
    }

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest,&context);
    NSMutableString *hex=[NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH*2U];
    unsigned int i=0U; for(i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) [hex appendFormat:@"%02x",digest[i]];
    NSString *mountFrontier=[self filesystemFrontierSignatureForRoot:canonical];
    if (mountFrontier==nil) { if(failure!=NULL) *failure=PCBLEXFrontierFailureSubdirectoryUnreadable; return nil; }
    NSString *material=[NSString stringWithFormat:@"FINITE_CORPUS_FRONTIER_V1|%@|%u|%@",hex,entries,(mountFrontier!=nil?mountFrontier:@"")];
    NSData *materialData=[material dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char finalDigest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256([materialData bytes],(CC_LONG)[materialData length],finalDigest);
    NSMutableString *finalHex=[NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH*2U];
    for(i=0U;i<CC_SHA256_DIGEST_LENGTH;i++) [finalHex appendFormat:@"%02x",finalDigest[i]];
    return finalHex;
}

- (NSDictionary *)qualifySearchCoverageAtAbsoluteRoot:(NSString *)absoluteRoot
                                              question:(NSString *)question
                                        expectedPaths:(NSArray *)expectedPaths
                                               aliases:(NSArray *)aliases
                                        contentMarkers:(NSArray *)contentMarkers
{
#if defined(PC_COVERAGE_LIMIT_TESTING)
    const unsigned int maxCorpusEntries=4U;
    const unsigned int maxRetainedFindings=2U;
#else
    const unsigned int maxCorpusEntries=500000U;
    const unsigned int maxRetainedFindings=10000U;
#endif
    if (!PCBLEXValidAuditString(question)) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_QUESTION_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_qualify_search_coverage requires a concrete material question.");
    if (![expectedPaths isKindOfClass:[NSArray class]] || ![aliases isKindOfClass:[NSArray class]] || ![contentMarkers isKindOfClass:[NSArray class]])
        return PCBLEXModelRefusal(@"SEARCH_COVERAGE_INPUT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"expected_paths, aliases and content_markers must be arrays.");
    if ([expectedPaths count]>128U || [aliases count]>128U || [contentMarkers count]>32U)
        return PCBLEXModelRefusal(@"SEARCH_COVERAGE_INPUT_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"Search coverage inputs exceed the bounded declared-corpus limits.");
    NSEnumerator *ve=nil; NSString *sv=nil;
    ve=[aliases objectEnumerator]; while((sv=[ve nextObject])!=nil) if(!PCBLEXValidAuditString(sv) || [sv length]>256U) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_ALIAS_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every alias must be a non-empty string of at most 256 characters.");
    ve=[contentMarkers objectEnumerator]; while((sv=[ve nextObject])!=nil) if(!PCBLEXValidAuditString(sv) || [sv length]>256U) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_MARKER_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every content marker must be a non-empty string of at most 256 characters.");

    BOOL isDirectory=NO; NSString *error=nil;
    NSString *canonical=[self canonicalReadableAbsolutePath:absoluteRoot isDirectory:&isDirectory error:&error];
    if(canonical==nil) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_ROOT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Declared corpus root is invalid."));
    if(!isDirectory) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_ROOT_NOT_DIRECTORY", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Declared corpus root must be a directory.");
    NSString *rootPrefix=[canonical hasSuffix:@"/"]?canonical:[canonical stringByAppendingString:@"/"];
    PCBLEXFrontierFailure frontierFailure=PCBLEXFrontierFailureNone;
    NSString *frontierBefore=[self frontierSignatureForAbsoluteRoot:canonical failure:&frontierFailure];
    BOOL frontierLimit=(frontierFailure==PCBLEXFrontierFailureEntryBoundExceeded);
    if(!PCBLEXValidAuditString(frontierBefore) && !frontierLimit) {
        /* G5C16 rule FR (amend-provenance §4.2): the reason decides the class. */
        if(frontierFailure==PCBLEXFrontierFailureSubdirectoryUnreadable || frontierFailure==PCBLEXFrontierFailureRemoteMountBelowRoot)
            /* Rev6 V6 (U5): an unreadable subdirectory or a remote mount below the root is a fact about the machine, not the model's
             * input; no complete-coverage authority can be minted over it (A2), and the facts say which reason applied. */
            return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_FRONTIER_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Could not bind a complete frontier: the mount census may be unavailable, a subdirectory unreadable, or a remote mount below the root. No coverage authority was minted.", [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"root",(frontierFailure==PCBLEXFrontierFailureRemoteMountBelowRoot?@"REMOTE_MOUNT_BELOW_ROOT":nil),@"frontier_failure",nil]);
        return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_FRONTIER_UNSTABLE", PC_DISP_SCIENTIFIC, @"The declared corpus changed while its frontier was being bound (an entry vanished). No coverage authority was minted; repeat against a stable corpus.", [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"root",[NSNumber numberWithInt:(int)frontierFailure],@"frontier_failure",nil]);
    }

    /* DERIVATIVE_SOURCE_MEDIA_AUTHORITY_V3_4.
     * A workspace extraction/preparation directory that declares an upstream
     * source image remains a derivative corpus.  Complete deterministic
     * coverage of this directory can support bounded claims about this
     * directory, but never exhaustion of the source image itself.  The model
     * must inspect/mount the exact source media and run coverage against that
     * mounted source before source-media absence may be qualified. */
    NSString *sourcePathManifest=[canonical stringByAppendingPathComponent:@"source-image-path.txt"];
    NSString *sourcePathText=PCBLEXReadBoundUTF8TextWithLimit(sourcePathManifest,64ULL*1024ULL);
    /* W3G2-002: the manifest's presence is the declaration.  An oversize or unreadable manifest (nil text) still makes
     * this a derivative directory (narrower negative scope); only an absent manifest makes it a direct corpus. */
    struct stat sourcePathManifestStat;
    BOOL derivativeSourceArtifactDeclared=(sourcePathText!=nil || lstat([sourcePathManifest fileSystemRepresentation],&sourcePathManifestStat)==0);
    NSString *declaredSourceArtifactPath=@"";
    if(sourcePathText!=nil){
        NSArray *sourceLines=[sourcePathText componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
        NSEnumerator *sourceLineEnumerator=[sourceLines objectEnumerator]; NSString *sourceLine=nil;
        while((sourceLine=[sourceLineEnumerator nextObject])!=nil){
            NSString *trimmed=[sourceLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if([trimmed length]>0U){ declaredSourceArtifactPath=trimmed; break; }
        }
    }
    NSString *sourceSHAManifest=[canonical stringByAppendingPathComponent:@"source-image-sha256.txt"];
    NSString *sourceSHAText=PCBLEXReadBoundUTF8TextWithLimit(sourceSHAManifest,64ULL*1024ULL);
    NSString *declaredSourceArtifactSHA256=@"";
    if(sourceSHAText!=nil){
        NSArray *shaTokens=[sourceSHAText componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSEnumerator *shaEnumerator=[shaTokens objectEnumerator]; NSString *shaToken=nil;
        while((shaToken=[shaEnumerator nextObject])!=nil){
            NSString *lower=[shaToken lowercaseString];
            if([lower length]==64U){ declaredSourceArtifactSHA256=lower; break; }
        }
    }
    NSString *corpusProvenanceClass=(derivativeSourceArtifactDeclared?@"DERIVATIVE_DIRECTORY_WITH_DECLARED_SOURCE_ARTIFACT":@"DIRECT_DECLARED_CORPUS");
    NSString *negativeAuthorityScope=(derivativeSourceArtifactDeclared?@"DERIVATIVE_DIRECTORY_ONLY":@"DECLARED_CORPUS");

    NSMutableArray *traversalMethods=[NSMutableArray arrayWithObjects:@"RECURSIVE_PATH_INVENTORY",@"MACHO_INVENTORY",@"BUNDLE_EXECUTABLE_MAP",@"PACKAGE_INVENTORY",nil];
    NSMutableArray *expectedMethods=[NSMutableArray arrayWithObject:@"EXPECTED_PATH_LOOKUP"];
    NSArray *machoMethods=[NSArray arrayWithObject:@"MACHO_INVENTORY"];
    NSMutableArray *bundleMethods=[NSMutableArray arrayWithObject:@"BUNDLE_EXECUTABLE_MAP"];
    NSMutableArray *markerMethods=[NSMutableArray array];
    if ([aliases count]>0U) [traversalMethods addObject:@"FILENAME_ALIAS_SEARCH"];
    if ([contentMarkers count]>0U) { [traversalMethods addObject:@"CONTENT_MARKER_SCAN"]; [markerMethods addObject:@"CONTENT_MARKER_SCAN"]; }
    if ([expectedPaths count]>0U && [aliases count]>0U) { [traversalMethods addObject:@"ARCHITECTURE_LAYOUT_DIVERGENCE_REVIEW"]; [expectedMethods addObject:@"ARCHITECTURE_LAYOUT_DIVERGENCE_REVIEW"]; [bundleMethods addObject:@"ARCHITECTURE_LAYOUT_DIVERGENCE_REVIEW"]; if ([contentMarkers count]>0U) [markerMethods addObject:@"ARCHITECTURE_LAYOUT_DIVERGENCE_REVIEW"]; }
    NSMutableArray *expectedResults=[NSMutableArray array];
    NSMutableArray *unsearched=[NSMutableArray array]; BOOL expectedIncomplete=NO, expectedMissing=NO; unsigned int expectedMeasured=0U;
    NSMutableSet *candidatePaths=[NSMutableSet set];
    ve=[expectedPaths objectEnumerator];
    while((sv=[ve nextObject])!=nil){
        if(![sv isKindOfClass:[NSString class]] || [sv length]==0U || ![sv hasPrefix:@"/"]) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_EXPECTED_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every expected path must be an absolute path inside the declared corpus.");
        NSString *standard=[[sv stringByStandardizingPath] stringByStandardizingPath];
        /* RC584 WO-07: containment is decided on the canonical form, like the root.  An alias spelling of a path inside the corpus is not outside. */
        if(![standard isEqualToString:canonical] && ![standard hasPrefix:rootPrefix]){
            NSString *canonicalSpelling=PCBLEXCanonicalPathForContainment(standard);
            if([canonicalSpelling isEqualToString:canonical] || [canonicalSpelling hasPrefix:rootPrefix]) standard=canonicalSpelling;
        }
        if(![standard isEqualToString:canonical] && ![standard hasPrefix:rootPrefix]) return PCBLEXModelRefusal(@"SEARCH_COVERAGE_EXPECTED_PATH_OUTSIDE_CORPUS", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"An expected path lies outside the declared corpus root.");
        BOOL dir=NO; BOOL present=[[NSFileManager defaultManager] fileExistsAtPath:standard isDirectory:&dir];
        BOOL measured=YES;
        if (!present) { struct stat st; NSString *spelling=PCBLEXCanonicalPathForContainment(standard); if (lstat([standard fileSystemRepresentation],&st)==0 || errno!=ENOENT || !([spelling isEqual:canonical] || [spelling hasPrefix:rootPrefix])) { measured=NO; expectedIncomplete=YES; [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:standard,@"path",@"EXPECTED_PATH_LOOKUP_FAILED",@"reason",expectedMethods,@"affected_methods",nil]]; } else expectedMissing=YES; }
        if (measured) expectedMeasured++;
        NSString *resolved=(present?[[[standard stringByResolvingSymlinksInPath] stringByStandardizingPath] copy]:nil);
        if(present && resolved!=nil && ![resolved isEqualToString:canonical] && ![resolved hasPrefix:rootPrefix]) { [resolved release]; return PCBLEXModelRefusal(@"SEARCH_COVERAGE_EXPECTED_PATH_ESCAPES_CORPUS", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"An expected path resolves outside the declared corpus root."); }
        if(present) [candidatePaths addObject:(resolved!=nil?resolved:standard)];
        NSMutableDictionary *observation=[NSMutableDictionary dictionaryWithObjectsAndKeys:sv,@"requested_path",(resolved!=nil?resolved:standard),@"canonical_path",nil];
        if (measured) { [observation setObject:[NSNumber numberWithBool:present] forKey:@"present"]; [observation setObject:[NSNumber numberWithBool:dir] forKey:@"is_directory"]; }
        [expectedResults addObject:observation];
        [resolved release];
    }

    NSMutableArray *aliasMatches=[NSMutableArray array];
    NSMutableArray *machoInventory=[NSMutableArray array];
    NSMutableArray *bundleInventory=[NSMutableArray array];
    NSMutableArray *bundleAliasMatches=[NSMutableArray array];
    NSMutableArray *packageInventory=[NSMutableArray array];
    NSMutableArray *contentMatches=[NSMutableArray array];
    NSMutableSet *skippedRemoteMounts=[NSMutableSet set];
    NSArray *remoteMountPoints=[self remoteMountPoints];
    NSString *explicitRemoteRoot=[self remoteMountPointContainingPath:canonical mountPoints:remoteMountPoints];
    NSMutableArray *pending=[NSMutableArray arrayWithObject:canonical];
    unsigned int queue=0U, entries=0U, directories=0U, files=0U;
    BOOL traversalIncomplete=NO, machoIncomplete=NO, bundleIncomplete=NO, markerIncomplete=NO;
    BOOL limitReached=NO, cancelled=NO, findingLimit=NO, censusUnavailable=(remoteMountPoints==nil), scanCensusUnavailable=(remoteMountPoints==nil);   /* No traversal with an unknown mount census. */
    NSTimeInterval started=[NSDate timeIntervalSinceReferenceDate];
    NSFileManager *fm=[NSFileManager defaultManager];

    while(!censusUnavailable && queue<[pending count]){
        if(entries>=maxCorpusEntries){limitReached=YES;break;}
        if([self externalEvidenceCancellationRequested]){cancelled=YES;break;}
        NSString *dirPath=[pending objectAtIndex:queue++]; directories++;
        NSArray *names=nil; @try{names=[fm contentsOfDirectoryAtPath:dirPath error:NULL];}@catch(NSException *exception){(void)exception;names=nil;}
        if(names==nil){traversalIncomplete=YES;[unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:dirPath,@"path",@"UNREADABLE_DIRECTORY",@"reason",traversalMethods,@"affected_methods",nil]];continue;}
        NSArray *sorted=[names sortedArrayUsingSelector:@selector(compare:)];
        NSEnumerator *ne=[sorted objectEnumerator]; NSString *name=nil;
        while((name=[ne nextObject])!=nil){
            entries++; if(entries>maxCorpusEntries){limitReached=YES;break;}
            NSString *child=[dirPath stringByAppendingPathComponent:name];
            NSString *remote=[self remoteMountPointContainingPath:child mountPoints:remoteMountPoints];
            if(remote!=nil && (explicitRemoteRoot==nil || ![remote isEqualToString:explicitRemoteRoot])){[skippedRemoteMounts addObject:remote];continue;}
            NSDictionary *attrs=nil; @try{attrs=[fm attributesOfItemAtPath:child error:NULL];}@catch(NSException *exception){(void)exception;attrs=nil;}
            if(attrs==nil){traversalIncomplete=YES;[unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"UNREADABLE_ENTRY",@"reason",traversalMethods,@"affected_methods",nil]];continue;}
            NSString *type=[attrs objectForKey:NSFileType]; BOOL dir=[type isEqualToString:NSFileTypeDirectory]; BOOL symlink=[type isEqualToString:NSFileTypeSymbolicLink];
            if(PCBLEXPathContainsAlias(name,aliases)){
                if([aliasMatches count]>=maxRetainedFindings){findingLimit=YES;} else {[aliasMatches addObject:child];[candidatePaths addObject:child];}
            }
            NSString *ext=[[name pathExtension] lowercaseString];
            if(([ext isEqualToString:@"pkg"]||[ext isEqualToString:@"mpkg"]||[ext isEqualToString:@"bom"]||[child rangeOfString:@"/Receipts/"].location!=NSNotFound)){
                if([packageInventory count]>=maxRetainedFindings) findingLimit=YES; else [packageInventory addObject:child];
            }
            if (PCBLEXIsOpaqueArchiveContainer(name,dir)) {
                traversalIncomplete=YES;
                [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    child,@"path",@"OPAQUE_ARCHIVE_CONTAINER_UNSEARCHED",@"reason",traversalMethods,@"affected_methods",
                    @"Mount or expand this container and rerun coverage against the expanded material before using corpus absence as authority.",@"required_action",nil]];
                continue;
            }
            if(dir && !symlink){[pending addObject:child];continue;}
            if(![type isEqualToString:NSFileTypeRegular]) continue;
            files++;

            BOOL machoInspectionComplete=NO;
            NSDictionary *macho=PCBLEXMachODescriptorForRegularFile(child,&machoInspectionComplete);
            if(!machoInspectionComplete){
                machoIncomplete=YES;
                [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"MACHO_HEADER_SCAN_FAILED",@"reason",machoMethods,@"affected_methods",nil]];
            } else if(macho!=nil){
                NSString *hash=[self sha256ForRegularFileAtPath:child failure:NULL];
                if(hash==nil){machoIncomplete=YES;[unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"MACHO_HASH_FAILED",@"reason",machoMethods,@"affected_methods",nil]];}
                else if([machoInventory count]>=maxRetainedFindings) findingLimit=YES;
                else {NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithDictionary:macho];[entry setObject:child forKey:@"canonical_path"];[entry setObject:hash forKey:@"sha256"];[machoInventory addObject:entry];}
                /* W1-09-020: a fat file whose architecture table could not be read whole has unknown slices; it is unsearched
                 * material (the corpus cannot read COMPLETE), not an inventoried file with no architectures. */
                if([[macho objectForKey:@"fat_header_incomplete"] boolValue]) {
                    machoIncomplete=YES;
                    [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"MACHO_FAT_HEADER_INCOMPLETE",@"reason",machoMethods,@"affected_methods",nil]];
                }
            }

            if([name isEqualToString:@"Info.plist"]){
                NSDictionary *plist=PCBLEXReadCoverageDictionaryPropertyList(child);
                if(plist==nil){bundleIncomplete=YES;[unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"BUNDLE_INFO_PLIST_UNREADABLE",@"reason",bundleMethods,@"affected_methods",nil]];}
                else {
                    NSString *identifier=([[plist objectForKey:@"CFBundleIdentifier"] isKindOfClass:[NSString class]]?[plist objectForKey:@"CFBundleIdentifier"]:@"");
                    NSString *executable=(PCBundleExecutableNameIsPlain([plist objectForKey:@"CFBundleExecutable"])?[plist objectForKey:@"CFBundleExecutable"]:@"");
                    if([identifier length]>0U || [executable length]>0U){
                        NSString *infoParent=[child stringByDeletingLastPathComponent];
                        BOOL standardContents=[[infoParent lastPathComponent] isEqualToString:@"Contents"];
                        NSString *bundle=(standardContents?[infoParent stringByDeletingLastPathComponent]:infoParent);
                        NSString *bundleLayout=(standardContents?@"CONTENTS":@"FLAT_OR_ALTERNATE");
                        NSMutableArray *candidateLocations=[NSMutableArray array];
                        NSMutableArray *executableCandidates=[NSMutableArray array];
                        NSString *executablePath=@""; BOOL executablePresent=NO;
                        if([executable length]>0U){
                            if(standardContents){
                                [candidateLocations addObject:[[infoParent stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:executable]];
                                [candidateLocations addObject:[infoParent stringByAppendingPathComponent:executable]];
                            } else {
                                [candidateLocations addObject:[infoParent stringByAppendingPathComponent:executable]];
                                [candidateLocations addObject:[[infoParent stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:executable]];
                                [candidateLocations addObject:[[[infoParent stringByAppendingPathComponent:@"Contents"] stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:executable]];
                                if([[infoParent lastPathComponent] isEqualToString:@"Resources"]){
                                    NSString *resourceContainer=[infoParent stringByDeletingLastPathComponent];
                                    [candidateLocations addObject:[resourceContainer stringByAppendingPathComponent:executable]];
                                    [candidateLocations addObject:[[resourceContainer stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:executable]];
                                }
                            }
                            NSMutableSet *seenCandidates=[NSMutableSet set];
                            NSEnumerator *cle=[candidateLocations objectEnumerator]; NSString *candidate=nil;
                            while((candidate=[cle nextObject])!=nil){
                                if([seenCandidates containsObject:candidate]) continue;
                                [seenCandidates addObject:candidate];
                                BOOL candidateDirectory=NO; BOOL present=[fm fileExistsAtPath:candidate isDirectory:&candidateDirectory] && !candidateDirectory;
                                if(present){
                                    NSString *resolvedCandidate=[[[candidate stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
                                    if(![resolvedCandidate isEqualToString:canonical] && ![resolvedCandidate hasPrefix:rootPrefix]){
                                        bundleIncomplete=YES;
                                        [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                                            candidate,@"path",resolvedCandidate,@"resolved_path",@"BUNDLE_EXECUTABLE_ESCAPES_CORPUS",@"reason",bundleMethods,@"affected_methods",nil]];
                                        present=NO;
                                    }
                                }
                                [executableCandidates addObject:[NSDictionary dictionaryWithObjectsAndKeys:candidate,@"path",[NSNumber numberWithBool:present],@"present",nil]];
                                if(!executablePresent && present){ executablePresent=YES; executablePath=candidate; }
                            }
                        }
                        NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:
                            bundle,@"bundle_path",child,@"info_plist_path",bundleLayout,@"bundle_layout",identifier,@"bundle_identifier",
                            executable,@"bundle_executable",executablePath,@"bundle_executable_path",
                            executableCandidates,@"bundle_executable_candidates",[NSNumber numberWithBool:executablePresent],@"bundle_executable_present",nil];
                        if([bundleInventory count]>=maxRetainedFindings) findingLimit=YES; else [bundleInventory addObject:entry];
                        if(PCBLEXPathContainsAlias(identifier,aliases)||PCBLEXPathContainsAlias(executable,aliases)||PCBLEXPathContainsAlias(bundle,aliases)){
                            if([bundleAliasMatches count]>=maxRetainedFindings) findingLimit=YES; else [bundleAliasMatches addObject:entry];
                            if(executablePresent) [candidatePaths addObject:executablePath]; else [candidatePaths addObject:bundle];
                        }
                    }
                }
            }

            if([contentMarkers count]>0U){
                NSMutableArray *matched=[NSMutableArray array];
                if(!PCBLEXScanRegularFileForMarkers(child,contentMarkers,matched)) { markerIncomplete=YES; [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",@"CONTENT_MARKER_SCAN_FAILED",@"reason",markerMethods,@"affected_methods",nil]]; }
                else if([matched count]>0U){
                    NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:child,@"canonical_path",matched,@"markers",nil];
                    if([contentMatches count]>=maxRetainedFindings) findingLimit=YES; else [contentMatches addObject:entry];
                    [candidatePaths addObject:child];
                }
            }
            if((entries%256U)==0U && [self externalEvidenceCancellationRequested]){cancelled=YES;break;}
        }
        if(limitReached||cancelled||findingLimit) break;
    }

    NSEnumerator *sre=[skippedRemoteMounts objectEnumerator]; NSString *rm=nil; while((rm=[sre nextObject])!=nil) [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:rm,@"path",@"REMOTE_FILESYSTEM_SKIPPED",@"reason",traversalMethods,@"affected_methods",nil]];

    if (!cancelled && !frontierLimit && !censusUnavailable) {
        PCBLEXFrontierFailure afterFailure=PCBLEXFrontierFailureNone;
        NSString *frontierAfter=[self frontierSignatureForAbsoluteRoot:canonical failure:&afterFailure];
        if (afterFailure==PCBLEXFrontierFailureEntryBoundExceeded) frontierLimit=YES;
        else if(!PCBLEXValidAuditString(frontierAfter) && afterFailure==PCBLEXFrontierFailureSubdirectoryUnreadable) censusUnavailable=YES;
        else if(!PCBLEXValidAuditString(frontierAfter)) return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_FRONTIER_UNSTABLE", PC_DISP_SCIENTIFIC, @"Could not rebind the declared corpus frontier after coverage.", nil);
        else if(!censusUnavailable && ![frontierBefore isEqualToString:frontierAfter]) return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_SOURCE_CHANGED", PC_DISP_SCIENTIFIC, @"The declared corpus frontier changed during coverage. No search-coverage authority was minted; repeat against a stable corpus snapshot.", nil);
    }
    NSArray *sortedCandidates=(expectedMissing ? [[candidatePaths allObjects] sortedArrayUsingSelector:@selector(compare:)] : [NSArray array]);
    traversalIncomplete=(traversalIncomplete || limitReached || findingLimit || cancelled || scanCensusUnavailable || [skippedRemoteMounts count]>0U);
    if (limitReached || findingLimit || cancelled || scanCensusUnavailable) [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:canonical,@"path",(cancelled?@"CANCELLED":(scanCensusUnavailable?@"FRONTIER_UNAVAILABLE":(findingLimit?@"FINDINGS_LIMIT":@"CORPUS_LIMIT"))),@"reason",traversalMethods,@"affected_methods",nil]];
    if (frontierLimit || (censusUnavailable && !scanCensusUnavailable)) [unsearched addObject:[NSDictionary dictionaryWithObjectsAndKeys:canonical,@"path",(censusUnavailable?@"FRONTIER_UNAVAILABLE":@"CORPUS_LIMIT"),@"reason",[NSArray array],@"affected_methods",nil]];
    NSMutableDictionary *omissionCounts=[NSMutableDictionary dictionary];
    for (NSDictionary *omission in unsearched) for (NSString *method in [omission objectForKey:@"affected_methods"]) [omissionCounts setObject:[NSNumber numberWithUnsignedInteger:[[omissionCounts objectForKey:method] unsignedIntegerValue]+1U] forKey:method];
    NSString *traversalStatus=(directories==0U?@"UNAVAILABLE":@"PARTIAL");
    BOOL complete=([unsearched count]==0U && !traversalIncomplete);
    NSString *disposition=(complete?@"COMPLETE_FOR_DECLARED_CORPUS":@"INCOMPLETE_UNSEARCHED_MATERIAL");
    NSMutableArray *methods=[NSMutableArray array];
#define PCBL_COVERAGE_METHOD(_name,_status,_count) [methods addObject:[NSDictionary dictionaryWithObjectsAndKeys:_name,@"method",_status,@"status",[NSNumber numberWithUnsignedInt:(unsigned int)(_count)],@"findings_count",([omissionCounts objectForKey:_name]?:[NSNumber numberWithInt:0]),@"unsearched_count",nil]]
    PCBL_COVERAGE_METHOD(@"EXPECTED_PATH_LOOKUP",([expectedPaths count]>0U?(expectedIncomplete?(expectedMeasured==0U?@"UNAVAILABLE":@"PARTIAL"):@"COMPLETE"):@"NOT_APPLICABLE"),expectedMeasured);
    PCBL_COVERAGE_METHOD(@"RECURSIVE_PATH_INVENTORY",(traversalIncomplete?traversalStatus:@"COMPLETE"),entries);
    PCBL_COVERAGE_METHOD(@"FILENAME_ALIAS_SEARCH",([aliases count]>0U?(traversalIncomplete?traversalStatus:@"COMPLETE"):@"NOT_APPLICABLE"),[aliasMatches count]);
    PCBL_COVERAGE_METHOD(@"MACHO_INVENTORY",(traversalIncomplete?traversalStatus:(machoIncomplete?@"PARTIAL":@"COMPLETE")),[machoInventory count]);
    PCBL_COVERAGE_METHOD(@"BUNDLE_EXECUTABLE_MAP",(traversalIncomplete?traversalStatus:(bundleIncomplete?@"PARTIAL":@"COMPLETE")),[bundleInventory count]);
    PCBL_COVERAGE_METHOD(@"PACKAGE_INVENTORY",(traversalIncomplete?traversalStatus:@"COMPLETE"),[packageInventory count]);
    PCBL_COVERAGE_METHOD(@"CONTENT_MARKER_SCAN",([contentMarkers count]>0U?(traversalIncomplete?traversalStatus:(markerIncomplete?@"PARTIAL":@"COMPLETE")):@"NOT_APPLICABLE"),[contentMatches count]);
    PCBL_COVERAGE_METHOD(@"ARCHITECTURE_LAYOUT_DIVERGENCE_REVIEW",([expectedPaths count]>0U&&[aliases count]>0U?(traversalIncomplete?traversalStatus:((expectedIncomplete||bundleIncomplete||markerIncomplete)?@"PARTIAL":@"COMPLETE")):@"NOT_APPLICABLE"),[sortedCandidates count]);
#undef PCBL_COVERAGE_METHOD

    if(cancelled) return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_CANCELLED", PC_DISP_SCIENTIFIC, @"Declared corpus coverage was cancelled. No coverage authority was minted.", [NSDictionary dictionaryWithObjectsAndKeys:methods,@"discovery_methods",unsearched,@"unsearched_material",expectedResults,@"expected_path_results",aliasMatches,@"filename_alias_matches",machoInventory,@"macho_inventory",bundleInventory,@"bundle_inventory",bundleAliasMatches,@"bundle_alias_matches",packageInventory,@"package_inventory",contentMatches,@"content_marker_matches",sortedCandidates,@"layout_divergence_candidates",nil]);
    if (censusUnavailable) {
        NSDictionary *partial=[NSDictionary dictionaryWithObjectsAndKeys:@"INCOMPLETE_UNSEARCHED_MATERIAL",@"coverage_disposition",@"NONE",@"negative_claim_authority",@"",@"corpus_frontier_signature",methods,@"discovery_methods",unsearched,@"unsearched_material",expectedResults,@"expected_path_results",aliasMatches,@"filename_alias_matches",machoInventory,@"macho_inventory",bundleInventory,@"bundle_inventory",bundleAliasMatches,@"bundle_alias_matches",packageInventory,@"package_inventory",contentMatches,@"content_marker_matches",sortedCandidates,@"layout_divergence_candidates",nil];
        return PCBLEXEnvironmentRefusal(@"SEARCH_COVERAGE_FRONTIER_UNAVAILABLE",PC_DISP_SCIENTIFIC,@"The mount census or a subdirectory was unavailable; observations are partial and no complete coverage authority was minted.",partial);
    }
    if (frontierLimit || limitReached || findingLimit) {
        NSString *reason=(findingLimit ? @"FINDINGS_LIMIT" : @"CORPUS_LIMIT");
        /* Partial observations are never a SEARCH_COVERAGE authority, a corpus absence, or a complete frontier. */
        NSDictionary *partial=[NSDictionary dictionaryWithObjectsAndKeys:
            @"SEARCH_COVERAGE_PARTIAL",@"schema_id",@"INCOMPLETE_UNSEARCHED_MATERIAL",@"coverage_disposition",
            @"NONE",@"negative_claim_authority",canonical,@"corpus_root",@"",@"corpus_frontier_signature",
            reason,@"limit_reason",question,@"question",methods,@"discovery_methods",[NSArray arrayWithArray:unsearched],@"unsearched_material",
            expectedResults,@"expected_path_results",aliasMatches,@"filename_alias_matches",machoInventory,@"macho_inventory",
            bundleInventory,@"bundle_inventory",bundleAliasMatches,@"bundle_alias_matches",packageInventory,@"package_inventory",
            contentMatches,@"content_marker_matches",sortedCandidates,@"layout_divergence_candidates",
            @"Observations are partial; no corpus absence or complete frontier is established.",@"limitation",nil];
        return PCBLEXOK(@"binary_lab_qualify_search_coverage",partial);
    }

    NSArray *fingerprintExpected=[expectedPaths sortedArrayUsingSelector:@selector(compare:)];
    NSArray *fingerprintAliases=[aliases sortedArrayUsingSelector:@selector(compare:)];
    NSArray *fingerprintMarkers=[contentMarkers sortedArrayUsingSelector:@selector(compare:)];
    NSString *coverageFingerprintMaterial=[NSString stringWithFormat:
        @"SEARCH_COVERAGE_AUTHORITY|ROOT=%u:%@|FRONTIER=%u:%@|QUESTION=%u:%@|EXPECTED=%@|ALIASES=%@|MARKERS=%@|PROVENANCE=%@|SOURCE=%@|SOURCE_SHA=%@",
        (unsigned int)[canonical length],canonical,(unsigned int)[frontierBefore length],frontierBefore,
        (unsigned int)[question length],question,[fingerprintExpected componentsJoinedByString:@"\x1f"],
        [fingerprintAliases componentsJoinedByString:@"\x1f"],[fingerprintMarkers componentsJoinedByString:@"\x1f"],
        corpusProvenanceClass,declaredSourceArtifactPath,declaredSourceArtifactSHA256];
    NSString *coverageAuthorityFingerprint=PCBLEXHashString(coverageFingerprintMaterial);

    NSDictionary *record=[NSDictionary dictionaryWithObjectsAndKeys:
        @"SEARCH_COVERAGE",@"schema_id",[NSNumber numberWithBool:YES],@"machine_owned",
        coverageAuthorityFingerprint,@"coverage_authority_fingerprint",
        question,@"question",canonical,@"corpus_root",frontierBefore,@"corpus_frontier_signature",
        disposition,@"coverage_disposition",methods,@"discovery_methods",expectedResults,@"expected_path_results",
        aliasMatches,@"filename_alias_matches",machoInventory,@"macho_inventory",bundleInventory,@"bundle_inventory",
        bundleAliasMatches,@"bundle_alias_matches",packageInventory,@"package_inventory",contentMatches,@"content_marker_matches",
        sortedCandidates,@"layout_divergence_candidates",([expectedPaths count]>0U && [aliases count]>0U && (expectedIncomplete||traversalIncomplete||bundleIncomplete||markerIncomplete))?@"INCOMPLETE_UNSEARCHED_MATERIAL":([sortedCandidates count]>0U?@"LAYOUT_DIVERGENCE_CANDIDATES_FOUND":@"NO_LAYOUT_DIVERGENCE_CANDIDATE_FOUND"),@"architecture_layout_divergence_review",
        [NSArray arrayWithArray:unsearched],@"unsearched_material",[NSNumber numberWithUnsignedInt:entries],@"entries_inspected",
        [NSNumber numberWithUnsignedInt:directories],@"directories_scanned",[NSNumber numberWithUnsignedInt:files],@"files_processed",
        [NSNumber numberWithUnsignedInt:(unsigned int)[skippedRemoteMounts count]],@"remote_filesystems_skipped",
        [NSNumber numberWithDouble:([NSDate timeIntervalSinceReferenceDate]-started)],@"elapsed_seconds",
        expectedPaths,@"expected_paths",aliases,@"aliases",contentMarkers,@"content_markers",
        corpusProvenanceClass,@"corpus_provenance_class",negativeAuthorityScope,@"negative_authority_scope",
        [NSNumber numberWithBool:derivativeSourceArtifactDeclared],@"derivative_source_artifact_declared",
        declaredSourceArtifactPath,@"declared_source_artifact_path",declaredSourceArtifactSHA256,@"declared_source_artifact_sha256",
        [NSNumber numberWithBool:!derivativeSourceArtifactDeclared],@"source_artifact_completeness_authority",
        [NSDate date],@"created_at",@"NONE",@"negative_claim_authority",nil];
    return PCBLEXOK(@"binary_lab_qualify_search_coverage",record);
}

- (NSDictionary *)inventoryMachOTreeAtAbsoluteRoot:(NSString *)absoluteRoot
{
    NSDictionary *coverage=[self qualifySearchCoverageAtAbsoluteRoot:absoluteRoot
        question:@"Deterministically inventory every Mach-O in the declared finite corpus."
        expectedPaths:[NSArray array] aliases:[NSArray array] contentMarkers:[NSArray array]];
    if(![[coverage objectForKey:@"ok"] boolValue]) return coverage;
    NSDictionary *payload=[coverage objectForKey:@"result"];
    return PCBLEXOK(@"binary_lab_inventory_macho_tree",[NSDictionary dictionaryWithObjectsAndKeys:
        [payload objectForKey:@"corpus_root"],@"corpus_root",[payload objectForKey:@"corpus_frontier_signature"],@"corpus_frontier_signature",
        [payload objectForKey:@"coverage_disposition"],@"coverage_disposition",[payload objectForKey:@"macho_inventory"],@"macho_inventory",
        [payload objectForKey:@"unsearched_material"],@"unsearched_material",
        ([payload objectForKey:@"coverage_authority_fingerprint"]!=nil?[payload objectForKey:@"coverage_authority_fingerprint"]:@""),@"coverage_authority_fingerprint",
        [NSNumber numberWithBool:[[payload objectForKey:@"coverage_disposition"] isEqual:@"COMPLETE_FOR_DECLARED_CORPUS"]],@"complete",   /* W1-09-020 */
        @"MACHO_TREE_INVENTORY",@"schema_id",nil]);
}

/* No live caller requires it; keeping
 * it would let unaudited provenance satisfy the current search contract. */


- (NSDictionary *)findUnderAbsoluteRoot:(NSString *)absoluteRoot
                            namePattern:(NSString *)namePattern
                             maxResults:(unsigned int)maxResults
                           searchReason:(NSString *)searchReason
                         narrowingBasis:(NSString *)narrowingBasis
                                refresh:(BOOL)refresh
{
    if (![namePattern isKindOfClass:[NSString class]] || [namePattern length] == 0U)
        return PCBLEXModelRefusal(@"EXTERNAL_FIND_PATTERN_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_external_find requires a non-empty basename pattern.");
    /* R2 (Charter: records are information, not permission): search_reason and narrowing_basis are recorded with the search history
     * when the model gives them and are never required; the find's validity does not depend on its justification. */
    if (!PCBLEXValidAuditString(searchReason)) searchReason = @"";
    if (!PCBLEXValidAuditString(narrowingBasis)) narrowingBasis = @"";
    if (maxResults < 1U) maxResults = 1U;
    if (maxResults > 200U) maxResults = 200U;

    BOOL isDirectory = NO; NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absoluteRoot isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"EXTERNAL_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (!isDirectory) return PCBLEXModelRefusal(@"EXTERNAL_NOT_DIRECTORY", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"binary_lab_external_find root must be a directory.");

    NSArray *remoteMountPoints = [self remoteMountPoints];
    NSString *frontierSignature = [self filesystemFrontierSignatureForRoot:canonical];
    if (remoteMountPoints==nil || frontierSignature==nil)
        return PCBLEXOK(@"binary_lab_external_find",[NSDictionary dictionaryWithObjectsAndKeys:canonical,@"root",namePattern,@"name_pattern",[NSArray array],@"matches",[NSNumber numberWithBool:YES],@"traversal_truncated",[NSNumber numberWithBool:NO],@"domain_index_complete",[NSNumber numberWithBool:NO],@"domain_index_exhaustive",@"The mount census is unavailable; no traversal was attempted and no absence is established.",@"index_scope_note",nil]);
    BOOL cacheReady=([self loadPersistedFindHistory]!=0);
    BOOL broadSearch = PCBLEXPathIsBroadSearchRoot(canonical);
    NSDictionary *cached = (refresh || !cacheReady ? nil : [self cachedSearchRecordForRoot:canonical pattern:namePattern frontierSignature:frontierSignature]);
    if (cached != nil) {
        BOOL completed = [[cached objectForKey:@"completed"] boolValue];
        BOOL truncated = [[cached objectForKey:@"traversal_truncated"] boolValue];
        BOOL bounded = [[cached objectForKey:@"bounded_at_limit"] boolValue];
        id storedMatches=[cached objectForKey:@"matches"];
        BOOL validMatches=[storedMatches isKindOfClass:[NSArray class]];
        if (validMatches) { NSEnumerator *matchesEnumerator=[storedMatches objectEnumerator]; id match; while ((match=[matchesEnumerator nextObject])!=nil) if (![match isKindOfClass:[NSString class]]) { validMatches=NO; break; } }
        if (validMatches && [[cached objectForKey:@"domain_index_complete"] boolValue]) {
            NSString *owned=[self ownedDomainIndexForRecord:cached], *expected=[cached objectForKey:@"domain_index_sha256"];
            NSString *actual=(owned!=nil ? [self sha256ForRegularFileAtPath:owned failure:NULL] : nil);
            if (![expected isKindOfClass:[NSString class]] || [expected length]!=64U || ![actual isEqualToString:expected]) validMatches=NO;
        }
        if (completed && !truncated && !bounded && validMatches) {
            NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:cached];
            NSArray *cachedMatches=[payload objectForKey:@"matches"];
            if ([cachedMatches isKindOfClass:[NSArray class]] && [cachedMatches count]>maxResults) {
                [payload setObject:[cachedMatches subarrayWithRange:NSMakeRange(0U,maxResults)] forKey:@"matches"];
                [payload setObject:[NSNumber numberWithBool:YES] forKey:@"bounded_at_limit"];
            }
            [payload setObject:[NSNumber numberWithBool:YES] forKey:@"cache_hit"];
            [payload setObject:@"INVESTIGATION_DURABLE_SEARCH_MEMORY" forKey:@"cache_source"];
            /* W3G2-001: the cache key's frontier covers the mount table and the root entry only, so a reused result says so,
             * as the domain-index path already does: it is a snapshot, not proof about later changes below the root. */
            [payload setObject:@"ROOT_ENTRY_AND_RELATED_MOUNTS_ONLY" forKey:@"cache_freshness_basis"];
            [payload setObject:@"Reused search result scoped to the retained snapshot and matching mount/root frontier; changes below the root since it was recorded are not detected. Request refresh to traverse again if the tree may have changed." forKey:@"index_scope_note"];
            return PCBLEXOK(@"binary_lab_external_find", payload);
        }
    }

    NSDictionary *domainIndexRecord = (refresh || !cacheReady ? nil : [self completeDomainIndexRecordForRoot:canonical frontierSignature:frontierSignature]);
    if (domainIndexRecord != nil) {
        NSDictionary *indexed = [self resultFromDomainIndexRecord:domainIndexRecord namePattern:namePattern maxResults:maxResults searchReason:searchReason narrowingBasis:narrowingBasis];
        if (indexed != nil) return indexed;
    }


    NSMutableDictionary *historyRecord = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        canonical,@"canonical_root",namePattern,@"name_pattern",searchReason,@"search_reason",narrowingBasis,@"narrowing_basis",
        frontierSignature,@"frontier_signature",[NSNumber numberWithBool:broadSearch],@"broad_search",[NSNumber numberWithBool:NO],@"completed",[NSNumber numberWithBool:refresh],@"refresh_requested",[NSDate date],@"created_at",nil];
    if (cacheReady) { [_findHistory addObject:historyRecord]; while ([_findHistory count] > 64U) [_findHistory removeObjectAtIndex:0]; }
    BOOL pendingPersisted=(cacheReady && [self persistFindHistory]);
    if (!pendingPersisted && refresh) _findHistoryLoadStatus=-1;

    NSString *legacyIndexPath = (pendingPersisted ? [self domainIndexPathForRoot:canonical frontierSignature:frontierSignature] : nil);
    NSString *snapshotToken = PCBLEXHashString([[NSProcessInfo processInfo] globallyUniqueString]);
    NSString *domainIndexPath = ([legacyIndexPath length]>0U && [snapshotToken length]==64U ?
        PCBLEXOwnedRegularChild([legacyIndexPath stringByDeletingLastPathComponent],
            [NSString stringWithFormat:@"%@-%@.txt",[[legacyIndexPath lastPathComponent] stringByDeletingPathExtension],snapshotToken],YES) : nil);
    NSString *domainIndexDirectory = ([domainIndexPath length] > 0U ? [domainIndexPath stringByDeletingLastPathComponent] : nil);
    NSString *partialDomainIndexName = ([domainIndexPath length] > 0U ?
        [NSString stringWithFormat:@"%@.partial-%@",[domainIndexPath lastPathComponent],[[NSProcessInfo processInfo] globallyUniqueString]] : nil);
    NSString *partialDomainIndexPath = ([partialDomainIndexName length] > 0U ?
        PCBLEXOwnedRegularChild(domainIndexDirectory,partialDomainIndexName,YES) : nil);
    NSFileHandle *domainIndexHandle = nil; NSMutableString *domainIndexBuffer = [NSMutableString string]; BOOL domainIndexWritable = NO; unsigned int domainIndexEntryCount = 0U;
    if ([partialDomainIndexPath length] > 0U) {
        domainIndexHandle = [PCBLEXOpenExclusiveIndexHandle(partialDomainIndexPath) retain];
        domainIndexWritable = (domainIndexHandle != nil);
    }

    /* Rev6 V6 (D-03-LIMITS, Charter "no default caps on turns, time or cost"): the search has no time or work cap of its own; the
     * user's Stop ends it (externalEvidenceCancellationRequested).  Two bounds remain, each tied to the resource it protects (A3):
     * the entry bound caps the in-memory pending-directory queue (one path per inspected entry), and the stall bound stops a
     * traversal whose filesystem call has hung (a dead mount).  Either stop returns the matches found as an incomplete result. */
    /* REV6.EXTEV.FIND_ENTRY_BOUND (Debug, PANTHEON_FAULT_CAPACITY=REV6.EXTEV.FIND_ENTRY_BOUND=<n>): lowers the entry bound so the G5
     * can reach the ENTRY_BOUND stop on a small tree; Release compiles it to the constant. */
    const unsigned int maxEntriesToInspect = (unsigned int)PC_FAULT_CAPACITY("REV6.EXTEV.FIND_ENTRY_BOUND", 250000U);
    const NSTimeInterval maxNoProgressSeconds = 60.0, progressInterval = 1.0;
    const unsigned int progressEntryInterval = 1000U;
    NSPredicate *matcher = [NSPredicate predicateWithFormat:@"SELF LIKE[c] %@", namePattern];
    NSMutableArray *matches = [NSMutableArray array], *pendingDirectories = [NSMutableArray arrayWithObject:canonical];
    char resolvedRootBuffer[MAXPATHLEN];
    const char *rootFS=[canonical fileSystemRepresentation];
    NSString *resolvedRoot=(rootFS!=NULL && realpath(rootFS,resolvedRootBuffer)!=NULL ?
        [[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolvedRootBuffer length:strlen(resolvedRootBuffer)] : nil);
    NSString *explicitRemoteRoot = [self remoteMountPointContainingPath:canonical mountPoints:remoteMountPoints];
    NSMutableSet *skippedRemoteMounts = [NSMutableSet set];
    unsigned int queueIndex=0U,directoriesScanned=0U,entriesInspected=0U,filesProcessed=0U,unreadableDirectories=0U,entryErrors=0U;
    BOOL traversalTruncated = NO;
    BOOL cancellationObserved = NO;
    BOOL entryBoundObserved = NO;
    BOOL noProgressObserved = NO;
    NSTimeInterval startedAt=[NSDate timeIntervalSinceReferenceDate], lastProgressReportAt=startedAt, lastForwardProgressAt=startedAt;
    unsigned int lastProgressEntryCount=0U;

    [self reportFindProgressForRoot:canonical directoriesScanned:0 entriesInspected:0 filesProcessed:0 matchesFound:0 remoteFilesystemsSkipped:0 elapsed:0.0 phase:@"starting"];

    while (queueIndex < [pendingDirectories count] && [matches count] < maxResults) {
        NSTimeInterval now=0.0;
        if ([self externalEvidenceCancellationRequested]) { cancellationObserved=YES; traversalTruncated=YES; break; }
        if (entriesInspected >= maxEntriesToInspect) { entryBoundObserved=YES; traversalTruncated=YES; break; }

        NSAutoreleasePool *directoryPool=[[NSAutoreleasePool alloc] init];
        NSString *directoryPath=[pendingDirectories objectAtIndex:queueIndex++]; NSMutableData *entryTypes=[NSMutableData data];
        NSArray *names=PCBLEXFindDirectoryEntries(directoryPath,canonical,resolvedRoot,entryTypes); const unsigned char *entryTypeBytes=(const unsigned char *)[entryTypes bytes]; NSUInteger entryIndex=0U;
        /* On mutable trees d_type can be stale even for a non-directory. Use
         * lstat there, preserving the live type and error accounting. */
        struct statfs directoryFS;
        BOOL directoryReadOnly=(statfs([directoryPath fileSystemRepresentation],&directoryFS)==0 && (directoryFS.f_flags & MNT_RDONLY)!=0);
        NSTimeInterval afterList=[NSDate timeIntervalSinceReferenceDate]; directoriesScanned++; lastForwardProgressAt=afterList;
        if (names==nil) { unreadableDirectories++; [directoryPool release]; continue; }

        NSEnumerator *nameEnumerator=[names objectEnumerator]; NSString *name=nil;
        while ((name=[nameEnumerator nextObject]) != nil) {
            unsigned char childType=entryTypeBytes[entryIndex++];
            entriesInspected++;
            if (entriesInspected > maxEntriesToInspect) { entryBoundObserved=YES; traversalTruncated=YES; break; }
            if (![name isKindOfClass:[NSString class]]) { entryErrors++; continue; }
            NSString *childPath=nil;
            @try { childPath=[directoryPath stringByAppendingPathComponent:name]; } @catch (NSException *exception) { (void)exception; childPath=nil; }
            if (childPath==nil) { entryErrors++; continue; }
            NSString *childRemoteMount=[self remoteMountPointContainingPath:childPath mountPoints:remoteMountPoints];
            if (childRemoteMount!=nil && (explicitRemoteRoot==nil || ![childRemoteMount isEqualToString:explicitRemoteRoot])) { [skippedRemoteMounts addObject:childRemoteMount]; continue; }

            if (domainIndexWritable) {
                if ([childPath rangeOfString:@"\n"].location != NSNotFound || [childPath rangeOfString:@"\r"].location != NSNotFound) domainIndexWritable=NO;
                else { [domainIndexBuffer appendFormat:@"%@\n",childPath]; domainIndexEntryCount++; if ([domainIndexBuffer length]>=65536U && !PCBLEXFlushIndexBuffer(domainIndexHandle,domainIndexBuffer)) domainIndexWritable=NO; }
            }

            BOOL childTypeKnown=(childType!=DT_UNKNOWN);
            /* d_type is only a snapshot. Recheck any directory before queueing
             * so a replacement symlink cannot acquire directory authority. */
            if (!childTypeKnown || childType==DT_DIR || !directoryReadOnly) {
                childTypeKnown=NO;
                struct stat childStat; const char *childFS=NULL;
                @try { childFS=[childPath fileSystemRepresentation]; } @catch (NSException *exception) { (void)exception; childFS=NULL; }
                if (childFS!=NULL && lstat(childFS,&childStat)==0) { childTypeKnown=YES; childType=(S_ISLNK(childStat.st_mode) ? DT_LNK : (S_ISDIR(childStat.st_mode) ? DT_DIR : DT_REG)); }
            }
            now=[NSDate timeIntervalSinceReferenceDate];
            /* REV6.EXTEV.FIND_STALL (Debug, PANTHEON_FAULT_FAIL=REV6.EXTEV.FIND_STALL): the real stall branch, forced */
            if ((now-lastForwardProgressAt)>maxNoProgressSeconds || PC_FAULT_FAILS("REV6.EXTEV.FIND_STALL")) { noProgressObserved=YES; traversalTruncated=YES; break; }
            lastForwardProgressAt=now;
            if ([matcher evaluateWithObject:name]) { [matches addObject:childPath]; if ([matches count]>=maxResults) break; }
            if (!childTypeKnown) { entryErrors++; continue; }
            BOOL isSymbolicLink=(childType==DT_LNK); BOOL isChildDirectory=(childType==DT_DIR);
            if (!isChildDirectory) filesProcessed++; if (isChildDirectory && !isSymbolicLink) [pendingDirectories addObject:childPath];
            now=[NSDate timeIntervalSinceReferenceDate];
            if ((now-lastProgressReportAt)>=progressInterval || (entriesInspected-lastProgressEntryCount)>=progressEntryInterval) {
                [self reportFindProgressForRoot:canonical directoriesScanned:directoriesScanned entriesInspected:entriesInspected filesProcessed:filesProcessed matchesFound:(unsigned int)[matches count] remoteFilesystemsSkipped:(unsigned int)[skippedRemoteMounts count] elapsed:(now-startedAt) phase:@"running"];
                lastProgressReportAt=now; lastProgressEntryCount=entriesInspected;
            }
            if ((entriesInspected % 256U) == 0U) {
                if ([self externalEvidenceCancellationRequested]) { cancellationObserved=YES; traversalTruncated=YES; break; }
            }
        }
        [directoryPool release]; if (traversalTruncated) break;
    }
    if (queueIndex < [pendingDirectories count] && [matches count] < maxResults) traversalTruncated=YES;

    BOOL domainIndexComplete=(!traversalTruncated && [matches count] < maxResults && domainIndexWritable);
    NSString *domainIndexHash=nil;
    struct stat domainIndexOpened;
    struct stat domainIndexPublished;
    memset(&domainIndexOpened,0,sizeof(domainIndexOpened));
    memset(&domainIndexPublished,0,sizeof(domainIndexPublished));
    if (domainIndexWritable && !PCBLEXFlushIndexBuffer(domainIndexHandle,domainIndexBuffer)) domainIndexComplete=NO;
    if (domainIndexComplete && (fstat([domainIndexHandle fileDescriptor], &domainIndexOpened) != 0 ||
        !S_ISREG(domainIndexOpened.st_mode))) domainIndexComplete=NO;
    if (domainIndexComplete) {
        NSString *domainIndexName=[domainIndexPath lastPathComponent];
        {
            /* Hard-link publication is exclusive: an existing historical file
             * or raced destination is never removed or overwritten. */
            if (link([partialDomainIndexPath fileSystemRepresentation], [domainIndexPath fileSystemRepresentation]) != 0)
                domainIndexComplete=NO;
            if (domainIndexComplete && (lstat([domainIndexPath fileSystemRepresentation], &domainIndexPublished) != 0 ||
                    !S_ISREG(domainIndexPublished.st_mode) ||
                    domainIndexOpened.st_dev != domainIndexPublished.st_dev ||
                    domainIndexOpened.st_ino != domainIndexPublished.st_ino))
                domainIndexComplete=NO;
            NSString *publishedIndex=(domainIndexComplete ? PCBLEXOwnedRegularChild(domainIndexDirectory,domainIndexName,NO) : nil);
            if (domainIndexComplete && publishedIndex==nil)
                domainIndexComplete=NO;
            else if (domainIndexComplete)
                domainIndexPath=publishedIndex;
        }
    }
    if (domainIndexComplete) {
        domainIndexHash=[self sha256ForRegularFileAtPath:domainIndexPath failure:NULL];
        if ([domainIndexHash length]!=64U) {
            /* Remove only the inode this call published. */
            struct stat failedIndex;
            if (lstat([domainIndexPath fileSystemRepresentation],&failedIndex)==0 &&
                failedIndex.st_dev==domainIndexOpened.st_dev && failedIndex.st_ino==domainIndexOpened.st_ino)
                (void)unlink([domainIndexPath fileSystemRepresentation]);
            domainIndexComplete=NO;
        }
    }
    PCBLEXCloseIndexHandle(domainIndexHandle,partialDomainIndexPath,YES); [domainIndexHandle release];

    NSTimeInterval finishedAt=[NSDate timeIntervalSinceReferenceDate];
    NSString *completionPhase = (cancellationObserved ? @"cancelled" : (entryBoundObserved ? @"entry_bound" : (noProgressObserved ? @"stalled" : @"complete")));
    [self reportFindProgressForRoot:canonical directoriesScanned:directoriesScanned entriesInspected:entriesInspected filesProcessed:filesProcessed matchesFound:(unsigned int)[matches count] remoteFilesystemsSkipped:(unsigned int)[skippedRemoteMounts count] elapsed:(finishedAt-startedAt) phase:completionPhase];
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        canonical,@"root",namePattern,@"name_pattern",frontierSignature,@"frontier_signature",matches,@"matches",
        [NSNumber numberWithBool:([matches count]>=maxResults)],@"bounded_at_limit",[NSNumber numberWithBool:traversalTruncated],@"traversal_truncated",
        [NSNumber numberWithUnsignedInt:directoriesScanned],@"directories_scanned",[NSNumber numberWithUnsignedInt:entriesInspected],@"entries_inspected",
        [NSNumber numberWithUnsignedInt:filesProcessed],@"files_processed",[NSNumber numberWithUnsignedInt:unreadableDirectories],@"unreadable_directories",
        [NSNumber numberWithUnsignedInt:entryErrors],@"entry_errors",[NSNumber numberWithUnsignedInt:(unsigned int)[skippedRemoteMounts count]],@"remote_filesystems_skipped",
        [NSNumber numberWithDouble:(finishedAt-startedAt)],@"elapsed_seconds",
        [NSNumber numberWithBool:(traversalTruncated || directoriesScanned>=2500U || entriesInspected>=10000U || (finishedAt-startedAt)>=15.0)],@"empirically_expensive_domain",
        [NSNumber numberWithBool:domainIndexComplete],@"domain_index_complete",(domainIndexComplete?domainIndexPath:@""),@"domain_index_path",
        [NSNumber numberWithBool:(domainIndexComplete && unreadableDirectories==0U && entryErrors==0U && [skippedRemoteMounts count]==0U)],@"domain_index_exhaustive",
        [NSNumber numberWithUnsignedInt:domainIndexEntryCount],@"domain_index_entry_count",[NSNumber numberWithBool:NO],@"domain_index_hit",[NSNumber numberWithBool:NO],@"cache_hit",nil];
    if (domainIndexComplete) [payload setObject:domainIndexHash forKey:@"domain_index_sha256"];
    if (entryBoundObserved || noProgressObserved) {
        /* D-03: a bound reached after the record was made is a finished, incomplete result, not a refusal that withholds the
         * matches already found.  traversal_truncated is YES and the index is not complete, so no negative is retained. */
        [payload setObject:(entryBoundObserved ? @"ENTRY_BOUND" : @"NO_FILESYSTEM_PROGRESS_STALL") forKey:@"stop_reason"];
        [payload setObject:@"INCOMPLETE_TRAVERSAL_STOPPED_AT_A_BOUND" forKey:@"search_disposition"];
    }
    [historyRecord addEntriesFromDictionary:payload];
    [historyRecord setObject:[NSNumber numberWithBool:YES] forKey:@"completed"];
    [historyRecord setObject:[NSDate date] forKey:@"completed_at"];
    BOOL memoryPersisted=(pendingPersisted && [self persistFindHistory]);
    if (!memoryPersisted) {
        if (domainIndexComplete && [domainIndexPath length] > 0U) {
            NSString *ownedIndex=PCBLEXOwnedRegularChild([domainIndexPath stringByDeletingLastPathComponent],[domainIndexPath lastPathComponent],NO);
            struct stat indexNow; BOOL same=(ownedIndex!=nil && lstat([ownedIndex fileSystemRepresentation],&indexNow)==0 && indexNow.st_dev==domainIndexOpened.st_dev && indexNow.st_ino==domainIndexOpened.st_ino);
            if (!same || unlink([ownedIndex fileSystemRepresentation])==0 || errno==ENOENT) {
                domainIndexComplete=NO; [payload setObject:[NSNumber numberWithBool:NO] forKey:@"domain_index_complete"];
                [payload setObject:[NSNumber numberWithBool:NO] forKey:@"domain_index_exhaustive"];
                [payload setObject:@"" forKey:@"domain_index_path"]; [payload removeObjectForKey:@"domain_index_sha256"];
            }
        }
        if (_findHistoryLoadStatus>=0) [self loadPersistedFindHistory];
    }
    [payload setObject:[NSNumber numberWithBool:memoryPersisted] forKey:@"search_memory_persisted"];
    if (!memoryPersisted) [payload setObject:@"Search-memory persistence could not be confirmed for these live results." forKey:@"search_memory_advisory"];
    else if (!traversalTruncated && [matches count]<maxResults && !domainIndexComplete) [payload setObject:@"The domain index could not be confirmed; search history was retained." forKey:@"search_memory_advisory"];
    if (cancellationObserved) return PCBLEXRefusalWithMutationCarried(PCBLEXEnvironmentRefusal(@"EXTERNAL_FIND_CANCELLED", PC_DISP_SCIENTIFIC, @"External evidence search was cancelled at a safe filesystem boundary.", nil), nil, (pendingPersisted ? (domainIndexComplete && [domainIndexPath length]>0U ? [NSArray arrayWithObjects:_searchMemoryPath,domainIndexPath,nil] : [NSArray arrayWithObject:_searchMemoryPath]) : nil));
    return PCBLEXOK(@"binary_lab_external_find",payload);
}


/* A retained source is different from an inaccessible host reader. Only
 * concrete path/type/content/identity failures are authored-source invalidity;
 * I/O, representation and resource failures keep host ownership. */
static NSDictionary *PCBLEXPharosSourceFailure(PCPharosPreparationOutcome *outcome,NSDictionary **facts,
                                               NSString *stage,NSString *path,pc_bfr_failure failure)
{
    BOOL invalid=(failure==PC_BFR_NOT_REGULAR || failure==PC_BFR_UNREADABLE || failure==PC_BFR_UNSTABLE || failure==PC_BFR_RANGE);
    if (outcome!=NULL) *outcome=invalid ? PCPharosPreparationInvalidInput : PCPharosPreparationHostFailure;
    if (facts!=NULL) *facts=[NSDictionary dictionaryWithObjectsAndKeys:stage,@"stage",([path isKindOfClass:[NSString class]] ? path : @""),@"path",
        [NSString stringWithUTF8String:pc_bfr_failure_name(failure)],@"read_failure",nil];
    return nil;
}

static NSString *PCBLEXPharosChild(NSString *parent,NSString *name,BOOL directory,
                                  PCPharosPreparationOutcome *outcome,NSDictionary **facts)
{
    NSString *path=[parent stringByAppendingPathComponent:name]; struct stat st;
    if (lstat([path fileSystemRepresentation],&st)!=0) {
        (void)PCBLEXPharosSourceFailure(outcome,facts,@"COMPONENT_STAT",path,pc_bfr_failure_for_lstat_errno(errno)); return nil;
    }
    if (directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) {
        (void)PCBLEXPharosSourceFailure(outcome,facts,@"COMPONENT_TYPE",path,PC_BFR_NOT_REGULAR); return nil;
    }
    NSString *bound=(directory ? PCBLEXOwnedDirectoryChild(parent,name,NO) : PCBLEXOwnedRegularChild(parent,name,NO));
    if (bound==nil) (void)PCBLEXPharosSourceFailure(outcome,facts,@"COMPONENT_BINDING",path,PC_BFR_IO);
    return bound;
}

- (NSDictionary *)pharosComponentsForRetainedKextAtPath:(NSString *)bundlePath
{
    return [self pharosComponentsForRetainedKextAtPath:bundlePath outcome:NULL failureFacts:NULL];
}

- (NSDictionary *)pharosComponentsForRetainedKextAtPath:(NSString *)bundlePath outcome:(PCPharosPreparationOutcome *)outcome failureFacts:(NSDictionary **)failureFacts
{
    if (outcome!=NULL) *outcome=PCPharosPreparationHostFailure;
    if (failureFacts!=NULL) *failureFacts=nil;
    @try {
    NSString *canonical;
    NSString *contents, *plist, *macos, *executable, *exePath, *exeHash, *plistHash;
    NSData *plistData;
    NSDictionary *info;
    struct stat st; pc_bfr_failure readFailure=PC_BFR_OK;
    if (![bundlePath isKindOfClass:[NSString class]] || ![bundlePath hasPrefix:@"/"])
        return PCBLEXPharosSourceFailure(outcome,failureFacts,@"BUNDLE_PATH",bundlePath,PC_BFR_NOT_REGULAR);
    canonical=[[[bundlePath stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (canonical==nil) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"BUNDLE_PATH_ENCODING",bundlePath,PC_BFR_HOST_RESOURCE);
    if (lstat([canonical fileSystemRepresentation],&st)!=0)
        return PCBLEXPharosSourceFailure(outcome,failureFacts,@"BUNDLE_STAT",canonical,pc_bfr_failure_for_lstat_errno(errno));
    if (!S_ISDIR(st.st_mode)) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"BUNDLE_TYPE",canonical,PC_BFR_NOT_REGULAR);
    if (access([canonical fileSystemRepresentation],R_OK)!=0)
        return PCBLEXPharosSourceFailure(outcome,failureFacts,@"BUNDLE_ACCESS",canonical,pc_bfr_failure_for_open_errno(errno));
    contents=PCBLEXPharosChild(canonical,@"Contents",YES,outcome,failureFacts); if (contents==nil) return nil;
    plist=PCBLEXPharosChild(contents,@"Info.plist",NO,outcome,failureFacts); if (plist==nil) return nil;
    macos=PCBLEXPharosChild(contents,@"MacOS",YES,outcome,failureFacts); if (macos==nil) return nil;
    plistData=PCBFRReadData(plist,0ULL,0ULL,0ULL,NO,NULL,NULL,&readFailure);
    if (plistData==nil) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"INFO_PLIST_READ",plist,
        readFailure==PC_BFR_OVER_LIMIT ? PC_BFR_HOST_SIZE_LIMIT : readFailure);
    info=(plistData!=nil ? [NSPropertyListSerialization propertyListFromData:plistData
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    if (![info isKindOfClass:[NSDictionary class]] || ![[info objectForKey:@"CFBundlePackageType"] isEqual:@"KEXT"])
        return PCBLEXPharosSourceFailure(outcome,failureFacts,@"INFO_PLIST_CONTENT",plist,PC_BFR_NOT_REGULAR);
    executable=[info objectForKey:@"CFBundleExecutable"];
    if (!PCBundleExecutableNameIsPlain(executable)) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"EXECUTABLE_NAME",plist,PC_BFR_NOT_REGULAR);
    exePath=PCBLEXPharosChild(macos,executable,NO,outcome,failureFacts); if (exePath==nil) return nil;
    exeHash=[self sha256ForRegularFileAtPath:exePath failure:&readFailure];
    if (exeHash==nil) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"EXECUTABLE_HASH",exePath,readFailure);
    plistHash=[self sha256ForRegularFileAtPath:plist failure:&readFailure];
    if (plistHash==nil) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"INFO_PLIST_HASH",plist,readFailure);
    /* The parsed metadata and the witnessed file must identify identical
     * bytes, including if the plist was replaced between the two reads. */
    NSString *parsedHash=PCBLEXHashData(plistData);
    if (parsedHash==nil) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"INFO_PLIST_HASH_ENCODING",plist,PC_BFR_HOST_RESOURCE);
    if (![plistHash isEqualToString:parsedHash]) return PCBLEXPharosSourceFailure(outcome,failureFacts,@"INFO_PLIST_CHANGED",plist,PC_BFR_UNSTABLE);
    NSDictionary *result=[NSDictionary dictionaryWithObjectsAndKeys:canonical,@"bundle_path",exePath,@"executable_path",
        plist,@"info_plist_path",exeHash,@"executable_sha256",plistHash,@"info_plist_sha256",info,@"bundle_info",nil];
    if (result!=nil && outcome!=NULL) *outcome=PCPharosPreparationOK;
    return result;
    } @catch (NSException *exception) {
        if (outcome!=NULL) *outcome=PCPharosPreparationHostFailure;
        if (failureFacts!=NULL) *failureFacts=[NSDictionary dictionaryWithObjectsAndKeys:@"COMPONENT_EXCEPTION",@"stage",
            ([bundlePath isKindOfClass:[NSString class]] ? bundlePath : @""),@"path",([exception name]?:@""),@"exception_name",nil];
        return nil;
    }
    return nil;
}

/* R2 F-READ: readFailure (may be NULL) says why a bundle's Info.plist could not be read, so the caller routes a read that failed or
 * changed under us to EXTERNAL_SPECIMEN_UNSTABLE / HOST instead of its own model code; it is NOT_REGULAR for every other nil. */
- (NSString *)resolvedMachOPathAtAbsolutePath:(NSString *)absolutePath
                                  bundlePath:(NSString **)bundlePath
                                  bundleInfo:(NSDictionary **)bundleInfo
                              bundleInfoPath:(NSString **)bundleInfoPath
                                 readFailure:(PCBLEXHashFailure *)readFailure
                                       error:(NSString **)errorMessage
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    PCBLEXHashFailure infoFailure = PCBLEXHashFailureNone;
    if (readFailure != NULL) *readFailure = PCBLEXHashFailureNotRegular;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) { if (errorMessage != NULL) *errorMessage = error; return nil; }
    if (!isDirectory) {
        if (bundlePath != NULL) *bundlePath = nil;
        if (bundleInfo != NULL) *bundleInfo = nil;
        if (bundleInfoPath != NULL) *bundleInfoPath = nil;
        return canonical;
    }
    NSString *infoPath = PCBLEXKextInfoPath(canonical);
    NSDictionary *info = PCBLEXReadBoundDictionaryPropertyListFailure(infoPath, &infoFailure);
    NSString *executable = [info objectForKey:@"CFBundleExecutable"];
    if (![info isKindOfClass:[NSDictionary class]] || !PCBundleExecutableNameIsPlain(executable)) {
        if (readFailure != NULL && info == nil) *readFailure = infoFailure;
        if (errorMessage != NULL) *errorMessage = @"Directory input is not a parseable kext-style bundle with CFBundleExecutable.";
        return nil;
    }
    NSString *path = [PCBLEXKextExecutableDirectory(canonical,infoPath) stringByAppendingPathComponent:executable];
    BOOL exeDirectory = NO;
    NSString *exeCanonical = [self canonicalReadableAbsolutePath:path isDirectory:&exeDirectory error:&error];
    if (exeCanonical == nil || exeDirectory) {
        if (errorMessage != NULL) *errorMessage = @"Bundle executable is not a readable regular file.";
        return nil;
    }
    if (bundlePath != NULL) *bundlePath = canonical;
    if (bundleInfo != NULL) *bundleInfo = info;
    if (bundleInfoPath != NULL) *bundleInfoPath = infoPath;
    return exeCanonical;
}

- (NSDictionary *)providerProvenanceRecordForSymbol:(NSString *)symbol
                                      providerPaths:(NSArray *)providerPaths
                                         exitStatus:(int)exitStatus
                                            queryOK:(BOOL)queryOK
{
    NSMutableArray *paths = [NSMutableArray array], *bundleIDs = [NSMutableArray array];
    NSMutableDictionary *bundleIDsByPath=[NSMutableDictionary dictionary], *infoPathsByPath=[NSMutableDictionary dictionary];
    NSEnumerator *enumerator = [providerPaths objectEnumerator]; NSString *path = nil;
    BOOL privateSeen=NO, publicSeen=NO, kernelInterfaceSeen=NO, otherSeen=NO, metadataComplete=YES;
    PCBLEXHashFailure metadataFailure=PCBLEXHashFailureNone; NSString *metadataFailurePath=nil;
    while ((path=[enumerator nextObject])!=nil) {
        if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"]) continue;
        if (![paths containsObject:path]) [paths addObject:path];
        NSString *infoPath=PCBLEXKextInfoPath(path);
        PCBLEXHashFailure readFailure=PCBLEXHashFailureNone;
        NSDictionary *info=PCBLEXReadBoundDictionaryPropertyListFailure(infoPath,&readFailure);
        [infoPathsByPath setObject:infoPath forKey:path];
        NSString *bid=[info objectForKey:@"CFBundleIdentifier"];
        if ([bid isKindOfClass:[NSString class]] && [bid length]>0U) {
            if (![bundleIDs containsObject:bid]) [bundleIDs addObject:bid];
            [bundleIDsByPath setObject:bid forKey:path];
            if ([bid isEqualToString:@"com.apple.kpi.private"]) privateSeen=YES;
            else if ([bid hasPrefix:@"com.apple.kpi."]) publicSeen=YES;
            else if ([bid hasPrefix:@"com.apple.kernel."]) kernelInterfaceSeen=YES;
            else otherSeen=YES;
        } else {
            otherSeen=YES; metadataComplete=NO;
            if (metadataFailurePath==nil || pc_bfr_failure_is_host(readFailure)) { metadataFailure=readFailure; metadataFailurePath=infoPath; }
        }
    }
    NSString *classification=@"UNKNOWN";
    unsigned int classCount=(privateSeen?1U:0U)+(publicSeen?1U:0U)+(kernelInterfaceSeen?1U:0U)+(otherSeen?1U:0U);
    if (queryOK && metadataComplete) {
        if (classCount>1U) classification=@"MULTIPLE_PROVIDER_CLASSES";
        else if (privateSeen) classification=@"PRIVATE_KPI";
        else if (publicSeen) classification=@"PUBLIC_KPI";
        else if (kernelInterfaceSeen) classification=@"LEGACY_KERNEL_INTERFACE";
        else if (otherSeen) classification=@"DEPENDENCY_KEXT_OR_UNCLASSIFIED_BUNDLE";
    }
    NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        symbol,@"symbol",classification,@"provenance_class",
        (queryOK?(metadataComplete?@"EXPLICIT_REPOSITORY_KEXTFIND_AND_BUNDLE_IDENTIFIER":@"PROVIDER_METADATA_INCOMPLETE"):@"PROVIDER_QUERY_FAILED_PARTIAL_OUTPUT_ONLY"),@"classification_basis",
        (queryOK?PCBLEXSortedUniqueStrings(paths):[NSArray array]),@"provider_paths",
        (queryOK?PCBLEXSortedUniqueStrings(bundleIDs):[NSArray array]),@"bundle_identifiers",
        [NSNumber numberWithInt:exitStatus],@"provider_query_exit_status",
        [NSNumber numberWithBool:queryOK],@"provider_query_ok",
        [NSNumber numberWithBool:metadataComplete],@"provider_metadata_complete",
        (queryOK?bundleIDsByPath:[NSDictionary dictionary]),@"provider_bundle_identifiers_by_path",
        (queryOK?infoPathsByPath:[NSDictionary dictionary]),@"provider_info_paths_by_path",nil];
    if (!metadataComplete) {
        [record setObject:[NSNumber numberWithInt:metadataFailure] forKey:@"provider_metadata_failure"];
        if (metadataFailurePath!=nil) [record setObject:metadataFailurePath forKey:@"provider_metadata_failure_path"];
    }
    if (!queryOK) {
        [record setObject:PCBLEXSortedUniqueStrings(paths) forKey:@"partial_provider_paths"];
        [record setObject:PCBLEXSortedUniqueStrings(bundleIDs) forKey:@"partial_bundle_identifiers"];
    }
    return record;
}

- (NSDictionary *)singleSymbolProviderProvenanceForSymbol:(NSString *)symbol
                                     repositoryPaths:(NSArray *)repositoryPaths
                                        kextfindPath:(NSString *)kextfindPath
                                  providerProbeReady:(BOOL)providerProbeReady
                                          operation:(NSString *)operation
                                         reportTitle:(NSString *)reportTitle
                                              report:(NSMutableString *)report
{
    if (!providerProbeReady || [kextfindPath length] == 0U)
        return [NSDictionary dictionaryWithObjectsAndKeys:symbol,@"symbol",@"UNKNOWN",@"provenance_class",@"KEXTFIND_PROVIDER_PROBE_UNAVAILABLE",@"classification_basis",[NSArray array],@"provider_paths",[NSArray array],@"bundle_identifiers",nil];
    NSMutableArray *args = [NSMutableArray arrayWithArray:repositoryPaths];
    [args addObject:@"-defines-symbol"]; [args addObject:symbol]; [args addObject:@"-print"];
    NSDictionary *task = [self runTaskAtPath:kextfindPath arguments:args
        operation:([operation length]>0U?operation:@"kext_symbol_provider_provenance")
        subject:symbol timeout:60.0];
    if (report != nil) [self appendTaskResult:task
        title:([reportTitle length]>0U?reportTitle:[NSString stringWithFormat:@"PROVIDER PROVENANCE — %@",symbol])
        toReport:report];
    id exitValue=[task objectForKey:@"exit_status"];
    int exitStatus=-1;
    BOOL validExitStatus=PCBLEXTaskExitStatus(exitValue, &exitStatus);
    NSString *stdoutText=PCBLEXTaskStdoutText(task);
    BOOL queryOK=(validExitStatus && exitStatus==0 && stdoutText!=nil);
    NSMutableArray *paths=[NSMutableArray array];
    NSArray *lines=[(stdoutText!=nil?stdoutText:@"") componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSEnumerator *enumerator=[lines objectEnumerator]; NSString *line=nil;
    while ((line=[enumerator nextObject])!=nil) {
        NSString *trimmed=[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([trimmed hasPrefix:@"/"] && ![paths containsObject:trimmed]) [paths addObject:trimmed];
    }
    return [self providerProvenanceRecordForSymbol:symbol providerPaths:paths exitStatus:exitStatus queryOK:queryOK];
}

- (NSDictionary *)providerProvenanceForSymbol:(NSString *)symbol
                              repositoryPaths:(NSArray *)repositoryPaths
                                 kextfindPath:(NSString *)kextfindPath
                           providerProbeReady:(BOOL)providerProbeReady
                                       report:(NSMutableString *)report
{
    return [self singleSymbolProviderProvenanceForSymbol:symbol repositoryPaths:repositoryPaths
        kextfindPath:kextfindPath providerProbeReady:providerProbeReady
        operation:@"kext_symbol_provider_provenance"
        reportTitle:[NSString stringWithFormat:@"PROVIDER PROVENANCE — %@",symbol]
        report:report];
}

- (NSDictionary *)providerProvenancesForSymbols:(NSArray *)symbols
                                 repositoryPaths:(NSArray *)repositoryPaths
                                    kextfindPath:(NSString *)kextfindPath
                              providerProbeReady:(BOOL)providerProbeReady
                                       operation:(NSString *)operation
                              reportTitlePrefix:(NSString *)reportTitlePrefix
                                          report:(NSMutableString *)report
{
    NSMutableDictionary *batchState=[NSMutableDictionary dictionary];
    return [self providerProvenancesForSymbols:symbols repositoryPaths:repositoryPaths
        kextfindPath:kextfindPath providerProbeReady:providerProbeReady operation:operation
        reportTitlePrefix:reportTitlePrefix report:report batchQualificationState:batchState];
}

- (NSDictionary *)providerProvenancesForSymbols:(NSArray *)symbols
                                 repositoryPaths:(NSArray *)repositoryPaths
                                    kextfindPath:(NSString *)kextfindPath
                              providerProbeReady:(BOOL)providerProbeReady
                                       operation:(NSString *)operation
                              reportTitlePrefix:(NSString *)reportTitlePrefix
                                          report:(NSMutableString *)report
                         batchQualificationState:(NSMutableDictionary *)batchQualificationState
{
    NSMutableDictionary *results=[NSMutableDictionary dictionary];
    if (![symbols isKindOfClass:[NSArray class]] || [symbols count]==0U) return results;
    if (batchQualificationState==nil) batchQualificationState=[NSMutableDictionary dictionary];

    /*
     * PERFORMANCE_EQUIVALENCE_FENCE:
     * Batch only the existing kextfind -defines-symbol predicate inside one
     * analyser invocation.  The first real multi-symbol batch is checked
     * against single-symbol queries at both ends.  Any process, parse,
     * or equivalence anomaly permanently falls back to the single-symbol path for
     * the remainder of this call.  No result is shared across analysers.
     */
    const unsigned int batchSize=32U;
    BOOL batchQualified=[[batchQualificationState objectForKey:@"qualified"] boolValue];
    BOOL batchRejected=[[batchQualificationState objectForKey:@"rejected"] boolValue];
    NSUInteger offset=0U;
    while (offset<[symbols count]) {
        if ([self externalEvidenceCancellationRequested]) break;
        NSUInteger remaining=[symbols count]-offset;
        NSUInteger width=(remaining<(NSUInteger)batchSize?remaining:(NSUInteger)batchSize);
        NSArray *chunk=[symbols subarrayWithRange:NSMakeRange(offset,width)];

        if (!providerProbeReady || [kextfindPath length]==0U || batchRejected || [chunk count]<2U) {
            NSEnumerator *symbolEnumerator=[chunk objectEnumerator]; NSString *singleSymbol=nil;
            while ((singleSymbol=[symbolEnumerator nextObject])!=nil) {
                if ([self externalEvidenceCancellationRequested]) break;
                NSString *title=([reportTitlePrefix length]>0U?[NSString stringWithFormat:@"%@ — %@",reportTitlePrefix,singleSymbol]:nil);
                NSDictionary *single=[self singleSymbolProviderProvenanceForSymbol:singleSymbol
                    repositoryPaths:repositoryPaths kextfindPath:kextfindPath
                    providerProbeReady:providerProbeReady operation:operation
                    reportTitle:title report:report];
                if (single!=nil) [results setObject:single forKey:singleSymbol];
            }
            offset += width;
            continue;
        }

        NSMutableArray *args=[NSMutableArray arrayWithArray:repositoryPaths];
        [args addObject:@"("];
        NSUInteger i=0U;
        for (i=0U;i<[chunk count];i++) {
            if (i>0U) [args addObject:@"-and"];
            [args addObject:@"("];
            [args addObject:@"("];
            [args addObject:@"-defines-symbol"];
            [args addObject:[chunk objectAtIndex:i]];
            [args addObject:@"-and"];
            [args addObject:@"-echo"];
            [args addObject:@"-n"];
            [args addObject:@"1"];
            [args addObject:@")"];
            [args addObject:@"-or"];
            [args addObject:@"-echo"];
            [args addObject:@"-n"];
            [args addObject:@"0"];
            [args addObject:@")"];
        }
        [args addObject:@"-and"];
        [args addObject:@"-echo"];
        [args addObject:@"-n"];
        [args addObject:@"|"];
        [args addObject:@"-and"];
        [args addObject:@"-print0"];
        [args addObject:@")"];

        NSDictionary *task=[self runTaskAtPath:kextfindPath arguments:args
            operation:([operation length]>0U?operation:@"kext_symbol_provider_provenance")
            subject:[NSString stringWithFormat:@"%u symbols",(unsigned int)[chunk count]] timeout:60.0];
        if ([self externalEvidenceCancellationRequested]) break;
        id exitValue=[task objectForKey:@"exit_status"];
        int exitStatus=-1;
        BOOL validExitStatus=PCBLEXTaskExitStatus(exitValue, &exitStatus);
        NSData *stdoutData=[[task objectForKey:@"stdout_data"] isKindOfClass:[NSData class]]?[task objectForKey:@"stdout_data"]:nil;
        BOOL batchOK=(validExitStatus && exitStatus==0 && stdoutData!=nil);
        NSMutableArray *pathsByIndex=[NSMutableArray arrayWithCapacity:[chunk count]];
        for (i=0U;i<[chunk count];i++) [pathsByIndex addObject:[NSMutableArray array]];

        if (batchOK) {
            const unsigned char *bytes=(const unsigned char *)[stdoutData bytes];
            NSUInteger length=[stdoutData length], recordStart=0U, cursor=0U;
            if (length>0U && bytes[length-1U]!=0) batchOK=NO;
            while (cursor<=length && batchOK) {
                BOOL atEnd=(cursor==length);
                if (!atEnd && bytes[cursor]!=0) { cursor++; continue; }
                NSUInteger recordLength=cursor-recordStart;
                if (recordLength>0U) {
                    NSData *recordData=[NSData dataWithBytes:(bytes+recordStart) length:recordLength];
                    NSString *record=[[[NSString alloc] initWithData:recordData encoding:NSUTF8StringEncoding] autorelease];
                    if (record==nil) record=[[[NSString alloc] initWithData:recordData encoding:NSISOLatin1StringEncoding] autorelease];
                    if (record==nil || [record length]<([chunk count]+2U) || [record characterAtIndex:[chunk count]]!='|') {
                        batchOK=NO;
                        break;
                    }
                    for (i=0U;i<[chunk count];i++) {
                        unichar bit=[record characterAtIndex:i];
                        if (bit!='0' && bit!='1') { batchOK=NO; break; }
                    }
                    if (!batchOK) break;
                    NSString *path=[[record substringFromIndex:([chunk count]+1U)] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if (![path hasPrefix:@"/"]) { batchOK=NO; break; }
                    for (i=0U;i<[chunk count];i++) {
                        if ([record characterAtIndex:i]=='1' && ![[pathsByIndex objectAtIndex:i] containsObject:path])
                            [[pathsByIndex objectAtIndex:i] addObject:path];
                    }
                }
                if (atEnd) break;
                recordStart=cursor+1U;
                cursor++;
            }
        }

        NSMutableDictionary *chunkResults=[NSMutableDictionary dictionary];
        if (batchOK) {
            for (i=0U;i<[chunk count];i++) {
                NSString *chunkSymbol=[chunk objectAtIndex:i];
                NSDictionary *record=[self providerProvenanceRecordForSymbol:chunkSymbol
                    providerPaths:[pathsByIndex objectAtIndex:i] exitStatus:exitStatus queryOK:YES];
                [chunkResults setObject:record forKey:chunkSymbol];
            }
        }

        if (batchOK && !batchQualified) {
            NSString *first=[chunk objectAtIndex:0U];
            NSString *last=[chunk lastObject];
            NSDictionary *firstSingle=[self singleSymbolProviderProvenanceForSymbol:first repositoryPaths:repositoryPaths
                kextfindPath:kextfindPath providerProbeReady:YES operation:operation reportTitle:nil report:nil];
            if ([self externalEvidenceCancellationRequested]) break;
            NSDictionary *lastSingle=[self singleSymbolProviderProvenanceForSymbol:last repositoryPaths:repositoryPaths
                kextfindPath:kextfindPath providerProbeReady:YES operation:operation reportTitle:nil report:nil];
            if ([self externalEvidenceCancellationRequested]) break;
            NSDictionary *firstBatch=[chunkResults objectForKey:first];
            NSDictionary *lastBatch=[chunkResults objectForKey:last];
            BOOL firstEqual=([[firstSingle objectForKey:@"provider_paths"] isEqual:[firstBatch objectForKey:@"provider_paths"]] &&
                [[firstSingle objectForKey:@"bundle_identifiers"] isEqual:[firstBatch objectForKey:@"bundle_identifiers"]] &&
                [[firstSingle objectForKey:@"provenance_class"] isEqual:[firstBatch objectForKey:@"provenance_class"]] &&
                [[firstSingle objectForKey:@"provider_query_ok"] isEqual:[firstBatch objectForKey:@"provider_query_ok"]]);
            BOOL lastEqual=([[lastSingle objectForKey:@"provider_paths"] isEqual:[lastBatch objectForKey:@"provider_paths"]] &&
                [[lastSingle objectForKey:@"bundle_identifiers"] isEqual:[lastBatch objectForKey:@"bundle_identifiers"]] &&
                [[lastSingle objectForKey:@"provenance_class"] isEqual:[lastBatch objectForKey:@"provenance_class"]] &&
                [[lastSingle objectForKey:@"provider_query_ok"] isEqual:[lastBatch objectForKey:@"provider_query_ok"]]);
            batchQualified=(firstEqual && lastEqual);
            if (!batchQualified) batchRejected=YES;
            if (report!=nil) [report appendFormat:@"PROVIDER_BATCH_RUNTIME_EQUIVALENCE=%@; width=%u; single-symbol endpoints=%@,%@.\n",
                (batchQualified?@"PASS":@"FAIL_FALLBACK_TO_SINGLE_SYMBOL"),(unsigned int)[chunk count],first,last];
        }

        if (batchOK && batchQualified && !batchRejected) {
            if (report!=nil) {
                [report appendFormat:@"\n================================================================\n%@ — BATCH OF %u SYMBOLS\n================================================================\nEXIT_STATUS=%d\nPROVIDER_QUERY_MODE=BATCHED_SAME_KEXTFIND_DEFINES_SYMBOL_PREDICATE\n",
                    ([reportTitlePrefix length]>0U?reportTitlePrefix:@"PROVIDER PROVENANCE"),(unsigned int)[chunk count],exitStatus];
                NSEnumerator *reportEnumerator=[chunk objectEnumerator]; NSString *reportSymbol=nil;
                while ((reportSymbol=[reportEnumerator nextObject])!=nil) {
                    NSDictionary *reportRecord=[chunkResults objectForKey:reportSymbol];
                    [report appendFormat:@"SYMBOL=%@\nPROVIDER_PATHS=%@\nBUNDLE_IDENTIFIERS=%@\nPROVENANCE_CLASS=%@\n",
                        reportSymbol,[reportRecord objectForKey:@"provider_paths"],[reportRecord objectForKey:@"bundle_identifiers"],[reportRecord objectForKey:@"provenance_class"]];
                }
            }
            NSEnumerator *acceptedEnumerator=[chunk objectEnumerator]; NSString *acceptedSymbol=nil;
            while ((acceptedSymbol=[acceptedEnumerator nextObject])!=nil)
                [results setObject:[chunkResults objectForKey:acceptedSymbol] forKey:acceptedSymbol];
        } else {
            batchRejected=YES;
            NSEnumerator *symbolEnumerator=[chunk objectEnumerator]; NSString *singleSymbol=nil;
            while ((singleSymbol=[symbolEnumerator nextObject])!=nil) {
                if ([self externalEvidenceCancellationRequested]) break;
                NSString *title=([reportTitlePrefix length]>0U?[NSString stringWithFormat:@"%@ — %@",reportTitlePrefix,singleSymbol]:nil);
                NSDictionary *single=[self singleSymbolProviderProvenanceForSymbol:singleSymbol
                    repositoryPaths:repositoryPaths kextfindPath:kextfindPath
                    providerProbeReady:providerProbeReady operation:operation
                    reportTitle:title report:report];
                if (single!=nil) [results setObject:single forKey:singleSymbol];
            }
        }
        offset += width;
    }
    [batchQualificationState setObject:[NSNumber numberWithBool:batchQualified] forKey:@"qualified"];
    [batchQualificationState setObject:[NSNumber numberWithBool:batchRejected] forKey:@"rejected"];
    return results;
}

- (NSString *)firstExecutablePathFromCandidates:(NSArray *)candidates
{
    NSEnumerator *enumerator = [candidates objectEnumerator]; NSString *candidate = nil;
    while ((candidate = [enumerator nextObject]) != nil)
        if ([[NSFileManager defaultManager] isExecutableFileAtPath:candidate]) return candidate;
    return nil;
}

- (BOOL)appendTaskResult:(NSDictionary *)taskResult title:(NSString *)title toReport:(NSMutableString *)report
{
    if (![report isKindOfClass:[NSMutableString class]]) return NO;
    [report appendFormat:@"\n================================================================\n%@\n================================================================\n", (title != nil ? title : @"TOOL RESULT")];
    if (![taskResult isKindOfClass:[NSDictionary class]]) { [report appendString:@"NO_TASK_RESULT\n"]; return NO; }
    if ([taskResult objectForKey:@"exit_status"] != nil) [report appendFormat:@"EXIT_STATUS=%@\n", [taskResult objectForKey:@"exit_status"]];
    if ([taskResult objectForKey:@"code"] != nil) [report appendFormat:@"RESULT_CODE=%@\n", [taskResult objectForKey:@"code"]];
    NSString *text = PCBLEXTaskText(taskResult);
    if ([text length] > (2U * 1024U * 1024U)) text = [PCBLEXPrefixPreservingCharacters(text, 2U * 1024U * 1024U) stringByAppendingString:@"\n[OUTPUT_TRUNCATED_AT_2_MIB]\n"];
    [report appendString:text]; if (![text hasSuffix:@"\n"]) [report appendString:@"\n"];
    return YES;
}

- (NSDictionary *)analyzeKextLinkClosureAtAbsolutePath:(NSString *)kextAbsolutePath
                                            kernelPath:(NSString *)kernelAbsolutePath
                                       repositoryPaths:(NSArray *)repositoryPaths
                                comparisonKernelPaths:(NSArray *)comparisonKernelPaths
{
    BOOL kextIsDirectory=NO,kernelIsDirectory=NO; NSString *error=nil;
    NSString *kextCanonical=[self canonicalReadableAbsolutePath:kextAbsolutePath isDirectory:&kextIsDirectory error:&error];
    if (kextCanonical==nil || !kextIsDirectory) return PCBLEXModelRefusal(@"KEXT_CLOSURE_KEXT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"The subject must be a readable .kext bundle directory."));
    NSString *kernelCanonical=[self canonicalReadableAbsolutePath:kernelAbsolutePath isDirectory:&kernelIsDirectory error:&error];
    if (kernelCanonical==nil || kernelIsDirectory) return PCBLEXModelRefusal(@"KEXT_CLOSURE_KERNEL_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"kernel_absolute_path must be a readable regular kernel file."));
    if (![repositoryPaths isKindOfClass:[NSArray class]] || [repositoryPaths count]==0U) return PCBLEXModelRefusal(@"KEXT_CLOSURE_REPOSITORY_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"At least one explicit dependency repository is required; the analyser will not silently resolve a target specimen against the Leopard host repository.");
    /* R2 RETIRE: comparison_kernel_paths is typed at the executor boundary (BINARY_LAB_ARGUMENT_INVALID); the loader decision passes the same array. */

    NSMutableArray *repositories=[NSMutableArray array]; NSEnumerator *re=[repositoryPaths objectEnumerator]; id raw=nil;
    while ((raw=[re nextObject])!=nil) {
        if (![raw isKindOfClass:[NSString class]]) return PCBLEXModelRefusal(@"KEXT_CLOSURE_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every repository must be an absolute string path.");
        BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error];
        if (c==nil || !d) return PCBLEXModelRefusal(@"KEXT_CLOSURE_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Every dependency repository must be a readable directory."));
        if (![repositories containsObject:c]) [repositories addObject:c];
        if ([repositories count]>8U) return PCBLEXModelRefusal(@"KEXT_CLOSURE_REPOSITORY_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight dependency repositories may be analysed in one bounded operation.");
    }
    NSMutableArray *comparisonKernels=[NSMutableArray array]; re=[comparisonKernelPaths objectEnumerator];
    while ((raw=[re nextObject])!=nil) {
        if (![raw isKindOfClass:[NSString class]]) return PCBLEXModelRefusal(@"KEXT_CLOSURE_COMPARISON_KERNEL_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every comparison kernel must be an absolute string path.");
        BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error];
        if (c==nil || d) return PCBLEXModelRefusal(@"KEXT_CLOSURE_COMPARISON_KERNEL_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Comparison kernels must be readable regular files."));
        if (![comparisonKernels containsObject:c]) [comparisonKernels addObject:c];
        if ([comparisonKernels count]>8U) return PCBLEXModelRefusal(@"KEXT_CLOSURE_COMPARISON_KERNEL_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight comparison kernels may be analysed in one bounded operation.");
    }

    NSString *infoPath=PCBLEXKextInfoPath(kextCanonical);
    PCBLEXHashFailure infoReadFailure=PCBLEXHashFailureNone;
    NSDictionary *info=PCBLEXReadBoundDictionaryPropertyListFailure(infoPath, &infoReadFailure);
    if (![info isKindOfClass:[NSDictionary class]]) return PCBLEXHashFailureRefusal(@"KEXT_CLOSURE_INFO_PLIST_INVALID", PC_DISP_MODEL_OBLIGATION, infoReadFailure, infoPath, @"The kext Info.plist is missing or could not be parsed.");   /* R2 F-READ */
    NSString *exeName=[info objectForKey:@"CFBundleExecutable"];
    if (!PCBundleExecutableNameIsPlain(exeName)) return PCBLEXModelRefusal(@"KEXT_CLOSURE_EXECUTABLE_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"CFBundleExecutable is missing.");
    NSString *exePath=[PCBLEXKextExecutableDirectory(kextCanonical,infoPath) stringByAppendingPathComponent:exeName]; BOOL exeDir=NO;
    NSString *exeCanonical=[self canonicalReadableAbsolutePath:exePath isDirectory:&exeDir error:&error];
    if (exeCanonical==nil || exeDir) return PCBLEXModelRefusal(@"KEXT_CLOSURE_EXECUTABLE_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"The kext executable is not a readable regular file.");

    NSString *kextlibs=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextlibs",@"/usr/sbin/kextlibs",@"/Developer/usr/bin/kextlibs",nil]];
    NSString *nm=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/nm",@"/Developer/usr/bin/nm",nil]];
    NSString *otool=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/otool",@"/Developer/usr/bin/otool",nil]];
    NSString *kextfind=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextfind",@"/usr/sbin/kextfind",nil]];
    NSString *diag=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextutil",@"/usr/sbin/kextutil",@"/sbin/kextload",@"/usr/sbin/kextload",nil]];
    if ([kextlibs length]==0U || [nm length]==0U) return PCBLEXEnvironmentRefusal(@"KEXT_CLOSURE_REQUIRED_TOOL_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Leopard-compatible kextlibs and nm are required for link-closure analysis.", nil);

    PCBLEXHashFailure kextHashFailure=PCBLEXHashFailureNone, kernelHashFailure=PCBLEXHashFailureNone, plistHashFailure=PCBLEXHashFailureNone;
    NSString *kextHashBefore=[self sha256ForRegularFileAtPath:exeCanonical failure:&kextHashFailure], *kernelHashBefore=[self sha256ForRegularFileAtPath:kernelCanonical failure:&kernelHashFailure], *plistHashBefore=[self sha256ForRegularFileAtPath:infoPath failure:&plistHashFailure];
    if ([kextHashBefore length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_CLOSURE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, kextHashFailure, exeCanonical, @"Subject executable, exact kernel and Info.plist must be hashable before analysis.");
    if ([kernelHashBefore length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_CLOSURE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, kernelHashFailure, kernelCanonical, @"Subject executable, exact kernel and Info.plist must be hashable before analysis.");
    if ([plistHashBefore length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_CLOSURE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, plistHashFailure, infoPath, @"Subject executable, exact kernel and Info.plist must be hashable before analysis.");
    NSMutableDictionary *closureComparisonHashes=[NSMutableDictionary dictionary];
    for (NSString *comparisonPath in comparisonKernels) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *hash=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        if ([hash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_CLOSURE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, failure, comparisonPath, @"Comparison kernels must be hashable before analysis.");
        [closureComparisonHashes setObject:hash forKey:comparisonPath];
    }
    {   /* G5C16 rule NM: the exact files passed to nm must carry a 32-bit PowerPC slice. */
        NSDictionary *notPPC=PCBLEXRequirePowerPCSlice(exeCanonical,@"kext executable");
        if (notPPC==nil) notPPC=PCBLEXRequirePowerPCSlice(kernelCanonical,@"kernel");
        if (notPPC!=nil) return notPPC;
    }

    NSMutableString *report=[NSMutableString stringWithFormat:@"Pantheon Code — PPC Kext Link-Closure Analysis\nCreated: %@\nSubject: %@\nExecutable: %@\nExact kernel: %@\nRepositories: %@\nComparison kernels: %@\nClassification: DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED\nBoundary: ANALYSIS_ONLY_NO_CANDIDATE_NO_TARGET_WRITE\n",[NSDate date],kextCanonical,exeCanonical,kernelCanonical,repositories,comparisonKernels];
    [report appendString:@"Private-KPI eligibility, integrity/authenticity and validation ordering are facts to establish; com.apple.* identity or any single host-tool label is not treated as proof.\n"];

    NSDictionary *kh=[self runTaskAtPath:kextlibs arguments:[NSArray arrayWithObject:@"-help"] operation:@"kext_closure_kextlibs_help" subject:[kextCanonical lastPathComponent] timeout:30.0];
    NSString *khelp=PCBLEXTaskText(kh); [self appendTaskResult:kh title:@"KEXTLIBS CAPABILITY PROBE" toReport:report];
    NSMutableArray *repoArgs=[NSMutableArray array]; re=[repositories objectEnumerator]; NSString *rp=nil; while ((rp=[re nextObject])!=nil) { [repoArgs addObject:@"-r"]; [repoArgs addObject:rp]; }

    NSMutableArray *args=[NSMutableArray arrayWithArray:repoArgs]; [args addObject:@"--"]; [args addObject:kextCanonical];
    NSDictionary *defaultResult=[self runTaskAtPath:kextlibs arguments:args operation:@"kext_closure_default" subject:[kextCanonical lastPathComponent] timeout:180.0]; [self appendTaskResult:defaultResult title:@"KEXTLIBS DEFAULT DEPENDENCY DECLARATION" toReport:report];
    args=[NSMutableArray arrayWithObject:@"-all-symbols"]; [args addObjectsFromArray:repoArgs]; [args addObject:@"--"]; [args addObject:kextCanonical];
    NSDictionary *allResult=[self runTaskAtPath:kextlibs arguments:args operation:@"kext_closure_all_symbols" subject:[kextCanonical lastPathComponent] timeout:180.0]; [self appendTaskResult:allResult title:@"KEXTLIBS ALL-SYMBOL DIAGNOSTIC" toReport:report];
    NSDictionary *undefResult=nil,*oneDefResult=nil,*nonKPIResult=nil;
    if ([khelp rangeOfString:@"undef-symbols" options:NSCaseInsensitiveSearch].location!=NSNotFound) { args=[NSMutableArray arrayWithObject:@"-undef-symbols"]; [args addObjectsFromArray:repoArgs]; [args addObject:@"--"]; [args addObject:kextCanonical]; undefResult=[self runTaskAtPath:kextlibs arguments:args operation:@"kext_closure_undef_symbols" subject:[kextCanonical lastPathComponent] timeout:180.0]; [self appendTaskResult:undefResult title:@"KEXTLIBS EXACT UNRESOLVED SYMBOLS" toReport:report]; }
    else [report appendString:@"\nKEXTLIBS_EXACT_UNDEF_MODE=UNAVAILABLE_ON_THIS_HOST; Leopard -all-symbols plus nm/kextfind evidence is retained without inventing unsupported flags.\n"];
    if ([khelp rangeOfString:@"onedef-symbols" options:NSCaseInsensitiveSearch].location!=NSNotFound) { args=[NSMutableArray arrayWithObject:@"-onedef-symbols"]; [args addObjectsFromArray:repoArgs]; [args addObject:@"--"]; [args addObject:kextCanonical]; oneDefResult=[self runTaskAtPath:kextlibs arguments:args operation:@"kext_closure_onedef" subject:[kextCanonical lastPathComponent] timeout:180.0]; [self appendTaskResult:oneDefResult title:@"KEXTLIBS SINGLE-PROVIDER MAP" toReport:report]; }
    if ([khelp rangeOfString:@"non-kpi" options:NSCaseInsensitiveSearch].location!=NSNotFound) { args=[NSMutableArray arrayWithObjects:@"-all-symbols",@"-non-kpi",nil]; [args addObjectsFromArray:repoArgs]; [args addObject:@"--"]; [args addObject:kextCanonical]; nonKPIResult=[self runTaskAtPath:kextlibs arguments:args operation:@"kext_closure_non_kpi_comparison" subject:[kextCanonical lastPathComponent] timeout:180.0]; [self appendTaskResult:nonKPIResult title:@"KEXTLIBS COMPATIBILITY-KERNEL (-non-kpi) COMPARISON" toReport:report]; [report appendString:@"NON_KPI_MODE=COMPARISON_ONLY_NOT_RECOMMENDED_LINKAGE_POLICY\n"]; }

    NSDictionary *nmUndefined=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",exeCanonical,nil] operation:@"kext_closure_nm_consumer" subject:exeName timeout:60.0]; [self appendTaskResult:nmUndefined title:@"NM CONSUMER UNDEFINED SYMBOL INVENTORY" toReport:report];
    NSDictionary *nmKernel=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",kernelCanonical,nil] operation:@"kext_closure_nm_kernel" subject:[kernelCanonical lastPathComponent] timeout:120.0]; [self appendTaskResult:nmKernel title:@"NM EXACT-KERNEL GLOBAL SYMBOL INVENTORY" toReport:report];
    if ([otool length]>0U) { [self appendTaskResult:[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-hv",exeCanonical,nil] operation:@"kext_closure_otool_kext" subject:exeName timeout:30.0] title:@"OTOOL KEXT HEADER" toReport:report]; [self appendTaskResult:[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-hv",kernelCanonical,nil] operation:@"kext_closure_otool_kernel" subject:[kernelCanonical lastPathComponent] timeout:30.0] title:@"OTOOL KERNEL HEADER" toReport:report]; }

    NSDictionary *kextfindSubject=nil; NSString *kfHelp=@"";
    if ([kextfind length]>0U) { NSDictionary *kfh=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObject:@"-help"] operation:@"kext_closure_kextfind_help" subject:@"kextfind" timeout:30.0]; kfHelp=PCBLEXTaskText(kfh); [self appendTaskResult:kfh title:@"KEXTFIND CAPABILITY PROBE" toReport:report]; if ([kfHelp rangeOfString:@"print-integrity" options:NSCaseInsensitiveSearch].location!=NSNotFound && [kfHelp rangeOfString:@"print-diagnostics" options:NSCaseInsensitiveSearch].location!=NSNotFound) { kextfindSubject=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObjects:kextCanonical,@"-print",@"-print-integrity",@"-print-diagnostics",nil] operation:@"kext_closure_kextfind_subject_integrity" subject:[kextCanonical lastPathComponent] timeout:60.0]; [self appendTaskResult:kextfindSubject title:@"KEXTFIND SUBJECT INTEGRITY / VALIDATION DIAGNOSTIC" toReport:report]; } }

    NSDictionary *noLoad=nil;
    if ([diag length]>0U) { NSDictionary *dh=[self runTaskAtPath:diag arguments:[NSArray arrayWithObject:@"-h"] operation:@"kext_closure_no_load_help" subject:[diag lastPathComponent] timeout:30.0]; NSString *dhelp=PCBLEXTaskText(dh); [self appendTaskResult:dh title:@"KEXT NO-LOAD DIAGNOSTIC CAPABILITY PROBE" toReport:report]; BOOL n=PCBLEXHelpListsOption(dhelp,@"-n"),t=PCBLEXHelpListsOption(dhelp,@"-t"),k=PCBLEXHelpListsOption(dhelp,@"-k"),r=PCBLEXHelpListsOption(dhelp,@"-r"),e=PCBLEXHelpListsOption(dhelp,@"-e"); if (n&&t&&k&&r&&e) { args=[NSMutableArray arrayWithObjects:@"-n",@"-t",@"-e",@"-k",kernelCanonical,nil]; if (PCBLEXHelpListsOption(dhelp,@"-c")) [args addObject:@"-c"]; re=[repositories objectEnumerator]; while ((rp=[re nextObject])!=nil) { [args addObject:@"-r"]; [args addObject:rp]; } [args addObject:@"--"]; [args addObject:kextCanonical]; noLoad=[self runTaskAtPath:diag arguments:args operation:@"kext_closure_exact_kernel_no_load_diagnostic" subject:[kextCanonical lastPathComponent] timeout:240.0]; [self appendTaskResult:noLoad title:@"EXACT-KERNEL / EXPLICIT-REPOSITORY NO-LOAD DIAGNOSTIC" toReport:report]; [report appendString:@"NO_LOAD_DIAGNOSTIC=VALIDATION_AUTHENTICATION_DEPENDENCY_OBSERVATION_ONLY; earlier-stage failure can suppress later-stage diagnostics.\n"]; } }

    /* The aggregate closure report contains helper and help output as well as
     * the no-load invocation; only the latter can witness this observation. */
    int noLoadExit=-1, noLoadSignal=0;
    id noLoadSignalValue=[noLoad objectForKey:@"signal"];
    BOOL validNoLoadSignal=(noLoadSignalValue==nil || PCBLEXTaskExitStatus(noLoadSignalValue, &noLoadSignal));
    BOOL noLoadCompleted=([noLoad isKindOfClass:[NSDictionary class]] &&
        ![[noLoad objectForKey:@"cancelled"] boolValue] && ![[noLoad objectForKey:@"timed_out"] boolValue] &&
        ![[noLoad objectForKey:@"wait_status_lost"] boolValue] && validNoLoadSignal && noLoadSignal==0 &&
        [noLoad objectForKey:@"error"]==nil &&
        PCBLEXTaskExitStatus([noLoad objectForKey:@"exit_status"], &noLoadExit) && noLoadExit>=0 &&
        [[noLoad objectForKey:@"stdout_data"] isKindOfClass:[NSData class]] && [[noLoad objectForKey:@"stderr"] isKindOfClass:[NSString class]]);
    BOOL noLoadPrivateKPIRejection=(noLoadCompleted && [PCBLEXTaskText(noLoad) rangeOfString:@"Only Apple kexts may link against com.apple.kpi.private" options:NSCaseInsensitiveSearch].location!=NSNotFound);
    NSArray *consumerUndefined=PCBLEXSymbolInventoryFromTask(nmUndefined);
    if (consumerUndefined==nil) return PCBLEXNMFailureRefusal(@"KEXT_CLOSURE_CONSUMER_NM_FAILED", nmUndefined, exeCanonical, @"nm could not inventory the exact PPC consumer undefined symbols; no closure evidence was derived.");
    NSArray *kernelGlobalInventory=PCBLEXSymbolInventoryFromTask(nmKernel);
    if (kernelGlobalInventory==nil) return PCBLEXNMFailureRefusal(@"KEXT_CLOSURE_KERNEL_NM_FAILED", nmKernel, kernelCanonical, @"nm could not inventory the exact PPC kernel symbols; no closure evidence was derived.");
    NSArray *reportedCandidates=PCBLEXSymbolTokensFromText((undefResult!=nil?PCBLEXTaskText(undefResult):PCBLEXTaskText(allResult)));
    NSSet *kernelExports=[NSSet setWithArray:kernelGlobalInventory]; NSMutableArray *kernelMatches=[NSMutableArray array]; re=[reportedCandidates objectEnumerator]; NSString *sym=nil; while ((sym=[re nextObject])!=nil) if ([kernelExports containsObject:sym]) [kernelMatches addObject:sym];

    NSMutableDictionary *providerCandidates=[NSMutableDictionary dictionary]; BOOL providerProbe=([kextfind length]>0U && [kfHelp rangeOfString:@"defines-symbol" options:NSCaseInsensitiveSearch].location!=NSNotFound); unsigned int providerQueries=0U;
    if (providerProbe) {
        NSMutableArray *providerSymbols=[NSMutableArray array];
        re=[reportedCandidates objectEnumerator];
        while ((sym=[re nextObject])!=nil && [providerSymbols count]<64U) [providerSymbols addObject:sym];
        NSDictionary *providerMap=[self providerProvenancesForSymbols:providerSymbols repositoryPaths:repositories
            kextfindPath:kextfind providerProbeReady:YES operation:@"kext_closure_kextfind_provider_candidate"
            reportTitlePrefix:@"KEXTFIND EXPLICIT-REPOSITORY PROVIDERS" report:report];
        re=[providerSymbols objectEnumerator];
        while ((sym=[re nextObject])!=nil) {
            NSDictionary *provider=[providerMap objectForKey:sym];
            if (![[provider objectForKey:@"provider_query_ok"] boolValue])
                return PCBLEXEnvironmentRefusal(@"KEXT_CLOSURE_PROVIDER_QUERY_FAILED",PC_DISP_SCIENTIFIC,@"The provider query did not complete; no closure evidence was published.",nil);
            NSArray *paths=[[provider objectForKey:@"provider_paths"] isKindOfClass:[NSArray class]]?[provider objectForKey:@"provider_paths"]:[NSArray array];
            [providerCandidates setObject:paths forKey:sym];
            providerQueries++;
        }
        [report appendString:@"KEXTFIND_PROVIDER_SCOPE=EXPLICIT_REPOSITORIES_ONLY; zero matches are scoped negative evidence only.\n"];
    }

    NSUInteger unqueriedProviderSymbols=[reportedCandidates count]-(NSUInteger)providerQueries;
    [report appendFormat:@"KEXTFIND_UNQUERIED_PROVIDER_SYMBOLS_UNKNOWN=%lu\n",(unsigned long)unqueriedProviderSymbols];

    NSMutableArray *comparisonSummaries=[NSMutableArray array]; re=[comparisonKernels objectEnumerator]; NSString *cp=nil;
    while ((cp=[re nextObject])!=nil) { NSDictionary *nr=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",cp,nil] operation:@"kext_closure_nm_comparison_kernel" subject:[cp lastPathComponent] timeout:120.0]; [self appendTaskResult:nr title:[NSString stringWithFormat:@"NM COMPARISON KERNEL — %@",cp] toReport:report]; NSArray *comparisonInventory=PCBLEXSymbolInventoryFromTask(nr); NSSet *exports=[NSSet setWithArray:(comparisonInventory!=nil?comparisonInventory:[NSArray array])]; NSMutableArray *m=[NSMutableArray array]; NSEnumerator *se=[reportedCandidates objectEnumerator]; while ((sym=[se nextObject])!=nil) if ([exports containsObject:sym]) [m addObject:sym]; [comparisonSummaries addObject:[NSDictionary dictionaryWithObjectsAndKeys:cp,@"kernel_path",[closureComparisonHashes objectForKey:cp],@"kernel_sha256",m,@"reported_symbol_text_matches",[NSNumber numberWithBool:(comparisonInventory!=nil)],@"nm_inventory_ok",nil]]; }

    NSDictionary *libs=[info objectForKey:@"OSBundleLibraries"]; BOOL privateKPI=([libs isKindOfClass:[NSDictionary class]] && [libs objectForKey:@"com.apple.kpi.private"]!=nil);
    [report appendFormat:@"\nSTRUCTURED SUMMARY\nCFBundleIdentifier=%@\nCFBundleVersion=%@\nOSBundleLibraries=%@\nPRIVATE_KPI_REQUESTED=%@\nCONSUMER_UNDEFINED_SYMBOLS=%@\nKEXTLIBS_REPORTED_CANDIDATES=%@\nEXACT_KERNEL_MATCHES=%@\nKEXTFIND_PROVIDER_CANDIDATES=%@\nCOMPARISON_KERNELS=%@\nCAUSAL_ORDERING=UNPROVEN_UNLESS_EXPLICIT_TOOL_OUTPUT_ESTABLISHES_IT\n",([info objectForKey:@"CFBundleIdentifier"]!=nil?[info objectForKey:@"CFBundleIdentifier"]:@""),([info objectForKey:@"CFBundleVersion"]!=nil?[info objectForKey:@"CFBundleVersion"]:@""),(libs!=nil?libs:[NSDictionary dictionary]),(privateKPI?@"YES":@"NO"),consumerUndefined,reportedCandidates,kernelMatches,providerCandidates,comparisonSummaries];

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error]; if (root==nil) return PCBLEXHostFault(@"KEXT_CLOSURE_DESTINATION_INVALID", @"KEXT_CLOSURE_DESTINATION_VALID", PCBLEXStage(@"analyzeKextLinkClosureAtAbsolutePath"), error);
    NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"KextLinkClosureAnalyses",YES); if (analysisRoot==nil) return PCBLEXHostFault(@"KEXT_CLOSURE_DESTINATION_CREATE_FAILED", @"KEXT_CLOSURE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextLinkClosureAtAbsolutePath"), @"Could not create KextLinkClosureAnalyses.");
    NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS"); if (container==nil) return PCBLEXOutputMintFault(@"KEXT_CLOSURE_DESTINATION_CREATE_FAILED", @"KEXT_CLOSURE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextLinkClosureAtAbsolutePath"), @"Could not create an owned analysis container.");
    NSString *reportPath=[container stringByAppendingPathComponent:@"kext-link-closure-analysis.txt"], *provPath=[container stringByAppendingPathComponent:@"provenance.plist"];
    if (!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_CLOSURE_REPORT_WRITE_FAILED", @"KEXT_CLOSURE_REPORT_DURABLE", PCBLEXStage(@"analyzeKextLinkClosureAtAbsolutePath"), @"Could not retain the closure report."), container, dirsBefore); }
    NSArray *closurePaths=[NSArray arrayWithObjects:exeCanonical,kernelCanonical,infoPath,nil], *closureHashes=[NSArray arrayWithObjects:kextHashBefore,kernelHashBefore,plistHashBefore,nil];
    NSUInteger closureIndex=0;
    for (closureIndex=0; closureIndex<[closurePaths count]; closureIndex++) {
        NSString *path=[closurePaths objectAtIndex:closureIndex];
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([closureHashes objectAtIndex:closureIndex],after,failure,path,@"KEXT_CLOSURE_SOURCE_CHANGED",@"A source specimen changed during read-only analysis; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore);
        }
    }
    for (NSString *comparisonPath in comparisonKernels) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([closureComparisonHashes objectForKey:comparisonPath],after,failure,comparisonPath,@"KEXT_CLOSURE_SOURCE_CHANGED",@"A comparison kernel changed during read-only analysis; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore);
        }
    }
    if ([providerCandidates count]>0U) {
        NSArray *symbols=[[providerCandidates allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSDictionary *again=[self providerProvenancesForSymbols:symbols repositoryPaths:repositories
            kextfindPath:kextfind providerProbeReady:YES operation:@"kext_closure_kextfind_provider_candidate"
            reportTitlePrefix:nil report:nil batchQualificationState:[NSMutableDictionary dictionary]];
        if ([self externalEvidenceCancellationRequested]) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED",PC_DISP_SCIENTIFIC,@"The closure provider recheck was cancelled by the user.",nil),container,dirsBefore);
        }
        for (NSString *symbol in symbols) {
            NSDictionary *current=[again objectForKey:symbol];
            if (![[current objectForKey:@"provider_query_ok"] boolValue] ||
                ![[providerCandidates objectForKey:symbol] isEqual:[current objectForKey:@"provider_paths"]]) {
                [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
                return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The closure provider query could not be verified against its earlier observation; no closure evidence was published.",nil),container,dirsBefore);
            }
        }
    }
    NSString *relativeReport=[reportPath substringFromIndex:[_workspaceRoot length]]; while ([relativeReport hasPrefix:@"/"]) relativeReport=[relativeReport substringFromIndex:1];
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath]; NSString *reportHash=[reportIdentity objectForKey:@"sha256"];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"KEXT_CLOSURE_REPORT_WRITE_FAILED",@"KEXT_CLOSURE_REPORT_DURABLE",@"analyzeKextLinkClosureAtAbsolutePath",[NSArray arrayWithObjects:container,reportPath,nil],[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",consumerUndefined,@"consumerUndefinedSymbols",kernelMatches,@"kernelMatches",reportedCandidates,@"reportedCandidates",nil]);
    NSMutableDictionary *prov=[NSMutableDictionary dictionaryWithObjectsAndKeys:kextCanonical,@"canonicalKextPath",exeCanonical,@"canonicalKextExecutablePath",kextHashBefore,@"kextExecutableSHA256",plistHashBefore,@"kextInfoPlistSHA256",kernelCanonical,@"canonicalKernelPath",kernelHashBefore,@"kernelSHA256",repositories,@"repositoryPaths",comparisonSummaries,@"comparisonKernels",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",@"KEXT_LINK_CLOSURE_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",[NSNumber numberWithBool:NO],@"candidate_created",[NSNumber numberWithBool:NO],@"sourceModified",[NSNumber numberWithBool:privateKPI],@"privateKPIRequested",(libs!=nil?libs:[NSDictionary dictionary]),@"OSBundleLibraries",consumerUndefined,@"consumerUndefinedSymbols",reportedCandidates,@"kextlibsReportedUnresolvedOrMultidefCandidates",kernelMatches,@"exactKernelReportedSymbolTextMatches",providerCandidates,@"kextfindExplicitRepositoryProviderCandidates",[NSNumber numberWithBool:providerProbe],@"kextfindProviderProbeSupported",[NSNumber numberWithBool:(kextfindSubject!=nil)],@"kextfindSubjectIntegrityDiagnosticPerformed",[NSNumber numberWithBool:(undefResult!=nil)],@"exactUndefModeSupported",[NSNumber numberWithBool:(oneDefResult!=nil)],@"singleProviderModeSupported",[NSNumber numberWithBool:(nonKPIResult!=nil)],@"nonKPIComparisonPerformed",[NSNumber numberWithBool:(noLoad!=nil)],@"exactKernelNoLoadDiagnosticPerformed",relativeReport,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",[NSDate date],@"analysedAt",nil];
    [prov setObject:[NSNumber numberWithUnsignedInteger:unqueriedProviderSymbols] forKey:@"kextfindUnqueriedProviderSymbolsUnknownCount"];
    [prov setObject:[NSNumber numberWithBool:noLoadCompleted] forKey:@"exactKernelNoLoadDiagnosticCompleted"];
    [prov setObject:[NSNumber numberWithBool:noLoadPrivateKPIRejection] forKey:@"exactKernelNoLoadPrivateKPIRejectionObserved"];
    if (!PCDurableWriteObject(prov, provPath)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_CLOSURE_PROVENANCE_FAILED", @"KEXT_CLOSURE_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeKextLinkClosureAtAbsolutePath"), @"Analysis completed but provenance could not be persisted."), container, dirsBefore); }
    return PCBLEXOK(@"binary_lab_analyze_kext_link_closure",prov);
}

/* Bind exactly the identifier facts the provenance reader consumed; an incomplete
 * provider query remains UNKNOWN and does not acquire a fabricated witness. */
- (NSDictionary *)providerMetadataBindingsForProvenance:(NSDictionary *)provider changedCode:(NSString *)changedCode refusal:(NSDictionary **)outRefusal
{
    NSMutableDictionary *bindings=[NSMutableDictionary dictionary];
    NSDictionary *providerIDs=([[provider objectForKey:@"provider_query_ok"] boolValue] && [[provider objectForKey:@"provider_metadata_complete"] boolValue] ? [provider objectForKey:@"provider_bundle_identifiers_by_path"] : nil);
    for (NSString *providerPath in providerIDs) {
        NSString *path=[[provider objectForKey:@"provider_info_paths_by_path"] objectForKey:providerPath];
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *before=[self sha256ForRegularFileAtPath:path failure:&failure];
        if ([before length]!=64U) { if(outRefusal)*outRefusal=PCBLEXProviderSourceHashUnavailable(failure,path); return nil; }
        PCBLEXHashFailure readFailure=PCBLEXHashFailureNone;
        NSDictionary *metadata=PCBLEXReadBoundDictionaryPropertyListFailure(path,&readFailure);
        if (metadata==nil) { if(outRefusal)*outRefusal=(pc_bfr_failure_is_host(readFailure)?PCBLEXProviderSourceHashUnavailable(readFailure,path):PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"Provider metadata could not be read; no evidence was published.",[NSDictionary dictionaryWithObject:path forKey:@"path"])); return nil; }
        failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal(before,after,failure,path,changedCode,@"Provider metadata changed during analysis; derived evidence was discarded.");
        if (refusal!=nil) { if(outRefusal)*outRefusal=refusal; return nil; }
        if (![[metadata objectForKey:@"CFBundleIdentifier"] isEqual:[providerIDs objectForKey:providerPath]]) { if(outRefusal)*outRefusal=PCBLEXEnvironmentRefusal(changedCode,PC_DISP_SCIENTIFIC,@"A provider identifier changed during analysis; derived evidence was discarded.",nil); return nil; }
        [bindings setObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"info_path",before,@"info_sha256",nil] forKey:providerPath];
    }
    return bindings;
}

- (NSDictionary *)recheckProviderMetadataForRecords:(NSArray *)records changedCode:(NSString *)changedCode
{
    for (NSDictionary *record in records) {
        NSDictionary *bindings=[record objectForKey:@"provider_metadata_bindings"];
        for (NSString *providerPath in bindings) {
            NSDictionary *binding=[bindings objectForKey:providerPath]; NSString *path=[binding objectForKey:@"info_path"];
            PCBLEXHashFailure failure=PCBLEXHashFailureNone; NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
            NSDictionary *refusal=PCBLEXSourceRecheckRefusal([binding objectForKey:@"info_sha256"],after,failure,path,changedCode,@"Provider metadata changed during analysis; derived evidence was discarded.");
            if (refusal!=nil) return refusal;
        }
    }
    return nil;
}

/* Re-observe only predicates that originally had complete provider authority.
 * An originally unknown observation stays unknown; a later successful query
 * cannot retroactively establish what the first query saw. */
- (NSDictionary *)recheckProviderDiscoveryForRecords:(NSArray *)records repositories:(NSArray *)repositories kextfind:(NSString *)kextfind changedCode:(NSString *)changedCode
{
    NSMutableDictionary *original=[NSMutableDictionary dictionary];
    for (NSDictionary *record in records) {
        NSString *symbol=[record objectForKey:@"symbol"];
        if ([symbol isKindOfClass:[NSString class]] && [[record objectForKey:@"provider_query_ok"] boolValue] &&
            [[record objectForKey:@"provider_metadata_complete"] boolValue]) [original setObject:record forKey:symbol];
    }
    if ([original count]==0U) return nil;
    NSArray *symbols=[[original allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSDictionary *again=[self providerProvenancesForSymbols:symbols repositoryPaths:repositories kextfindPath:kextfind
        providerProbeReady:YES operation:@"kext_symbol_provider_provenance" reportTitlePrefix:nil report:nil
        batchQualificationState:[NSMutableDictionary dictionary]];
    if ([self externalEvidenceCancellationRequested])
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED",PC_DISP_SCIENTIFIC,@"The provider recheck was cancelled by the user.",nil);
    for (NSString *symbol in symbols) {
        NSDictionary *before=[original objectForKey:symbol], *after=[again objectForKey:symbol];
        if (pc_bfr_failure_is_host((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue]))
            return PCBLEXProviderSourceHashUnavailable((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue],[after objectForKey:@"provider_metadata_failure_path"]);
        if (![[after objectForKey:@"provider_query_ok"] boolValue] || ![[after objectForKey:@"provider_metadata_complete"] boolValue])
            return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The provider query could not be rechecked; derived evidence was discarded.",nil);
        if ([[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]] &&
            (![[before objectForKey:@"provider_bundle_identifiers_by_path"] isEqual:[after objectForKey:@"provider_bundle_identifiers_by_path"]] ||
             ![[before objectForKey:@"provider_info_paths_by_path"] isEqual:[after objectForKey:@"provider_info_paths_by_path"]]))
            return PCBLEXEnvironmentRefusal(changedCode,PC_DISP_SCIENTIFIC,@"A provider identifier changed during analysis; derived evidence was discarded.",nil);
        if (![[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]])
            return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The provider query returned different repository observations; derived evidence was discarded.",nil);
    }
    return nil;
}

- (NSDictionary *)analyzeKextSymbolUsageAtAbsolutePath:(NSString *)kextAbsolutePath
                                            repositoryPaths:(NSArray *)repositoryPaths
{
    NSString *error=nil, *bundlePath=nil, *plistPath=nil; NSDictionary *bundleInfo=nil; PCBLEXHashFailure kextReadFailure=PCBLEXHashFailureNone;
    NSString *exe=[self resolvedMachOPathAtAbsolutePath:kextAbsolutePath bundlePath:&bundlePath bundleInfo:&bundleInfo bundleInfoPath:&plistPath readFailure:&kextReadFailure error:&error];
    if (exe==nil || bundlePath==nil) return PCBLEXHashFailureRefusal(@"KEXT_SYMBOL_USAGE_KEXT_INVALID", PC_DISP_MODEL_OBLIGATION, (exe==nil ? kextReadFailure : PCBLEXHashFailureNotRegular), kextAbsolutePath, (error!=nil?error:@"A readable kext bundle is required."));   /* R2 F-READ */
    if (![repositoryPaths isKindOfClass:[NSArray class]] || [repositoryPaths count]==0U) return PCBLEXModelRefusal(@"KEXT_SYMBOL_USAGE_REPOSITORY_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"At least one explicit dependency repository is required for provider provenance classification.");
    NSMutableArray *repositories=[NSMutableArray array]; NSEnumerator *re=[repositoryPaths objectEnumerator]; id raw=nil;
    while ((raw=[re nextObject])!=nil) {
        if (![raw isKindOfClass:[NSString class]]) return PCBLEXModelRefusal(@"KEXT_SYMBOL_USAGE_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Repository paths must be absolute strings.");
        BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error];
        if (c==nil || !d) return PCBLEXModelRefusal(@"KEXT_SYMBOL_USAGE_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Repository must be a readable directory."));
        if (![repositories containsObject:c]) [repositories addObject:c];
        if ([repositories count]>8U) return PCBLEXModelRefusal(@"KEXT_SYMBOL_USAGE_REPOSITORY_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight repositories may be analysed.");
    }
    NSString *nm=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/nm",@"/Developer/usr/bin/nm",nil]];
    NSString *otool=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/otool",@"/Developer/usr/bin/otool",nil]];
    NSString *kextfind=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextfind",@"/usr/sbin/kextfind",nil]];
    if ([nm length]==0U || [otool length]==0U) return PCBLEXEnvironmentRefusal(@"KEXT_SYMBOL_USAGE_REQUIRED_TOOL_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Leopard-compatible nm and otool are required.", nil);
    PCBLEXHashFailure exeHashFailure=PCBLEXHashFailureNone, plistHashFailure=PCBLEXHashFailureNone;
    NSString *exeHash=[self sha256ForRegularFileAtPath:exe failure:&exeHashFailure]; NSString *plistHash=[self sha256ForRegularFileAtPath:plistPath failure:&plistHashFailure];
    if ([exeHash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_SYMBOL_USAGE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, exeHashFailure, exe, @"The kext executable and Info.plist must be hashable before analysis.");
    if ([plistHash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_SYMBOL_USAGE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, plistHashFailure, plistPath, @"The kext executable and Info.plist must be hashable before analysis.");
    {   NSDictionary *notPPC=PCBLEXRequirePowerPCSlice(exe,@"kext executable"); if (notPPC!=nil) return notPPC; }   /* G5C16 rule NM */
    NSMutableString *report=[NSMutableString stringWithFormat:@"Pantheon Code — Kext Symbol Usage / Dependency Heat Map\nCreated: %@\nKext: %@\nExecutable: %@\nRepositories: %@\nBoundary: READ_ONLY_ANALYSIS_NO_CANDIDATE_NO_TARGET_WRITE\n",[NSDate date],bundlePath,exe,repositories];
    NSDictionary *nmU=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",exe,nil] operation:@"kext_symbol_usage_nm_undefined" subject:[exe lastPathComponent] timeout:60.0]; [self appendTaskResult:nmU title:@"NM UNDEFINED SYMBOLS" toReport:report];
    NSDictionary *otHelp=[self runTaskAtPath:otool arguments:[NSArray arrayWithObject:@"-h"] operation:@"kext_symbol_usage_otool_help" subject:@"otool" timeout:30.0]; [self appendTaskResult:otHelp title:@"OTOOL CAPABILITY PROBE" toReport:report];
    NSDictionary *relocs=[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-rvV",exe,nil] operation:@"kext_symbol_usage_relocations" subject:[exe lastPathComponent] timeout:120.0]; [self appendTaskResult:relocs title:@"OTOOL RELOCATION / EXTERNAL REFERENCE EVIDENCE" toReport:report];
    NSDictionary *disasm=[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-tvV",exe,nil] operation:@"kext_symbol_usage_disassembly" subject:[exe lastPathComponent] timeout:180.0]; [self appendTaskResult:disasm title:@"OTOOL SYMBOLIC PPC DISASSEMBLY" toReport:report];
    BOOL providerReady=NO; NSString *kfHelp=@"";
    if ([kextfind length]>0U) { NSDictionary *kh=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObject:@"-help"] operation:@"kext_symbol_usage_kextfind_help" subject:@"kextfind" timeout:30.0]; kfHelp=PCBLEXTaskText(kh); [self appendTaskResult:kh title:@"KEXTFIND PROVIDER CAPABILITY PROBE" toReport:report]; providerReady=([kfHelp rangeOfString:@"defines-symbol" options:NSCaseInsensitiveSearch].location!=NSNotFound); }
    NSString *nmUText=[PCBLEXTaskText(nmU) retain];
    NSString *relocText=[(PCBLEXTaskSucceeded(relocs)?PCBLEXTaskText(relocs):@"") retain];
    NSString *disasmText=[(PCBLEXTaskSucceeded(disasm)?PCBLEXTaskText(disasm):@"") retain];
    NSArray *undefined=PCBLEXSymbolInventoryFromTask(nmU);
    if (undefined==nil) { [nmUText release]; [relocText release]; [disasmText release];
        return PCBLEXNMFailureRefusal(@"KEXT_SYMBOL_USAGE_NM_FAILED", nmU, exe, @"nm could not inventory the kext's PPC undefined symbols; no dependency assessment can be derived."); }
    BOOL referenceEvidenceAvailable=(PCBLEXTaskSucceeded(relocs) && PCBLEXTaskSucceeded(disasm));
    NSMutableArray *entries=[NSMutableArray array], *privateSymbols=[NSMutableArray array], *queriedSymbols=[NSMutableArray array];
    NSMutableDictionary *entriesBySymbol=[NSMutableDictionary dictionary];
    unsigned int unknownProviders=0U, privateReferenceSites=0U, queried=0U;
    NSEnumerator *se=[undefined objectEnumerator]; NSString *symbol=nil;
    while ((symbol=[se nextObject])!=nil && queried<128U) { [queriedSymbols addObject:symbol]; queried++; }
    NSDictionary *providerMap=[self providerProvenancesForSymbols:queriedSymbols repositoryPaths:repositories
        kextfindPath:kextfind providerProbeReady:providerReady operation:@"kext_symbol_provider_provenance"
        reportTitlePrefix:@"PROVIDER PROVENANCE" report:report];
    se=[queriedSymbols objectEnumerator];
    while ((symbol=[se nextObject])!=nil) {
        NSAutoreleasePool *symbolPool=[[NSAutoreleasePool alloc] init];
        NSDictionary *provider=[providerMap objectForKey:symbol];
        if (provider==nil) provider=[self providerProvenanceForSymbol:symbol repositoryPaths:repositories kextfindPath:kextfind providerProbeReady:providerReady report:report];
        NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithDictionary:provider];
        NSDictionary *bindingRefusal=nil;
        NSDictionary *metadataBindings=[self providerMetadataBindingsForProvenance:provider changedCode:@"KEXT_SYMBOL_USAGE_SOURCE_CHANGED" refusal:&bindingRefusal];
        if (metadataBindings==nil) { [bindingRefusal retain]; [nmUText release]; [relocText release]; [disasmText release]; [symbolPool drain]; return [bindingRefusal autorelease]; }
        [entry setObject:metadataBindings forKey:@"provider_metadata_bindings"];
        [entry setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"relocation_reference_line_count"];
        [entry setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"disassembly_reference_line_count"];
        [entry setObject:[NSMutableArray array] forKey:@"bounded_reference_sites"];
        [entry setObject:@"UNDEFINED_SYMBOL_REFERENCE_SITE_NOT_LOCATED_BY_BOUNDED_TOOLS" forKey:@"reference_site_assessment"];
        [entries addObject:entry];
        [entriesBySymbol setObject:entry forKey:symbol];
        [symbolPool drain];
    }

    PCBLEXAccumulateReferenceText(relocText, queriedSymbols, entriesBySymbol, @"relocation_reference_line_count", @"RELOCATION_OR_BINDING_TEXT", NO);
    PCBLEXAccumulateReferenceText(disasmText, queriedSymbols, entriesBySymbol, @"disassembly_reference_line_count", @"SYMBOLIC_DISASSEMBLY_TEXT", YES);

    se=[queriedSymbols objectEnumerator];
    while ((symbol=[se nextObject])!=nil) {
        NSMutableDictionary *entry=[entriesBySymbol objectForKey:symbol];
        if (entry==nil) continue;
        unsigned int relocCount=[[entry objectForKey:@"relocation_reference_line_count"] unsignedIntValue];
        unsigned int disasmCount=[[entry objectForKey:@"disassembly_reference_line_count"] unsignedIntValue];
        if ((relocCount+disasmCount)>0U) [entry setObject:@"LINK_REFERENCE_SITE_OBSERVED" forKey:@"reference_site_assessment"];
        NSString *classification=[entry objectForKey:@"provenance_class"];
        if ([classification isEqualToString:@"PRIVATE_KPI"]) { [entry setObject:@"PRIVATE_KPI_PROVIDER_CANDIDATE_ANY_ARCHITECTURE" forKey:@"provenance_class"]; unknownProviders++; }
        if ([classification isEqualToString:@"UNKNOWN"] || [classification isEqualToString:@"MULTIPLE_PROVIDER_CLASSES"]) unknownProviders++;
    }
    [nmUText release];
    [relocText release];
    [disasmText release];
    NSDictionary *libs=[bundleInfo objectForKey:@"OSBundleLibraries"]; BOOL privateDeclared=([libs isKindOfClass:[NSDictionary class]] && [libs objectForKey:@"com.apple.kpi.private"]!=nil);
    NSString *assessment=@"INCONCLUSIVE";
    if ([privateSymbols count]>0U) assessment=@"PRIVATE_KPI_SYMBOL_DEPENDENCY_OBSERVED";
    else if (privateDeclared && providerReady && unknownProviders==0U && queried==(unsigned int)[undefined count]) assessment=@"PRIVATE_KPI_DECLARATION_APPEARS_REDUNDANT_FOR_OBSERVED_UNDEFINED_SYMBOL_SET";
    else if (!privateDeclared) assessment=@"PRIVATE_KPI_NOT_DECLARED";
    [report appendFormat:@"\nSTRUCTURED SUMMARY\nPRIVATE_KPI_DECLARED=%@\nPRIVATE_KPI_SYMBOLS=%@\nPRIVATE_REFERENCE_LINES=%u\nUNKNOWN_PROVIDER_SYMBOLS=%u\nDEPENDENCY_ASSESSMENT=%@\nIMPORTANT=Undefined-symbol presence establishes link demand even when a bounded relocation/disassembly site cannot be named; lack of a located site is not proof of runtime irrelevance.\n",(privateDeclared?@"YES":@"NO"),privateSymbols,privateReferenceSites,unknownProviders,assessment];
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error]; if (root==nil) return PCBLEXHostFault(@"KEXT_SYMBOL_USAGE_DESTINATION_INVALID", @"KEXT_SYMBOL_USAGE_DESTINATION_VALID", PCBLEXStage(@"analyzeKextSymbolUsageAtAbsolutePath"), error);
    NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"KextSymbolUsageAnalyses",YES); if (analysisRoot==nil) return PCBLEXHostFault(@"KEXT_SYMBOL_USAGE_DESTINATION_CREATE_FAILED", @"KEXT_SYMBOL_USAGE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextSymbolUsageAtAbsolutePath"), @"Could not create KextSymbolUsageAnalyses.");
    NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS"); if (container==nil) return PCBLEXOutputMintFault(@"KEXT_SYMBOL_USAGE_DESTINATION_CREATE_FAILED", @"KEXT_SYMBOL_USAGE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextSymbolUsageAtAbsolutePath"), @"Could not create an owned analysis container.");
    NSString *reportPath=[container stringByAppendingPathComponent:@"kext-symbol-usage.txt"], *provPath=[container stringByAppendingPathComponent:@"provenance.plist"];
    if (!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_SYMBOL_USAGE_REPORT_WRITE_FAILED", @"KEXT_SYMBOL_USAGE_REPORT_DURABLE", PCBLEXStage(@"analyzeKextSymbolUsageAtAbsolutePath"), @"Could not retain symbol-usage report."), container, dirsBefore); }
    NSArray *usagePaths=[NSArray arrayWithObjects:exe,plistPath,nil], *usageHashes=[NSArray arrayWithObjects:exeHash,plistHash,nil];
    NSUInteger usageIndex=0;
    for (usageIndex=0; usageIndex<[usagePaths count]; usageIndex++) {
        NSString *path=[usagePaths objectAtIndex:usageIndex];
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([usageHashes objectAtIndex:usageIndex],after,failure,path,@"KEXT_SYMBOL_USAGE_SOURCE_CHANGED",@"The kext changed during read-only analysis; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore);
        }
    }
    NSDictionary *providerRefusal=[self recheckProviderMetadataForRecords:entries changedCode:@"KEXT_SYMBOL_USAGE_SOURCE_CHANGED"];
    if (providerRefusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(providerRefusal,container,dirsBefore); }
    providerRefusal=[self recheckProviderDiscoveryForRecords:entries repositories:repositories kextfind:kextfind changedCode:@"KEXT_SYMBOL_USAGE_SOURCE_CHANGED"];
    if (providerRefusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(providerRefusal,container,dirsBefore); }
    NSString *relative=[reportPath substringFromIndex:[_workspaceRoot length]]; while ([relative hasPrefix:@"/"]) relative=[relative substringFromIndex:1];
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"KEXT_SYMBOL_USAGE_REPORT_WRITE_FAILED",@"KEXT_SYMBOL_USAGE_REPORT_DURABLE",@"analyzeKextSymbolUsageAtAbsolutePath",[NSArray arrayWithObjects:container,reportPath,nil],[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",undefined,@"undefinedSymbols",entries,@"symbolUsage",assessment,@"privateKPIDependencyAssessment",nil]);
    NSMutableDictionary *prov=[NSMutableDictionary dictionaryWithObjectsAndKeys:bundlePath,@"canonicalKextPath",exe,@"canonicalKextExecutablePath",exeHash,@"kextExecutableSHA256",plistHash,@"kextInfoPlistSHA256",repositories,@"repositoryPaths",undefined,@"undefinedSymbols",entries,@"symbolUsage",privateSymbols,@"privateKPISymbols",[NSNumber numberWithBool:privateDeclared],@"privateKPIDeclared",[NSNumber numberWithUnsignedInt:privateReferenceSites],@"privateKPIReferenceLineCount",[NSNumber numberWithUnsignedInt:unknownProviders],@"unknownProviderSymbolCount",assessment,@"privateKPIDependencyAssessment",[NSNumber numberWithBool:referenceEvidenceAvailable],@"referenceSiteEvidenceAvailable",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",@"KEXT_SYMBOL_USAGE_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",[NSNumber numberWithBool:NO],@"sourceModified",relative,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",[reportIdentity objectForKey:@"sha256"],@"reportSHA256",[NSDate date],@"analysedAt",nil];
    if (!PCDurableWriteObject(prov, provPath)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_SYMBOL_USAGE_PROVENANCE_FAILED", @"KEXT_SYMBOL_USAGE_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeKextSymbolUsageAtAbsolutePath"), @"Could not retain analysis provenance."), container, dirsBefore); }
    return PCBLEXOK(@"binary_lab_analyze_kext_symbol_usage",prov);
}


- (NSDictionary *)classifyKextUnsatisfiedSymbolsAtAbsolutePath:(NSString *)kextAbsolutePath
                                                  kernelPath:(NSString *)kernelAbsolutePath
                                             repositoryPaths:(NSArray *)repositoryPaths
                                      comparisonKernelPaths:(NSArray *)comparisonKernelPaths
                                  comparisonRepositoryPaths:(NSArray *)comparisonRepositoryPaths
                                        observedMissingCount:(NSNumber *)observedMissingCount
                                     corroboratingEvidenceID:(NSString *)corroboratingEvidenceID
{
    NSString *error=nil,*bundlePath=nil,*plistPath=nil; NSDictionary *bundleInfo=nil; PCBLEXHashFailure kextReadFailure=PCBLEXHashFailureNone;
    NSString *exe=[self resolvedMachOPathAtAbsolutePath:kextAbsolutePath bundlePath:&bundlePath bundleInfo:&bundleInfo bundleInfoPath:&plistPath readFailure:&kextReadFailure error:&error];
    if (exe==nil || bundlePath==nil) return PCBLEXHashFailureRefusal(@"KEXT_UNSATISFIED_KEXT_INVALID", PC_DISP_MODEL_OBLIGATION, (exe==nil ? kextReadFailure : PCBLEXHashFailureNotRegular), kextAbsolutePath, (error!=nil?error:@"A readable kext bundle is required."));   /* R2 F-READ */
    BOOL kd=NO; NSString *kernel=[self canonicalReadableAbsolutePath:kernelAbsolutePath isDirectory:&kd error:&error];
    if (kernel==nil || kd) return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_KERNEL_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Exact kernel must be a readable regular file."));
    if (![repositoryPaths isKindOfClass:[NSArray class]] || [repositoryPaths count]==0U || ![comparisonKernelPaths isKindOfClass:[NSArray class]] || ![comparisonRepositoryPaths isKindOfClass:[NSArray class]]) return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"repository_paths must be non-empty; comparison arrays may be empty.");
    if ((observedMissingCount==nil)!=(corroboratingEvidenceID==nil)) return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_CORROBORATION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"observed_missing_count and corroborating_evidence_id must be supplied together.");
    if (observedMissingCount!=nil && (![observedMissingCount isKindOfClass:[NSNumber class]] || [observedMissingCount intValue]<0 || ![corroboratingEvidenceID isKindOfClass:[NSString class]] || [corroboratingEvidenceID length]==0U)) return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_CORROBORATION_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Corroborating count evidence must contain a nonnegative count and retained evidence identifier.");

    NSMutableArray *repos=[NSMutableArray array],*compKernels=[NSMutableArray array],*compRepos=[NSMutableArray array]; NSEnumerator *e=nil; id raw=nil;
    e=[repositoryPaths objectEnumerator]; while((raw=[e nextObject])!=nil){ BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error]; if(c==nil||!d)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Repository invalid.")); if(![repos containsObject:c])[repos addObject:c]; if([repos count]>8U)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_REPOSITORY_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight exact repositories may be analysed."); }
    e=[comparisonKernelPaths objectEnumerator]; while((raw=[e nextObject])!=nil){ BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error]; if(c==nil||d)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_COMPARISON_KERNEL_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Comparison kernel invalid.")); if(![compKernels containsObject:c])[compKernels addObject:c]; if([compKernels count]>8U)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_COMPARISON_KERNEL_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight comparison kernels may be analysed."); }
    e=[comparisonRepositoryPaths objectEnumerator]; while((raw=[e nextObject])!=nil){ BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error]; if(c==nil||!d)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_COMPARISON_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Comparison repository invalid.")); if(![compRepos containsObject:c])[compRepos addObject:c]; if([compRepos count]>8U)return PCBLEXModelRefusal(@"KEXT_UNSATISFIED_COMPARISON_REPOSITORY_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight comparison repositories may be analysed."); }

    NSString *nm=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/nm",@"/Developer/usr/bin/nm",nil]];
    NSString *kextfind=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextfind",@"/usr/sbin/kextfind",nil]];
    if([nm length]==0U||[kextfind length]==0U) return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_REQUIRED_TOOL_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Leopard-compatible nm and kextfind are required for independent provider-scan classification.", nil);

    NSDictionary *kh=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObject:@"-help"] operation:@"kext_unsatisfied_kextfind_help" subject:@"kextfind" timeout:30.0];
    NSString *khelp=PCBLEXTaskText(kh);
    if ([khelp rangeOfString:@"defines-symbol" options:NSCaseInsensitiveSearch].location==NSNotFound)
        return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_PROVIDER_PROBE_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"This kextfind does not expose defines-symbol provider queries.", nil);

    PCBLEXHashFailure exeHashFailure=PCBLEXHashFailureNone, kernelHashFailure=PCBLEXHashFailureNone, plistHashFailure=PCBLEXHashFailureNone;
    NSString *exeHash=[self sha256ForRegularFileAtPath:exe failure:&exeHashFailure],*kernelHash=[self sha256ForRegularFileAtPath:kernel failure:&kernelHashFailure],*plistHash=[self sha256ForRegularFileAtPath:plistPath failure:&plistHashFailure];
    if([exeHash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_UNSATISFIED_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, exeHashFailure, exe, @"Inputs must be hashable before analysis.");
    if([kernelHash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_UNSATISFIED_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, kernelHashFailure, kernel, @"Inputs must be hashable before analysis.");
    if([plistHash length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_UNSATISFIED_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, plistHashFailure, plistPath, @"Inputs must be hashable before analysis.");
    NSMutableDictionary *comparisonKernelHashes=[NSMutableDictionary dictionary];
    for (NSString *comparisonPath in compKernels) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *digest=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        if ([digest length]==0U) return PCBLEXHashFailureRefusal(@"KEXT_UNSATISFIED_HASH_FAILED",PC_DISP_MODEL_OBLIGATION,failure,comparisonPath,@"A comparison kernel could not be hashed before analysis.");
        [comparisonKernelHashes setObject:digest forKey:comparisonPath];
    }
    {   /* G5C16 rule NM */
        NSDictionary *notPPC=PCBLEXRequirePowerPCSlice(exe,@"kext executable");
        if (notPPC==nil) notPPC=PCBLEXRequirePowerPCSlice(kernel,@"kernel");
        if (notPPC!=nil) return notPPC;
    }

    NSMutableString *report=[NSMutableString stringWithFormat:@"Pantheon Code — Independent PPC Kext Unsatisfied-Symbol Classification\nCreated: %@\nKext: %@\nExecutable: %@\nExact kernel: %@\nRepositories: %@\nComparison kernels: %@\nComparison repositories: %@\nBoundary: READ_ONLY_CLASSIFICATION_NO_CANDIDATE_NO_TARGET_WRITE\n",[NSDate date],bundlePath,exe,kernel,repos,compKernels,compRepos];
    [report appendString:@"METHOD=INDEPENDENT_PPC_PROVIDER_SCAN; Leopard-host kextlibs is not used to enumerate the Snow Leopard unresolved set. Consumer PPC imports are matched against explicit-repository kextfind provider evidence; candidate executables are resolved by kextfind under an explicit PPC architecture predicate before exact PPC nm export validation. Kernel-resource/KPI metadata and exact/comparison kernel exports remain separate evidence. This is provider-closure evidence, not full-loader proof.\n"];
    if(observedMissingCount!=nil) [report appendFormat:@"CORROBORATING_LIVE_COUNT=%@\nCORROBORATING_EVIDENCE_ID=%@\n",observedMissingCount,corroboratingEvidenceID];

    NSDictionary *nmU=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",exe,nil] operation:@"kext_unsatisfied_nm_consumer" subject:[exe lastPathComponent] timeout:120.0];
    [self appendTaskResult:nmU title:@"CONSUMER PPC UNDEFINED SYMBOL INVENTORY" toReport:report];
    if(!PCBLEXTaskSucceeded(nmU)) return PCBLEXNMFailureRefusal(@"KEXT_UNSATISFIED_CONSUMER_NM_FAILED", nmU, exe, @"Could not inventory the exact PPC consumer undefined symbols.");
    NSArray *consumerUndefined=PCBLEXSymbolInventoryFromTask(nmU);
    if(consumerUndefined==nil) return PCBLEXNMFailureRefusal(@"KEXT_UNSATISFIED_CONSUMER_NM_FAILED", nmU, exe, @"Could not inventory the exact PPC consumer undefined symbols.");
    /* R2: nm measured the consumer successfully; an empty undefined-symbol set is an observation of the specimen, not invalid input.
     * The classification proceeds (zero symbols, zero unsatisfied) and the result carries an advisory note instead of a refusal. */
    NSString *consumerUndefinedNote=([consumerUndefined count]==0U
        ? @"NO_PPC_UNDEFINED_SYMBOLS_RECOVERED: nm measured the consumer and recovered no PPC undefined symbols; the classification below is over an empty set."
        : @"");
    if([consumerUndefinedNote length]>0U) [report appendFormat:@"ADVISORY_NOTE=%@\n",consumerUndefinedNote];

    NSDictionary *nmKG=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",kernel,nil] operation:@"kext_unsatisfied_nm_kernel_globals" subject:[kernel lastPathComponent] timeout:120.0];
    NSDictionary *nmKU=(PCBLEXSystemKPIProvider(kernel) ? nmKG : [self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",kernel,nil] operation:@"kext_unsatisfied_nm_kernel_undefined" subject:[kernel lastPathComponent] timeout:120.0]);
    [self appendTaskResult:nmKG title:@"EXACT KERNEL PPC GLOBAL SYMBOLS" toReport:report];
    if(!PCBLEXTaskSucceeded(nmKG) || !PCBLEXTaskSucceeded(nmKU)) return PCBLEXNMFailureRefusal(@"KEXT_UNSATISFIED_KERNEL_NM_FAILED", PCBLEXFailedTaskOf(nmKG,nmKU), kernel, @"Could not inventory exact PPC kernel symbols.");
    NSArray *kernelGlobals=PCBLEXSymbolInventoryFromTask(nmKG);
    NSArray *kernelUndefined=PCBLEXSymbolInventoryFromTask(nmKU);
    if(kernelGlobals==nil||kernelUndefined==nil) return PCBLEXNMFailureRefusal(@"KEXT_UNSATISFIED_KERNEL_NM_FAILED", PCBLEXFailedTaskOf(nmKG,nmKU), kernel, @"Could not inventory exact PPC kernel symbols.");
    NSArray *kernelExports=PCBLEXProviderExports(kernel,kernelGlobals,kernelUndefined);
    PCBLEXNoteKPIBasis(report,kernel);

    NSMutableDictionary *comparisonKernelExports=[NSMutableDictionary dictionary];
    unsigned int comparisonKernelInventoryFailures=0U;
    e=[compKernels objectEnumerator]; NSString *cp=nil;
    while((cp=[e nextObject])!=nil){
        NSDictionary *cg=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",cp,nil] operation:@"kext_unsatisfied_comparison_kernel" subject:[cp lastPathComponent] timeout:120.0];
        NSDictionary *cu=(PCBLEXSystemKPIProvider(cp) ? cg : [self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",cp,nil] operation:@"kext_unsatisfied_comparison_kernel_undefined" subject:[cp lastPathComponent] timeout:120.0]);
        NSArray *cgAll=PCBLEXSymbolInventoryFromTask(cg);
        NSArray *cuAll=PCBLEXSymbolInventoryFromTask(cu);
        if(cgAll==nil||cuAll==nil){ comparisonKernelInventoryFailures++; [comparisonKernelExports setObject:[NSArray array] forKey:cp]; continue; }
        PCBLEXNoteKPIBasis(report,cp); [comparisonKernelExports setObject:PCBLEXProviderExports(cp,cgAll,cuAll) forKey:cp];
    }

    NSDictionary *libsRaw=[bundleInfo objectForKey:@"OSBundleLibraries"];
    NSDictionary *libs=([libsRaw isKindOfClass:[NSDictionary class]]?libsRaw:[NSDictionary dictionary]);
    NSArray *declaredDependencyIDs=PCBLEXSortedUniqueStrings([libs allKeys]);
    BOOL privateDeclared=([libs objectForKey:@"com.apple.kpi.private"]!=nil);

    NSMutableDictionary *providerExportCache=[NSMutableDictionary dictionary];
    NSMutableDictionary *providerScanState=[NSMutableDictionary dictionary];
    NSMutableDictionary *providerSourceHashCache=[NSMutableDictionary dictionary];
    NSMutableArray *records=[NSMutableArray array];
    NSMutableDictionary *recordsBySymbol=[NSMutableDictionary dictionary];
    NSMutableArray *comparisonNeededSymbols=[NSMutableArray array];
    NSMutableArray *comparisonMetadataRecords=[NSMutableArray array];
    NSMutableArray *conservativeUnsatisfied=[NSMutableArray array];
    NSMutableArray *ppcValidatedUnsatisfied=[NSMutableArray array];
    NSMutableArray *privateAttributed=[NSMutableArray array];
    unsigned int providerValidationFailures=0U,providerQueries=0U,ppcConfirmedProviderSymbolCount=0U,kernelResourceProviderSymbolCount=0U,unvalidatedProviderSymbolCount=0U;
    NSMutableDictionary *exactBatchState=[NSMutableDictionary dictionary];
    NSDictionary *exactProviderMap=[NSDictionary dictionary];

    e=[consumerUndefined objectEnumerator]; NSString *sym=nil;
    while((sym=[e nextObject])!=nil){
        providerQueries++;
        NSUInteger symbolIndex=(NSUInteger)(providerQueries-1U);
        if ((symbolIndex % 32U)==0U) {
            NSUInteger remaining=[consumerUndefined count]-symbolIndex;
            NSUInteger width=(remaining<32U?remaining:32U);
            NSArray *chunk=[consumerUndefined subarrayWithRange:NSMakeRange(symbolIndex,width)];
            exactProviderMap=[self providerProvenancesForSymbols:chunk repositoryPaths:repos
                kextfindPath:kextfind providerProbeReady:YES operation:@"kext_symbol_provider_provenance"
                reportTitlePrefix:nil report:nil batchQualificationState:exactBatchState];
        }
        if ((providerQueries % 32U)==0U) [self reportExternalTaskProgressForOperation:@"kext_unsatisfied_provider_scan" subject:[NSString stringWithFormat:@"%u/%u symbols",providerQueries,(unsigned int)[consumerUndefined count]] elapsed:0.0 phase:@"provider_scan"];

        NSDictionary *exactProv=[exactProviderMap objectForKey:sym];
        if (exactProv==nil) exactProv=[self providerProvenanceForSymbol:sym repositoryPaths:repos kextfindPath:kextfind providerProbeReady:YES report:nil];
        if (![[exactProv objectForKey:@"provider_query_ok"] boolValue])
            return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_PROVIDER_QUERY_FAILED",PC_DISP_SCIENTIFIC,@"The exact provider query did not complete; no symbol classification was published.",nil);
        if (![[exactProv objectForKey:@"provider_metadata_complete"] boolValue]) {
            PCBLEXHashFailure failure=(PCBLEXHashFailure)[[exactProv objectForKey:@"provider_metadata_failure"] intValue];
            NSString *path=[exactProv objectForKey:@"provider_metadata_failure_path"];
            if (pc_bfr_failure_is_host(failure)) return PCBLEXProviderSourceHashUnavailable(failure,path);
            return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"A provider identifier could not be established; no provider classification was published.",path?[NSDictionary dictionaryWithObject:path forKey:@"path"]:nil);
        }
        NSArray *paths=[[exactProv objectForKey:@"provider_paths"] isKindOfClass:[NSArray class]]?[exactProv objectForKey:@"provider_paths"]:[NSArray array];
        NSArray *bids=[[exactProv objectForKey:@"bundle_identifiers"] isKindOfClass:[NSArray class]]?[exactProv objectForKey:@"bundle_identifiers"]:[NSArray array];
        BOOL kexport=[kernelExports containsObject:sym];
        BOOL privateCandidate=[bids containsObject:@"com.apple.kpi.private"];

        NSMutableArray *ppcProviders=[NSMutableArray array];
        NSMutableArray *kernelResourceProviders=[NSMutableArray array];
        NSMutableArray *unvalidatedProviders=[NSMutableArray array];
        NSMutableArray *observedBundleIDs=[NSMutableArray array];
        NSMutableDictionary *sourceHashes=[NSMutableDictionary dictionary];
        NSEnumerator *pe=[paths objectEnumerator]; NSString *providerPath=nil;
        while((providerPath=[pe nextObject])!=nil){
            NSString *providerMetadataPath=[[exactProv objectForKey:@"provider_info_paths_by_path"] objectForKey:providerPath];
            PCBLEXHashFailure metadataFailure=PCBLEXHashFailureNone;
            NSDictionary *pi=PCBLEXReadBoundDictionaryPropertyListFailure(providerMetadataPath,&metadataFailure);
            if (pi==nil) {
                if (pc_bfr_failure_is_host(metadataFailure)) return PCBLEXProviderSourceHashUnavailable(metadataFailure,providerMetadataPath);
                return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"A provider's metadata could not be read; no provider classification was published.",[NSDictionary dictionaryWithObject:providerMetadataPath forKey:@"path"]);
            }
            NSString *bid=[[pi objectForKey:@"CFBundleIdentifier"] isKindOfClass:[NSString class]]?[pi objectForKey:@"CFBundleIdentifier"]:@"";
            if ([bid length]>0U && ![observedBundleIDs containsObject:bid]) [observedBundleIDs addObject:bid];
            NSDictionary *priorHashes=[providerSourceHashCache objectForKey:providerPath];
            if (priorHashes!=nil) {
                PCBLEXHashFailure failure=PCBLEXHashFailureNone;
                NSString *after=[self sha256ForRegularFileAtPath:[priorHashes objectForKey:@"info_path"] failure:&failure];
                NSDictionary *sourceRefusal=PCBLEXSourceRecheckRefusal([priorHashes objectForKey:@"info_sha256"],after,failure,[priorHashes objectForKey:@"info_path"],@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"Cached provider metadata changed during analysis; derived evidence was discarded.");
                if (sourceRefusal!=nil) return sourceRefusal;
            }
            BOOL kernelResource=([bid hasPrefix:@"com.apple.kpi."]||[bid hasPrefix:@"com.apple.kernel."]||[[pi objectForKey:@"OSKernelResource"] boolValue]);
            if(kernelResource){
                PCBLEXHashFailure failure=PCBLEXHashFailureNone;
                NSString *before=[self sha256ForRegularFileAtPath:providerMetadataPath failure:&failure];
                if ([before length]!=64U) return PCBLEXProviderSourceHashUnavailable(failure,providerMetadataPath);
                PCBLEXHashFailure readFailure=PCBLEXHashFailureNone;
                NSDictionary *boundInfo=PCBLEXReadBoundDictionaryPropertyListFailure(providerMetadataPath,&readFailure);
                if (boundInfo==nil) {
                    if (pc_bfr_failure_is_host(readFailure)) return PCBLEXProviderSourceHashUnavailable(readFailure,providerMetadataPath);
                    return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"A kernel-resource provider's metadata could not be read; no classification was published.",[NSDictionary dictionaryWithObject:providerMetadataPath forKey:@"path"]);
                }
                failure=PCBLEXHashFailureNone;
                NSString *after=[self sha256ForRegularFileAtPath:providerMetadataPath failure:&failure];
                NSDictionary *sourceRefusal=PCBLEXSourceRecheckRefusal(before,after,failure,providerMetadataPath,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"Kernel-resource provider metadata changed during analysis; derived evidence was discarded.");
                if (sourceRefusal!=nil) return sourceRefusal;
                if (![pi isEqual:boundInfo]) return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_SOURCE_CHANGED",PC_DISP_SCIENTIFIC,@"Kernel-resource provider metadata changed during analysis; derived evidence was discarded.",nil);
                [sourceHashes setObject:[NSDictionary dictionaryWithObjectsAndKeys:providerMetadataPath,@"info_path",before,@"info_sha256",nil] forKey:providerPath];
                if(![kernelResourceProviders containsObject:providerPath])[kernelResourceProviders addObject:providerPath];
                continue;
            }

            NSArray *cached=[providerExportCache objectForKey:providerPath];
            NSString *scanState=[providerScanState objectForKey:providerPath];
            BOOL scannedNow=NO;
            if(cached==nil && scanState==nil){
                NSDictionary *pa=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObjects:providerPath,@"-arch",@"ppc",@"-print-executable",nil] operation:@"kext_unsatisfied_provider_ppc_executable" subject:[providerPath lastPathComponent] timeout:60.0];
                id pax=[pa objectForKey:@"exit_status"];
                NSString *paText=PCBLEXTaskStdoutText(pa);
                int paExit=-1;
                if (paText!=nil) PCBLEXTaskExitStatus(pax, &paExit);
                NSMutableArray *reportedExecutables=[NSMutableArray array];
                NSArray *paLines=[(paText!=nil?paText:@"") componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
                NSEnumerator *pae=[paLines objectEnumerator]; NSString *pal=nil;
                while((pal=[pae nextObject])!=nil){
                    NSString *pt=[pal stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if([pt hasPrefix:@"/"] && ![reportedExecutables containsObject:pt]) [reportedExecutables addObject:pt];
                }
                if(paExit!=0){
                    [providerScanState setObject:@"PPC_EXECUTABLE_QUERY_FAILED" forKey:providerPath];
                    providerValidationFailures++;
                    cached=[NSArray array];
                    [providerExportCache setObject:cached forKey:providerPath];
                } else if([reportedExecutables count]==0U){
                    [providerScanState setObject:@"NO_PPC_EXECUTABLE_REPORTED" forKey:providerPath];
                    cached=[NSArray array];
                    [providerExportCache setObject:cached forKey:providerPath];
                } else {
                    NSString *pexeErr=nil, *pexeCanonical=nil;
                    NSString *providerInfoPath=providerMetadataPath;
                    PCBLEXHashFailure infoFailure=PCBLEXHashFailureNone;
                    NSString *infoBefore=[self sha256ForRegularFileAtPath:providerInfoPath failure:&infoFailure];
                    if ([infoBefore length]!=64U) return PCBLEXProviderSourceHashUnavailable(infoFailure,providerInfoPath);
                    NSString *providerBundle=nil, *resolvedProviderInfoPath=nil; NSDictionary *providerInfo=nil; PCBLEXHashFailure providerReadFailure=PCBLEXHashFailureNone;
                    NSString *declaredExe=[self resolvedMachOPathAtAbsolutePath:providerPath bundlePath:&providerBundle bundleInfo:&providerInfo bundleInfoPath:&resolvedProviderInfoPath readFailure:&providerReadFailure error:&pexeErr];
                    if (providerInfo==nil && providerReadFailure!=PCBLEXHashFailureNone) return PCBLEXProviderSourceHashUnavailable(providerReadFailure,providerInfoPath);
                    if (providerInfo!=nil && (![[resolvedProviderInfoPath stringByResolvingSymlinksInPath] isEqualToString:[providerInfoPath stringByResolvingSymlinksInPath]] || ![providerInfo isEqual:pi])) return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_SOURCE_CHANGED",PC_DISP_SCIENTIFIC,@"A provider's metadata changed during analysis; derived evidence was discarded.",nil);
                    for (NSString *reported in reportedExecutables) {
                        BOOL isDirectory=NO;
                        NSString *candidate=[self canonicalReadableAbsolutePath:reported isDirectory:&isDirectory error:&pexeErr];
                        if (!isDirectory && [candidate isEqual:declaredExe]) { pexeCanonical=candidate; break; }
                    }
                    if(pexeCanonical==nil || providerBundle==nil){
                        [providerScanState setObject:@"PPC_EXECUTABLE_BINDING_UNAVAILABLE" forKey:providerPath];
                        providerValidationFailures++;
                        cached=[NSArray array];
                        [providerExportCache setObject:cached forKey:providerPath];
                    } else {
                        PCBLEXHashFailure executableFailure=PCBLEXHashFailureNone;
                        NSString *executableBefore=[self sha256ForRegularFileAtPath:pexeCanonical failure:&executableFailure];
                        if ([executableBefore length]!=64U) return PCBLEXProviderSourceHashUnavailable(executableFailure,pexeCanonical);
                        NSDictionary *pg=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",pexeCanonical,nil] operation:@"kext_unsatisfied_provider_ppc_globals" subject:[providerPath lastPathComponent] timeout:90.0];
                        NSDictionary *pu=(PCBLEXSystemKPIProvider(pexeCanonical) ? pg : [self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",pexeCanonical,nil] operation:@"kext_unsatisfied_provider_ppc_undefined" subject:[providerPath lastPathComponent] timeout:90.0]);
                        executableFailure=PCBLEXHashFailureNone;
                        NSString *executableAfter=[self sha256ForRegularFileAtPath:pexeCanonical failure:&executableFailure];
                        NSDictionary *sourceRefusal=PCBLEXSourceRecheckRefusal(executableBefore,executableAfter,executableFailure,pexeCanonical,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A provider executable changed during analysis; derived evidence was discarded.");
                        if (sourceRefusal!=nil) return sourceRefusal;
                        infoFailure=PCBLEXHashFailureNone;
                        NSString *infoAfter=[self sha256ForRegularFileAtPath:providerInfoPath failure:&infoFailure];
                        sourceRefusal=PCBLEXSourceRecheckRefusal(infoBefore,infoAfter,infoFailure,providerInfoPath,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A provider's metadata changed during analysis; derived evidence was discarded.");
                        if (sourceRefusal!=nil) return sourceRefusal;
                        id gx=[pg objectForKey:@"exit_status"];
                        id ux=[pu objectForKey:@"exit_status"];
                        int gexit=-1, uexit=-1;
                        PCBLEXTaskExitStatus(gx, &gexit);
                        PCBLEXTaskExitStatus(ux, &uexit);
                        if(gexit!=0 || uexit!=0){
                            [providerScanState setObject:@"PPC_EXPORT_SCAN_FAILED" forKey:providerPath];
                            providerValidationFailures++;
                            cached=[NSArray array];
                        } else {
                            NSArray *ga=PCBLEXSymbolInventoryFromTask(pg);
                            NSArray *ua=PCBLEXSymbolInventoryFromTask(pu);
                            if(ga==nil || ua==nil){   /* W3G2-003: an unreadable inventory is a failed scan, never an empty export set */
                                [providerScanState setObject:@"PPC_EXPORT_SCAN_FAILED" forKey:providerPath];
                                providerValidationFailures++;
                                cached=[NSArray array];
                            } else {
                                PCBLEXNoteKPIBasis(report,pexeCanonical); cached=PCBLEXProviderExports(pexeCanonical,ga,ua);
                                [providerScanState setObject:@"PPC_EXPORT_SCAN_OK" forKey:providerPath];
                                [providerSourceHashCache setObject:[NSDictionary dictionaryWithObjectsAndKeys:providerInfoPath,@"info_path",infoBefore,@"info_sha256",pexeCanonical,@"executable_path",executableBefore,@"executable_sha256",nil] forKey:providerPath];
                                scannedNow=YES;
                            }
                        }
                        [providerExportCache setObject:cached forKey:providerPath];
                    }
                }
            }
            NSDictionary *boundHashes=[providerSourceHashCache objectForKey:providerPath];
            if (boundHashes!=nil) {
                if (!scannedNow) {
                    NSString *sourcePath=[boundHashes objectForKey:@"executable_path"];
                    NSString *before=[boundHashes objectForKey:@"executable_sha256"];
                    PCBLEXHashFailure failure=PCBLEXHashFailureNone;
                    NSString *after=[self sha256ForRegularFileAtPath:sourcePath failure:&failure];
                    NSDictionary *sourceRefusal=PCBLEXSourceRecheckRefusal(before,after,failure,sourcePath,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A cached provider source changed during analysis; derived evidence was discarded.");
                    if (sourceRefusal!=nil) return sourceRefusal;
                }
                [sourceHashes setObject:boundHashes forKey:providerPath];
            }
            if([cached containsObject:sym]) { if(![ppcProviders containsObject:providerPath])[ppcProviders addObject:providerPath]; }
            else if(![unvalidatedProviders containsObject:providerPath]) [unvalidatedProviders addObject:providerPath];
        }

        if (![PCBLEXSortedUniqueStrings(observedBundleIDs) isEqual:bids])
            return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_SOURCE_CHANGED",PC_DISP_SCIENTIFIC,@"Provider identifiers changed during analysis; derived evidence was discarded.",nil);

        if([ppcProviders count]>0U) ppcConfirmedProviderSymbolCount++;
        if([kernelResourceProviders count]>0U) kernelResourceProviderSymbolCount++;
        if([unvalidatedProviders count]>0U) unvalidatedProviderSymbolCount++;

        BOOL anyRepositoryCandidate=([paths count]>0U);
        BOOL ppcValidatedResolution=(kexport || [ppcProviders count]>0U);
        BOOL conservativeResolution=(kexport || anyRepositoryCandidate);
        if(!conservativeResolution) [conservativeUnsatisfied addObject:sym];
        if(!ppcValidatedResolution) [ppcValidatedUnsatisfied addObject:sym];

        NSMutableArray *comparisonKernelHits=[NSMutableArray array];
        NSEnumerator *cke=[compKernels objectEnumerator]; NSString *ck=nil;
        while((ck=[cke nextObject])!=nil){ NSArray *ex=[comparisonKernelExports objectForKey:ck]; if([ex containsObject:sym])[comparisonKernelHits addObject:ck]; }
        NSDictionary *compProv=[NSDictionary dictionaryWithObjectsAndKeys:sym,@"symbol",@"UNKNOWN",@"provenance_class",[NSArray array],@"provider_paths",[NSArray array],@"bundle_identifiers",nil];
        if (!ppcValidatedResolution && [compRepos count]>0U)
            [comparisonNeededSymbols addObject:sym];

        NSMutableArray *confirmedBids=[NSMutableArray array];
        NSDictionary *providerIDs=[exactProv objectForKey:@"provider_bundle_identifiers_by_path"];
        for (NSString *confirmedPath in ppcProviders) {
            NSString *confirmedID=[providerIDs objectForKey:confirmedPath];
            if (confirmedID!=nil && ![confirmedBids containsObject:confirmedID]) [confirmedBids addObject:confirmedID];
        }
        BOOL privateAttr=[confirmedBids containsObject:@"com.apple.kpi.private"];
        if (privateAttr && ![privateAttributed containsObject:sym]) [privateAttributed addObject:sym];
        NSArray *declaredConfirmedBids=PCBLEXStringSetIntersection(confirmedBids,declaredDependencyIDs);
        NSArray *declaredBids=PCBLEXStringSetIntersection(bids,declaredDependencyIDs);
        NSArray *undeclaredBids=PCBLEXStringSetDifference(bids,declaredDependencyIDs);
        NSString *classification=nil;
        if(kexport) classification=@"EXACT_KERNEL_RAW_EXPORT_PRESENT";
        else if(privateAttr) classification=@"PRIVATE_KPI_PROVIDER_ATTRIBUTED";
        else if([declaredConfirmedBids count]>0U) classification=@"DECLARED_DEPENDENCY_PPC_PROVIDER_CONFIRMED";
        else if([ppcProviders count]>0U) classification=@"UNDECLARED_REPOSITORY_PPC_PROVIDER_CONFIRMED";
        else if(privateCandidate) classification=@"PRIVATE_KPI_PROVIDER_CANDIDATE_ANY_ARCHITECTURE";
        else if([kernelResourceProviders count]>0U) classification=@"KERNEL_RESOURCE_PROVIDER_CANDIDATE";
        else if([paths count]>0U) classification=@"REPOSITORY_PROVIDER_CANDIDATE_PPC_UNCONFIRMED";
        else if([comparisonKernelHits count]>0U || ([[compProv objectForKey:@"provider_paths"] isKindOfClass:[NSArray class]] && [[compProv objectForKey:@"provider_paths"] count]>0U)) classification=@"PRESENT_ONLY_IN_COMPARISON_ENVIRONMENT";
        else classification=@"NO_PROVIDER_FOUND_IN_EXACT_ENVIRONMENT";

        NSMutableDictionary *r=[NSMutableDictionary dictionaryWithDictionary:exactProv];
        if (privateCandidate && !privateAttr && [[r objectForKey:@"provenance_class"] isEqualToString:@"PRIVATE_KPI"]) [r setObject:@"PRIVATE_KPI_PROVIDER_CANDIDATE_ANY_ARCHITECTURE" forKey:@"provenance_class"];
        [r setObject:sourceHashes forKey:@"validated_provider_source_hashes"];
        [r setObject:classification forKey:@"provider_classification"];
        [r setObject:[NSNumber numberWithBool:kexport] forKey:@"exact_kernel_exports_symbol"];
        [r setObject:ppcProviders forKey:@"ppc_confirmed_provider_paths"];
        [r setObject:kernelResourceProviders forKey:@"kernel_resource_provider_paths"];
        [r setObject:unvalidatedProviders forKey:@"ppc_unconfirmed_provider_paths"];
        [r setObject:declaredBids forKey:@"declared_dependency_provider_candidates"];
        [r setObject:undeclaredBids forKey:@"undeclared_repository_provider_candidates"];
        [r setObject:comparisonKernelHits forKey:@"comparison_kernel_hits"];
        [r setObject:compProv forKey:@"comparison_repository_provenance"];
        [r setObject:(privateAttr?@"YES":(privateCandidate?@"CANDIDATE_ANY_ARCHITECTURE":@"NO_MECHANICAL_ATTRIBUTION")) forKey:@"private_kpi_attribution"];
        [r setObject:[NSNumber numberWithBool:(!conservativeResolution)] forKey:@"conservative_unsatisfied"];
        [r setObject:[NSNumber numberWithBool:(!ppcValidatedResolution)] forKey:@"ppc_validated_unsatisfied"];
        [records addObject:r];
        [recordsBySymbol setObject:r forKey:sym];
    }

    /* KEXT_COMPARISON_PROVIDER_BATCH:
     * The single-symbol path launches one kextfind process per unresolved symbol
     * for comparison repositories.  Preserve the exact predicate and
     * classification contract, but evaluate the unresolved set through the
     * already-qualified batched provider primitive. */
    if ([comparisonNeededSymbols count]>0U && [compRepos count]>0U) {
        NSMutableDictionary *comparisonBatchState=[NSMutableDictionary dictionary];
        NSDictionary *comparisonProviderMap=[self providerProvenancesForSymbols:comparisonNeededSymbols
            repositoryPaths:compRepos kextfindPath:kextfind providerProbeReady:YES
            operation:@"kext_unsatisfied_comparison_provider_provenance"
            reportTitlePrefix:nil report:nil batchQualificationState:comparisonBatchState];
        NSEnumerator *comparisonEnumerator=[comparisonNeededSymbols objectEnumerator];
        NSString *comparisonSymbol=nil;
        while ((comparisonSymbol=[comparisonEnumerator nextObject])!=nil) {
            NSMutableDictionary *record=[recordsBySymbol objectForKey:comparisonSymbol];
            NSDictionary *comparisonProvenance=[comparisonProviderMap objectForKey:comparisonSymbol];
            if (comparisonProvenance==nil)
                comparisonProvenance=[self providerProvenanceForSymbol:comparisonSymbol
                    repositoryPaths:compRepos kextfindPath:kextfind providerProbeReady:YES report:nil];
            if (record==nil) return PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED",@"KEXT_UNSATISFIED_RECORD_PRESENT",PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"),@"A symbol classification record is unavailable.");
            if (comparisonProvenance==nil || ![[comparisonProvenance objectForKey:@"provider_query_ok"] boolValue])
                return PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_PROVIDER_QUERY_FAILED",PC_DISP_SCIENTIFIC,@"A comparison provider query did not complete; no symbol classification was published.",nil);
            NSDictionary *bindingRefusal=nil;
            NSDictionary *metadataBindings=[self providerMetadataBindingsForProvenance:comparisonProvenance changedCode:@"KEXT_UNSATISFIED_SOURCE_CHANGED" refusal:&bindingRefusal];
            if (metadataBindings==nil) return bindingRefusal;
            NSMutableDictionary *boundComparison=[NSMutableDictionary dictionaryWithDictionary:comparisonProvenance];
            [boundComparison setObject:metadataBindings forKey:@"provider_metadata_bindings"];
            [comparisonMetadataRecords addObject:boundComparison];
            [record setObject:boundComparison forKey:@"comparison_repository_provenance"];
            NSArray *comparisonPaths=([[comparisonProvenance objectForKey:@"provider_paths"] isKindOfClass:[NSArray class]]
                ? [comparisonProvenance objectForKey:@"provider_paths"] : [NSArray array]);
            if ([comparisonPaths count]>0U &&
                [[record objectForKey:@"provider_classification"] isEqualToString:@"NO_PROVIDER_FOUND_IN_EXACT_ENVIRONMENT"])
                [record setObject:@"PRESENT_ONLY_IN_COMPARISON_ENVIRONMENT" forKey:@"provider_classification"];
        }
    }

    conservativeUnsatisfied=[NSMutableArray arrayWithArray:PCBLEXSortedUniqueStrings(conservativeUnsatisfied)];
    ppcValidatedUnsatisfied=[NSMutableArray arrayWithArray:PCBLEXSortedUniqueStrings(ppcValidatedUnsatisfied)];
    privateAttributed=[NSMutableArray arrayWithArray:PCBLEXSortedUniqueStrings(privateAttributed)];
    BOOL providerSetsAgree=([conservativeUnsatisfied isEqualToArray:ppcValidatedUnsatisfied]);
    BOOL scanComplete=(providerValidationFailures==0U);
    BOOL countCorroborated=NO;
    NSString *status=nil;
    if(!scanComplete) status=@"PROVIDER_SCAN_DERIVED_WITH_PPC_VALIDATION_FAILURES";
    else if(!providerSetsAgree) status=@"PROVIDER_SCAN_DERIVED_WITH_ARCHITECTURE_UNCERTAINTY";
    else status=@"PROVIDER_SCAN_SET_DERIVED_AWAITING_INDEPENDENT_COUNT_CORROBORATION";

    NSString *privateAssessment=nil;
    if([privateAttributed count]>0U) privateAssessment=@"PRIVATE_KPI_PROVIDER_ATTRIBUTED_TO_CONSUMER_IMPORTS";
    else if(privateDeclared) privateAssessment=@"PRIVATE_KPI_DECLARED_BUT_NO_PROVIDER_ATTRIBUTION_OBSERVED";
    else privateAssessment=@"PRIVATE_KPI_NOT_DECLARED_AND_NOT_ATTRIBUTED";

    [report appendFormat:@"\nSTRUCTURED SUMMARY\nANALYSIS_STATUS=%@\nCONSUMER_UNDEFINED_COUNT=%u\nCONSERVATIVE_UNSATISFIED_COUNT=%u\nPPC_VALIDATED_UNSATISFIED_COUNT=%u\nPROVIDER_SCAN_SETS_AGREE=%@\nPPC_PROVIDER_VALIDATION_FAILURES=%u\nCALLER_REPORTED_MISSING_COUNT=%@\nCOUNT_AUTHORITY=CALLER_REPORTED_UNVERIFIED\nCOUNT_CORROBORATED=%@\nCONSERVATIVE_UNSATISFIED_SYMBOLS=%@\nPPC_VALIDATED_UNSATISFIED_SYMBOLS=%@\nPRIVATE_KPI_DECLARED=%@\nPRIVATE_KPI_ASSESSMENT=%@\nPRIVATE_ATTRIBUTED_SYMBOLS=%@\nPPC_CONFIRMED_PROVIDER_SYMBOL_COUNT=%u\nKERNEL_RESOURCE_PROVIDER_SYMBOL_COUNT=%u\nPPC_UNCONFIRMED_PROVIDER_SYMBOL_COUNT=%u\nPPC_UNSATISFIED_QUALIFICATION=Symbols without a validated provider are candidates; an unconfirmed provider or failed validation does not prove absence.\n",status,(unsigned int)[consumerUndefined count],(unsigned int)[conservativeUnsatisfied count],(unsigned int)[ppcValidatedUnsatisfied count],(providerSetsAgree?@"YES":@"NO"),providerValidationFailures,(observedMissingCount!=nil?(id)observedMissingCount:(id)@"UNKNOWN"),(countCorroborated?@"YES":@"NO"),conservativeUnsatisfied,ppcValidatedUnsatisfied,(privateDeclared?@"YES":@"NO"),privateAssessment,privateAttributed,ppcConfirmedProviderSymbolCount,kernelResourceProviderSymbolCount,unvalidatedProviderSymbolCount];

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error]; if(root==nil)return PCBLEXHostFault(@"KEXT_UNSATISFIED_DESTINATION_INVALID", @"KEXT_UNSATISFIED_DESTINATION_VALID", PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"), error);
    NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"KextUnsatisfiedSymbolClassifications",YES);
    if(analysisRoot==nil)return PCBLEXHostFault(@"KEXT_UNSATISFIED_DESTINATION_CREATE_FAILED", @"KEXT_UNSATISFIED_DESTINATION_CREATABLE", PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"), @"Could not create analysis directory.");
    NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"CLASSIFY");
    if(container==nil)return PCBLEXOutputMintFault(@"KEXT_UNSATISFIED_DESTINATION_CREATE_FAILED", @"KEXT_UNSATISFIED_DESTINATION_CREATABLE", PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"), @"Could not create an owned analysis container.");
    NSString *reportPath=[container stringByAppendingPathComponent:@"kext-unsatisfied-symbol-classification.txt"],*provPath=[container stringByAppendingPathComponent:@"provenance.plist"];
    if(!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_UNSATISFIED_REPORT_WRITE_FAILED", @"KEXT_UNSATISFIED_REPORT_DURABLE", PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"), @"Could not retain report."), container, dirsBefore);}
    /* Every published provider witness must still describe the bytes observed at scan time,
     * including providers not revisited while later symbols were processed. */
    for (NSDictionary *record in records) {
        NSDictionary *bindings=[record objectForKey:@"validated_provider_source_hashes"];
        for (NSString *provider in bindings) {
            NSDictionary *binding=[bindings objectForKey:provider];
            for (NSArray *keys in [NSArray arrayWithObjects:[NSArray arrayWithObjects:@"info_path",@"info_sha256",nil],[NSArray arrayWithObjects:@"executable_path",@"executable_sha256",nil],nil]) {
                NSString *path=[binding objectForKey:[keys objectAtIndex:0]];
                NSString *before=[binding objectForKey:[keys objectAtIndex:1]];
                if (path==nil && before==nil) continue;
                PCBLEXHashFailure failure=PCBLEXHashFailureNone;
                NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
                NSDictionary *refusal=PCBLEXSourceRecheckRefusal(before,after,failure,path,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A provider source changed during analysis; derived evidence was discarded.");
                if (refusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore); }
            }
        }
    }
    NSDictionary *comparisonProviderRefusal=[self recheckProviderMetadataForRecords:comparisonMetadataRecords changedCode:@"KEXT_UNSATISFIED_SOURCE_CHANGED"];
    if (comparisonProviderRefusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(comparisonProviderRefusal,container,dirsBefore); }
    NSArray *sourcePaths=[NSArray arrayWithObjects:exe,kernel,plistPath,nil], *sourceHashes=[NSArray arrayWithObjects:exeHash,kernelHash,plistHash,nil];
    for (NSUInteger sourceIndex=0U; sourceIndex<[sourcePaths count]; sourceIndex++) {
        NSString *path=[sourcePaths objectAtIndex:sourceIndex]; PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([sourceHashes objectAtIndex:sourceIndex],after,failure,path,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A source changed during analysis; derived evidence was discarded.");
        if (refusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore); }
    }
    for (NSString *comparisonPath in compKernels) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([comparisonKernelHashes objectForKey:comparisonPath],after,failure,comparisonPath,@"KEXT_UNSATISFIED_SOURCE_CHANGED",@"A comparison kernel changed during analysis; derived evidence was discarded.");
        if (refusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore); }
    }
    /* Re-observe the same provider predicates before publishing.  Binding only
     * the files returned by the first query misses a provider added afterward.
     * This is a point-in-time comparison, not an atomic repository snapshot. */
    if ([consumerUndefined count]>0U) {
        NSDictionary *again=[self providerProvenancesForSymbols:consumerUndefined repositoryPaths:repos
            kextfindPath:kextfind providerProbeReady:YES operation:@"kext_symbol_provider_provenance"
            reportTitlePrefix:nil report:nil batchQualificationState:[NSMutableDictionary dictionary]];
        if ([self externalEvidenceCancellationRequested]) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED",PC_DISP_SCIENTIFIC,@"The provider recheck was cancelled by the user.",nil),container,dirsBefore);
        }
        for (NSString *symbol in consumerUndefined) {
            NSDictionary *before=[recordsBySymbol objectForKey:symbol], *after=[again objectForKey:symbol];
            if (pc_bfr_failure_is_host((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue]))
                { NSDictionary *recheckRefusal=PCBLEXProviderSourceHashUnavailable((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue],[after objectForKey:@"provider_metadata_failure_path"]); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if (![[after objectForKey:@"provider_query_ok"] boolValue] || ![[after objectForKey:@"provider_metadata_complete"] boolValue])
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The provider query could not be rechecked; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if ([[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]] &&
                (![[before objectForKey:@"provider_bundle_identifiers_by_path"] isEqual:[after objectForKey:@"provider_bundle_identifiers_by_path"]] ||
             ![[before objectForKey:@"provider_info_paths_by_path"] isEqual:[after objectForKey:@"provider_info_paths_by_path"]]))
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_SOURCE_CHANGED",PC_DISP_SCIENTIFIC,@"A provider identifier changed during analysis; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if (![[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]])
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The provider query returned different repository observations; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
        }
    }
    if ([comparisonNeededSymbols count]>0U && [compRepos count]>0U) {
        NSDictionary *again=[self providerProvenancesForSymbols:comparisonNeededSymbols repositoryPaths:compRepos
            kextfindPath:kextfind providerProbeReady:YES operation:@"kext_unsatisfied_comparison_provider_provenance"
            reportTitlePrefix:nil report:nil batchQualificationState:[NSMutableDictionary dictionary]];
        if ([self externalEvidenceCancellationRequested]) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED",PC_DISP_SCIENTIFIC,@"The comparison provider recheck was cancelled by the user.",nil),container,dirsBefore);
        }
        for (NSString *symbol in comparisonNeededSymbols) {
            NSDictionary *before=[[recordsBySymbol objectForKey:symbol] objectForKey:@"comparison_repository_provenance"], *after=[again objectForKey:symbol];
            if (pc_bfr_failure_is_host((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue]))
                { NSDictionary *recheckRefusal=PCBLEXProviderSourceHashUnavailable((PCBLEXHashFailure)[[after objectForKey:@"provider_metadata_failure"] intValue],[after objectForKey:@"provider_metadata_failure_path"]); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if (![[after objectForKey:@"provider_query_ok"] boolValue] || ![[after objectForKey:@"provider_metadata_complete"] boolValue])
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The comparison provider query could not be rechecked; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if ([[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]] &&
                (![[before objectForKey:@"provider_bundle_identifiers_by_path"] isEqual:[after objectForKey:@"provider_bundle_identifiers_by_path"]] ||
             ![[before objectForKey:@"provider_info_paths_by_path"] isEqual:[after objectForKey:@"provider_info_paths_by_path"]]))
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"KEXT_UNSATISFIED_SOURCE_CHANGED",PC_DISP_SCIENTIFIC,@"A comparison provider identifier changed during analysis; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
            if (![[before objectForKey:@"provider_paths"] isEqual:[after objectForKey:@"provider_paths"]])
                { NSDictionary *recheckRefusal=PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The comparison provider query returned different repository observations; no symbol classification was published.",nil); [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(recheckRefusal,container,dirsBefore); }
        }
    }
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"KEXT_UNSATISFIED_REPORT_WRITE_FAILED",@"KEXT_UNSATISFIED_REPORT_DURABLE",@"classifyKextUnsatisfiedSymbolsAtAbsolutePath",[NSArray arrayWithObjects:container,reportPath,nil],[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",status,@"analysisStatus",consumerUndefined,@"consumerUndefinedSymbols",conservativeUnsatisfied,@"conservativeUnsatisfiedSymbols",ppcValidatedUnsatisfied,@"ppcValidatedUnsatisfiedSymbols",records,@"symbolRecords",nil]);
    NSString *reportSHA256=[reportIdentity objectForKey:@"sha256"];
    id observedForProvenance=(observedMissingCount!=nil?(id)observedMissingCount:(id)@"UNKNOWN");
    id corroboratingForProvenance=(corroboratingEvidenceID!=nil?(id)corroboratingEvidenceID:(id)@"NONE");
    NSMutableDictionary *prov=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        bundlePath,@"canonicalKextPath",exe,@"canonicalKextExecutablePath",exeHash,@"kextExecutableSHA256",plistHash,@"kextInfoPlistSHA256",
        kernel,@"canonicalKernelPath",kernelHash,@"kernelSHA256",repos,@"repositoryPaths",compKernels,@"comparisonKernelPaths",comparisonKernelHashes,@"comparisonKernelSHA256ByPath",compRepos,@"comparisonRepositoryPaths",
        status,@"analysisStatus",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",@"INDEPENDENT_PPC_PROVIDER_SCAN",@"derivationMethod",
        consumerUndefined,@"consumerUndefinedSymbols",[NSNumber numberWithUnsignedInt:(unsigned int)[consumerUndefined count]],@"consumerUndefinedCount",consumerUndefinedNote,@"advisoryNote",conservativeUnsatisfied,@"conservativeUnsatisfiedSymbols",ppcValidatedUnsatisfied,@"ppcValidatedUnsatisfiedSymbols",
        records,@"symbolRecords",declaredDependencyIDs,@"declaredDependencyBundleIdentifiers",observedForProvenance,@"observedLiveMissingCount",corroboratingForProvenance,@"corroboratingEvidenceID",@"CALLER_REPORTED_UNVERIFIED",@"countAuthority",
        [NSNumber numberWithBool:providerSetsAgree],@"providerScanSetsAgree",[NSNumber numberWithUnsignedInt:providerValidationFailures],@"ppcProviderValidationFailures",
        [NSNumber numberWithUnsignedInt:comparisonKernelInventoryFailures],@"comparisonKernelInventoryFailures",
        [NSNumber numberWithBool:countCorroborated],@"countCorroborated",@"Symbols without a validated provider are candidates; an unconfirmed provider or failed validation does not prove absence.",@"ppcValidatedUnsatisfiedQualification",[NSNumber numberWithBool:privateDeclared],@"privateKPIDeclared",privateAssessment,@"privateKPIAssessment",privateAttributed,@"privateAttributedSymbols",
        [NSNumber numberWithUnsignedInt:ppcConfirmedProviderSymbolCount],@"ppcConfirmedProviderSymbolCount",[NSNumber numberWithUnsignedInt:kernelResourceProviderSymbolCount],@"kernelResourceProviderSymbolCount",[NSNumber numberWithUnsignedInt:unvalidatedProviderSymbolCount],@"ppcUnconfirmedProviderSymbolCount",
        reportPath,@"reportWorkspaceAbsolutePath",reportSHA256,@"reportSHA256",[NSDate date],@"analysedAt",nil];
    if(!PCDurableWriteObject(prov, provPath)){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_UNSATISFIED_PROVENANCE_FAILED", @"KEXT_UNSATISFIED_PROVENANCE_DURABLE", PCBLEXStage(@"classifyKextUnsatisfiedSymbolsAtAbsolutePath"), @"Could not persist provenance."), container, dirsBefore);}
    return PCBLEXOK(@"binary_lab_classify_kext_unsatisfied_symbols",prov);
}

- (NSDictionary *)analyzeKextLoaderDecisionAtAbsolutePath:(NSString *)kextAbsolutePath
                                                kernelPath:(NSString *)kernelAbsolutePath
                                           repositoryPaths:(NSArray *)repositoryPaths
                                    comparisonKernelPaths:(NSArray *)comparisonKernelPaths
                                comparisonRepositoryPaths:(NSArray *)comparisonRepositoryPaths
                                      loaderDiagnosticPath:(NSString *)loaderDiagnosticAbsolutePath
{
    /* R2 RETIRE: loader_diagnostic_absolute_path is typed at the executor boundary, which maps absent to "" (BINARY_LAB_ARGUMENT_INVALID otherwise). */
    /* G5C16 S5: the loader-diagnostic argument is validated and read BEFORE the link-closure and unsatisfied-symbol analyses below.  Each of those
     * persists an analysis container on success, so a diagnostic refusal that followed them left that evidence behind under a NONE declaration. */
    NSString *diagnosticCanonical=@"";
    NSString *diagnosticSHA256=@"";
    NSString *diagnosticText=@"";
    NSData *diagnosticBytes=nil;
    NSString *error=nil;
    if ([loaderDiagnosticAbsolutePath length]>0U) {
        BOOL diagnosticIsDirectory=NO;
        diagnosticCanonical=[self canonicalReadableAbsolutePath:loaderDiagnosticAbsolutePath isDirectory:&diagnosticIsDirectory error:&error];
        if (diagnosticCanonical==nil || diagnosticIsDirectory)
            return PCBLEXModelRefusal(@"KEXT_LOADER_DECISION_DIAGNOSTIC_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"loader_diagnostic_absolute_path must name a readable regular file."));
        PCBLEXHashFailure diagnosticReadFailure=PCBLEXHashFailureNone;
        /* The complete supplied diagnostic is bounded to 4 MiB; exceeding
         * that input bound is routed by the normal scientific refusal. */
        NSData *diagnosticData=PCBLEXReadBoundRegularFileWithLimitFailure(diagnosticCanonical,4ULL*1024ULL*1024ULL,&diagnosticReadFailure);
        if (![diagnosticData isKindOfClass:[NSData class]]) {
            return PCBLEXHashFailureRefusal(@"KEXT_LOADER_DECISION_DIAGNOSTIC_READ_FAILED", PC_DISP_SCIENTIFIC, diagnosticReadFailure, diagnosticCanonical, @"Could not read the supplied loader diagnostic through bound regular-file authority; the complete diagnostic must be no larger than 4 MiB.");   /* rule KDread */
        }
        diagnosticText=[[[NSString alloc] initWithData:diagnosticData encoding:NSUTF8StringEncoding] autorelease];
        if (diagnosticText==nil) diagnosticText=[[[NSString alloc] initWithData:diagnosticData encoding:NSISOLatin1StringEncoding] autorelease];
        if (diagnosticText==nil)
            return PCBLEXModelRefusal(@"KEXT_LOADER_DECISION_DIAGNOSTIC_TEXT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"The supplied loader diagnostic is not readable UTF-8 or Latin-1 text.");
        diagnosticSHA256=PCBLEXHashData(diagnosticData);
        diagnosticBytes=diagnosticData;
    }

    /* Compose existing fixed-purpose, read-only primitives.  This capability
     * deliberately does not emulate or reverse-engineer a hidden loader state
     * machine.  It reports independently established predicates and fails
     * closed on total validation ordering. */
    NSMutableArray *committedReports=[NSMutableArray array];   /* G5C16 S5: the analysis reports this call's earlier steps persisted */
    NSDictionary *closureEnvelope=[self analyzeKextLinkClosureAtAbsolutePath:kextAbsolutePath
        kernelPath:kernelAbsolutePath repositoryPaths:repositoryPaths comparisonKernelPaths:comparisonKernelPaths];
    if (![[closureEnvelope objectForKey:@"ok"] boolValue]) {
        /* G5C16 O-11 + PD-5: a HOST or ENVIRONMENT inner result (or one that declares nothing) is returned unchanged
         * (R-PROP); only a MODEL inner result is re-coded, keeping the inner provenance and naming the inner code. */
        int innerProvenance=PCRefusalProvenanceOf(closureEnvelope);
        NSString *innerMessage=([closureEnvelope objectForKey:@"error"]!=nil?[closureEnvelope objectForKey:@"error"]:@"Link-closure analysis failed.");
        NSDictionary *innerFacts=[NSDictionary dictionaryWithObject:([closureEnvelope objectForKey:@"code"]!=nil?[closureEnvelope objectForKey:@"code"]:@"") forKey:@"inner_code"];
        /* G2(f): the wrapper code has one class, the ledger's MODEL_INPUT (code-ledger O-11); the inner model provenance
         * (MODEL_INPUT or MODEL_CHOICE) is carried in inner_provenance. */
        if (innerProvenance==PC_PROV_MODEL_CHOICE || innerProvenance==PC_PROV_MODEL_INPUT)
            return PCBLEXLoaderRefusalWithPriorAnalyses(PCRefusalWithExtras(PCBLEXModelRefusal(@"KEXT_LOADER_DECISION_CLOSURE_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, innerMessage),
                [NSDictionary dictionaryWithObjectsAndKeys:[innerFacts objectForKey:@"inner_code"], @"inner_code",
                    [NSString stringWithUTF8String:pc_refusal_provenance_name((pc_refusal_provenance)innerProvenance)], @"inner_provenance", nil]), closureEnvelope, nil);
        return closureEnvelope;
    }
    NSDictionary *closure=([[closureEnvelope objectForKey:@"result"] isKindOfClass:[NSDictionary class]]?[closureEnvelope objectForKey:@"result"]:[NSDictionary dictionary]);
    PCBLEXAddCommittedAnalysis(committedReports, closure);   /* the closure analysis persisted its container: report and provenance.plist */

    NSDictionary *unsatisfiedEnvelope=[self classifyKextUnsatisfiedSymbolsAtAbsolutePath:kextAbsolutePath
        kernelPath:kernelAbsolutePath repositoryPaths:repositoryPaths comparisonKernelPaths:comparisonKernelPaths
        comparisonRepositoryPaths:comparisonRepositoryPaths observedMissingCount:nil corroboratingEvidenceID:nil];
    if (![[unsatisfiedEnvelope objectForKey:@"ok"] boolValue]) {
        int innerProvenance=PCRefusalProvenanceOf(unsatisfiedEnvelope);   /* G5C16 O-11 + PD-5, as above */
        NSString *innerMessage=([unsatisfiedEnvelope objectForKey:@"error"]!=nil?[unsatisfiedEnvelope objectForKey:@"error"]:@"PPC provider scan failed.");
        NSDictionary *innerFacts=[NSDictionary dictionaryWithObject:([unsatisfiedEnvelope objectForKey:@"code"]!=nil?[unsatisfiedEnvelope objectForKey:@"code"]:@"") forKey:@"inner_code"];
        /* G2(f): the wrapper code has one class, the ledger's MODEL_INPUT (code-ledger O-11); the inner model provenance
         * (MODEL_INPUT or MODEL_CHOICE) is carried in inner_provenance. */
        if (innerProvenance==PC_PROV_MODEL_CHOICE || innerProvenance==PC_PROV_MODEL_INPUT)
            return PCBLEXLoaderRefusalWithPriorAnalyses(PCRefusalWithExtras(PCBLEXModelRefusal(@"KEXT_LOADER_DECISION_PROVIDER_SCAN_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, innerMessage),
                [NSDictionary dictionaryWithObjectsAndKeys:[innerFacts objectForKey:@"inner_code"], @"inner_code",
                    [NSString stringWithUTF8String:pc_refusal_provenance_name((pc_refusal_provenance)innerProvenance)], @"inner_provenance", nil]), unsatisfiedEnvelope, committedReports);
        return PCBLEXLoaderRefusalWithPriorAnalyses(unsatisfiedEnvelope, unsatisfiedEnvelope, committedReports);
    }
    NSDictionary *unsatisfied=([[unsatisfiedEnvelope objectForKey:@"result"] isKindOfClass:[NSDictionary class]]?[unsatisfiedEnvelope objectForKey:@"result"]:[NSDictionary dictionary]);
    PCBLEXAddCommittedAnalysis(committedReports, unsatisfied);   /* the classification persisted its container: report and provenance.plist */

    /* A composite may use only identity and provider witnesses shared by the two completed analyses. */
    BOOL witnessesMatch=YES;
    NSArray *sharedKeys=[NSArray arrayWithObjects:@"canonicalKextPath",@"canonicalKextExecutablePath",@"kextExecutableSHA256",@"kextInfoPlistSHA256",@"canonicalKernelPath",@"kernelSHA256",nil];
    for (NSString *key in sharedKeys) {
        id left=[closure objectForKey:key], right=[unsatisfied objectForKey:key];
        if (![left isKindOfClass:[NSString class]] || [left length]==0U || ![left isEqual:right]) { witnessesMatch=NO; break; }
        if ([key hasSuffix:@"Path"] && ![left isAbsolutePath]) { witnessesMatch=NO; break; }
        if ([key hasSuffix:@"SHA256"] && ([left length]!=64U || [left rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound)) { witnessesMatch=NO; break; }
    }
    id repos=[closure objectForKey:@"repositoryPaths"], classifiedRepos=[unsatisfied objectForKey:@"repositoryPaths"];
    id comparisonRows=[closure objectForKey:@"comparisonKernels"], comparisonPaths=[unsatisfied objectForKey:@"comparisonKernelPaths"], comparisonHashes=[unsatisfied objectForKey:@"comparisonKernelSHA256ByPath"];
    if (![repos isKindOfClass:[NSArray class]] || [repos count]==0U || ![classifiedRepos isKindOfClass:[NSArray class]] || ![repos isEqual:classifiedRepos] ||
        ![[unsatisfied objectForKey:@"comparisonRepositoryPaths"] isKindOfClass:[NSArray class]] ||
        ![comparisonRows isKindOfClass:[NSArray class]] || ![comparisonPaths isKindOfClass:[NSArray class]] || ![comparisonHashes isKindOfClass:[NSDictionary class]] ||
        [comparisonRows count]!=[comparisonPaths count] || [comparisonHashes count]!=[comparisonPaths count]) witnessesMatch=NO;
    if (witnessesMatch) for (id repository in repos)
        if (![repository isKindOfClass:[NSString class]] || ![repository isAbsolutePath]) { witnessesMatch=NO; break; }
    if (witnessesMatch) for (NSUInteger i=0U;i<[comparisonPaths count];i++) {
        id row=[comparisonRows objectAtIndex:i], path=[comparisonPaths objectAtIndex:i];
        id hash=([row isKindOfClass:[NSDictionary class]] ? [row objectForKey:@"kernel_sha256"] : nil);
        if (![row isKindOfClass:[NSDictionary class]] || ![path isKindOfClass:[NSString class]] || ![path isAbsolutePath] || ![[row objectForKey:@"kernel_path"] isEqual:path] ||
            ![hash isKindOfClass:[NSString class]] || [hash length]!=64U ||
            [hash rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound ||
            ![hash isEqual:[comparisonHashes objectForKey:path]]) { witnessesMatch=NO; break; }
    }
    id providers=[closure objectForKey:@"kextfindExplicitRepositoryProviderCandidates"], records=[unsatisfied objectForKey:@"symbolRecords"];
    id consumed=[unsatisfied objectForKey:@"consumerUndefinedSymbols"];
    if (![providers isKindOfClass:[NSDictionary class]] || ![records isKindOfClass:[NSArray class]] || ![consumed isKindOfClass:[NSArray class]]) witnessesMatch=NO;
    if (witnessesMatch) for (id symbol in providers) {
        if (![symbol isKindOfClass:[NSString class]]) { witnessesMatch=NO; break; }
        if (![consumed containsObject:symbol]) continue;
        id found=nil;
        for (id record in records) if ([record isKindOfClass:[NSDictionary class]] && [[record objectForKey:@"symbol"] isEqual:symbol]) {
            if (found!=nil) { witnessesMatch=NO; break; }
            found=record;
        }
        id paths=[providers objectForKey:symbol];
        if (!witnessesMatch || ![paths isKindOfClass:[NSArray class]] || ![found isKindOfClass:[NSDictionary class]] ||
            ![[found objectForKey:@"provider_query_ok"] isKindOfClass:[NSNumber class]] || ![[found objectForKey:@"provider_query_ok"] boolValue] ||
            ![[found objectForKey:@"provider_paths"] isKindOfClass:[NSArray class]] ||
            ![paths isEqual:[found objectForKey:@"provider_paths"]]) { witnessesMatch=NO; break; }
    }
    if (!witnessesMatch) return PCBLEXLoaderRefusalWithPriorAnalyses(
        PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE",PC_DISP_SCIENTIFIC,@"The component analyses do not establish matching specimen and provider witnesses; their reports remain separate.",nil),nil,committedReports);


    /* KEXT_LOADER_DECISION_SHARED_PRIVATE_KPI:
     * Link closure and symbol usage derive this predicate from the same
     * retained OSBundleLibraries declaration.  Do not run the complete
     * symbol-usage analyser merely to re-read that already-established bit. */
    BOOL privateKPIRequested=[[closure objectForKey:@"privateKPIRequested"] boolValue];
    BOOL suppliedPrivateKPIText=([diagnosticText rangeOfString:@"Only Apple kexts may link against com.apple.kpi.private" options:NSCaseInsensitiveSearch].location!=NSNotFound);
    BOOL privateKPIRejection=[[closure objectForKey:@"exactKernelNoLoadPrivateKPIRejectionObserved"] boolValue];
    NSString *diagnosticAttribution=([diagnosticCanonical length]>0U ? @"SUBJECT_AND_ATTEMPT_UNVERIFIED" : @"NOT_PROVIDED");
    NSString *privateKPIAuthorizationDecision=@"UNKNOWN";
    NSString *privateKPIAuthorizationAuthority=@"NO_DISPOSITIVE_POLICY_DIAGNOSTIC";
    if (privateKPIRejection) {
        privateKPIAuthorizationDecision=@"REJECTED_PRIVATE_KPI_POLICY";
        privateKPIAuthorizationAuthority=@"LOCAL_EXACT_KERNEL_NO_LOAD_DIAGNOSTIC";
    } else if (!privateKPIRequested) {
        privateKPIAuthorizationDecision=@"NOT_APPLICABLE_PRIVATE_KPI_NOT_REQUESTED";
        privateKPIAuthorizationAuthority=@"BUNDLE_AND_SYMBOL_METADATA";
    }

    NSArray *ppcUnsatisfied=([[unsatisfied objectForKey:@"ppcValidatedUnsatisfiedSymbols"] isKindOfClass:[NSArray class]]
        ? [unsatisfied objectForKey:@"ppcValidatedUnsatisfiedSymbols"] : [NSArray array]);
    unsigned int providerFailures=[[unsatisfied objectForKey:@"ppcProviderValidationFailures"] unsignedIntValue];
    BOOL providerSetsAgree=[[unsatisfied objectForKey:@"providerScanSetsAgree"] boolValue];
    NSString *undefinedSymbolClosureDecision=@"UNKNOWN";
    if (providerFailures==0U && providerSetsAgree) {
        if ([ppcUnsatisfied count]>0U) undefinedSymbolClosureDecision=@"UNSATISFIED_SYMBOLS_OBSERVED";
        else undefinedSymbolClosureDecision=@"NO_UNSATISFIED_SYMBOLS_OBSERVED_IN_EXPLICIT_SCOPE";
    }

    NSString *finalLoaderAcceptanceDecision=@"UNKNOWN";
    NSString *earliestProvenRejectionBoundary=@"UNKNOWN";
    if (privateKPIRejection) {
        finalLoaderAcceptanceDecision=@"REJECTED";
        earliestProvenRejectionBoundary=@"PRIVATE_KPI_AUTHORIZATION_OR_EARLIER";
    } else if ([undefinedSymbolClosureDecision isEqual:@"UNSATISFIED_SYMBOLS_OBSERVED"]) {
        finalLoaderAcceptanceDecision=@"NOT_PROVEN_ACCEPTABLE";
        earliestProvenRejectionBoundary=@"UNDEFINED_SYMBOL_PROVIDER_CLOSURE_OR_EARLIER";
    }

    NSString *validationOrderingAuthority=@"FULL_ORDER_UNPROVEN";
    NSArray *validationPredicates=[NSArray arrayWithObjects:
        [NSDictionary dictionaryWithObjectsAndKeys:@"PRIVATE_KPI_AUTHORIZATION",@"predicate",privateKPIAuthorizationDecision,@"decision",privateKPIAuthorizationAuthority,@"authority",nil],
        [NSDictionary dictionaryWithObjectsAndKeys:@"UNDEFINED_SYMBOL_PROVIDER_CLOSURE",@"predicate",undefinedSymbolClosureDecision,@"decision",@"INDEPENDENT_PPC_PROVIDER_SCAN",@"authority",nil],
        [NSDictionary dictionaryWithObjectsAndKeys:@"FINAL_LOADER_ACCEPTANCE",@"predicate",finalLoaderAcceptanceDecision,@"decision",@"CONSERVATIVE_COMPOSITE",@"authority",nil],nil];

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error];
    if (root==nil) return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXHostFault(@"KEXT_LOADER_DECISION_DESTINATION_INVALID", @"KEXT_LOADER_DECISION_DESTINATION_VALID", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), error), nil, committedReports);
    NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"KextLoaderDecisionAnalyses",YES);
    if (analysisRoot==nil) return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXHostFault(@"KEXT_LOADER_DECISION_DESTINATION_CREATE_FAILED", @"KEXT_LOADER_DECISION_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), @"Could not create KextLoaderDecisionAnalyses."), nil, committedReports);
    NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container==nil) return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXOutputMintFault(@"KEXT_LOADER_DECISION_DESTINATION_CREATE_FAILED", @"KEXT_LOADER_DECISION_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), @"Could not create an owned loader-decision analysis container."), nil, committedReports);
    NSString *reportPath=[container stringByAppendingPathComponent:@"kext-loader-decision.txt"];
    NSString *provenancePath=[container stringByAppendingPathComponent:@"provenance.plist"];
    NSString *retainedDiagnosticPath=@"";
    if (diagnosticBytes!=nil) {
        retainedDiagnosticPath=[container stringByAppendingPathComponent:@"supplied-loader-diagnostic.bin"];
        if (!PCDurableWriteData(diagnosticBytes,retainedDiagnosticPath) ||
            ![[self sha256ForRegularFileAtPath:retainedDiagnosticPath failure:NULL] isEqualToString:diagnosticSHA256]) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_LOADER_DECISION_DIAGNOSTIC_RETENTION_FAILED", @"KEXT_LOADER_DIAGNOSTIC_DURABLE", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), @"The supplied diagnostic could not be retained with its original digest."),container,dirsBefore),nil,committedReports);
        }
    }
    NSString *report=[NSString stringWithFormat:
        @"KEXT LOADER DECISION ANALYSIS\nKEXT=%@\nKERNEL=%@\nSUPPLIED_DIAGNOSTIC_PATH=%@\nSUPPLIED_DIAGNOSTIC_SHA256=%@\nRETAINED_DIAGNOSTIC_PATH=%@\nSUPPLIED_DIAGNOSTIC_ATTRIBUTION=%@\nSUPPLIED_DIAGNOSTIC_PRIVATE_KPI_TEXT_OBSERVED=%@\nPRIVATE_KPI_AUTHORIZATION=%@\nPRIVATE_KPI_AUTHORITY=%@\nUNDEFINED_SYMBOL_CLOSURE=%@\nPPC_UNSATISFIED=%@\nVALIDATION_ORDERING_AUTHORITY=%@\nEARLIEST_PROVEN_REJECTION_BOUNDARY=%@\nFINAL_LOADER_ACCEPTANCE=%@\nIMPORTANT=Predicate results are independent evidence. Their report order is not loader execution order; FULL_ORDER_UNPROVEN remains authoritative unless a future independent loader-order source proves otherwise.\n",
        ([closure objectForKey:@"canonicalKextPath"]?:@""),([closure objectForKey:@"canonicalKernelPath"]?:@""),diagnosticCanonical,diagnosticSHA256,retainedDiagnosticPath,diagnosticAttribution,(suppliedPrivateKPIText?@"YES":@"NO"),privateKPIAuthorizationDecision,privateKPIAuthorizationAuthority,
        undefinedSymbolClosureDecision,ppcUnsatisfied,validationOrderingAuthority,earliestProvenRejectionBoundary,finalLoaderAcceptanceDecision];
    if (!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_LOADER_DECISION_REPORT_WRITE_FAILED", @"KEXT_LOADER_DECISION_REPORT_DURABLE", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), @"Could not retain the loader-decision report."), container, dirsBefore), nil, committedReports);
    }
    if ([diagnosticCanonical length]>0U) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:diagnosticCanonical failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal(diagnosticSHA256,after,failure,diagnosticCanonical,@"KEXT_LOADER_DECISION_DIAGNOSTIC_CHANGED",@"The supplied loader diagnostic changed during analysis; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore),nil,committedReports);
        }
    }
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    if (reportIdentity==nil) {
        NSMutableArray *written=[NSMutableArray arrayWithObjects:container,reportPath,nil];
        if ([retainedDiagnosticPath length]>0U) [written addObject:retainedDiagnosticPath];
        NSDictionary *failure=PCBLEXReportIdentityFailure(@"KEXT_LOADER_DECISION_REPORT_WRITE_FAILED",@"KEXT_LOADER_DECISION_REPORT_DURABLE",@"analyzeKextLoaderDecisionAtAbsolutePath",written,[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",privateKPIAuthorizationDecision,@"privateKPIAuthorizationDecision",undefinedSymbolClosureDecision,@"undefinedSymbolClosureDecision",ppcUnsatisfied,@"ppcValidatedUnsatisfiedSymbols",finalLoaderAcceptanceDecision,@"finalLoaderAcceptanceDecision",validationOrderingAuthority,@"validationOrderingAuthority",nil]);
        return PCBLEXLoaderRefusalWithPriorAnalyses(failure,failure,committedReports);
    }
    NSString *reportSHA256=[reportIdentity objectForKey:@"sha256"];
    NSMutableDictionary *provenance=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [closure objectForKey:@"canonicalKextPath"],@"canonicalKextPath",[closure objectForKey:@"canonicalKextExecutablePath"],@"canonicalKextExecutablePath",
        [closure objectForKey:@"kextExecutableSHA256"],@"kextExecutableSHA256",[closure objectForKey:@"kextInfoPlistSHA256"],@"kextInfoPlistSHA256",[closure objectForKey:@"canonicalKernelPath"],@"canonicalKernelPath",
        [closure objectForKey:@"kernelSHA256"],@"kernelSHA256",[unsatisfied objectForKey:@"repositoryPaths"],@"repositoryPaths",[unsatisfied objectForKey:@"comparisonKernelPaths"],@"comparisonKernelPaths",[unsatisfied objectForKey:@"comparisonKernelSHA256ByPath"],@"comparisonKernelSHA256ByPath",[unsatisfied objectForKey:@"comparisonRepositoryPaths"],@"comparisonRepositoryPaths",
        diagnosticCanonical,@"loaderDiagnosticPath",diagnosticSHA256,@"loaderDiagnosticSHA256",privateKPIAuthorizationDecision,@"privateKPIAuthorizationDecision",
        retainedDiagnosticPath,@"retainedLoaderDiagnosticPath",
        diagnosticAttribution,@"loaderDiagnosticAttribution",[NSNumber numberWithBool:suppliedPrivateKPIText],@"suppliedDiagnosticPrivateKPITextObserved",
        ([closure objectForKey:@"exactKernelNoLoadDiagnosticCompleted"]?:[NSNumber numberWithBool:NO]),@"exactKernelNoLoadDiagnosticCompleted",
        [NSNumber numberWithBool:privateKPIRejection],@"exactKernelNoLoadPrivateKPIRejectionObserved",
        privateKPIAuthorizationAuthority,@"privateKPIAuthorizationAuthority",undefinedSymbolClosureDecision,@"undefinedSymbolClosureDecision",ppcUnsatisfied,@"ppcValidatedUnsatisfiedSymbols",
        validationOrderingAuthority,@"validationOrderingAuthority",validationPredicates,@"validationPredicates",earliestProvenRejectionBoundary,@"earliestProvenRejectionBoundary",
        finalLoaderAcceptanceDecision,@"finalLoaderAcceptanceDecision",@"KEXT_LOADER_DECISION_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",[NSNumber numberWithBool:NO],@"sourceModified",
        reportPath,@"reportWorkspaceAbsolutePath",reportSHA256,@"reportSHA256",[NSDate date],@"analysedAt",nil];
    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXLoaderRefusalWithPriorAnalyses(PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_LOADER_DECISION_PROVENANCE_FAILED", @"KEXT_LOADER_DECISION_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeKextLoaderDecisionAtAbsolutePath"), @"Could not retain loader-decision provenance."), container, dirsBefore), nil, committedReports);
    }
    return PCBLEXOK(@"binary_lab_analyze_kext_loader_decision",provenance);
}

- (NSDictionary *)compareSymbolSetsForConsumerAtAbsolutePath:(NSString *)consumerAbsolutePath
                                           targetProviderPath:(NSString *)targetProviderAbsolutePath
                                      comparisonProviderPaths:(NSArray *)comparisonProviderPaths
                                              repositoryPaths:(NSArray *)repositoryPaths
{
    NSString *error=nil,*consumerBundle=nil; NSDictionary *consumerInfo=nil; PCBLEXHashFailure consumerReadFailure=PCBLEXHashFailureNone;
    NSString *consumer=[self resolvedMachOPathAtAbsolutePath:consumerAbsolutePath bundlePath:&consumerBundle bundleInfo:&consumerInfo bundleInfoPath:NULL readFailure:&consumerReadFailure error:&error];
    if (consumer==nil) return PCBLEXHashFailureRefusal(@"SYMBOL_SET_CONSUMER_INVALID", PC_DISP_MODEL_OBLIGATION, consumerReadFailure, consumerAbsolutePath, error);   /* R2 F-READ */
    BOOL targetDir=NO; NSString *target=[self canonicalReadableAbsolutePath:targetProviderAbsolutePath isDirectory:&targetDir error:&error]; if (target==nil || targetDir) return PCBLEXModelRefusal(@"SYMBOL_SET_TARGET_PROVIDER_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Target provider must be a readable regular file."));
    /* R2 RETIRE: comparison_provider_paths and repository_paths are typed at the executor boundary (BINARY_LAB_ARGUMENT_INVALID). */
    NSMutableArray *comparisons=[NSMutableArray array], *repositories=[NSMutableArray array]; NSEnumerator *e=[comparisonProviderPaths objectEnumerator]; id raw=nil;
    while ((raw=[e nextObject])!=nil) { if (![raw isKindOfClass:[NSString class]]) return PCBLEXModelRefusal(@"SYMBOL_SET_COMPARISON_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Comparison provider paths must be strings."); BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error]; if (c==nil||d) return PCBLEXModelRefusal(@"SYMBOL_SET_COMPARISON_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Comparison provider must be a readable file.")); if (![comparisons containsObject:c]) [comparisons addObject:c]; if ([comparisons count]>8U) return PCBLEXModelRefusal(@"SYMBOL_SET_COMPARISON_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight comparison providers may be analysed."); }
    e=[repositoryPaths objectEnumerator]; while ((raw=[e nextObject])!=nil) { if (![raw isKindOfClass:[NSString class]]) return PCBLEXModelRefusal(@"SYMBOL_SET_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Repository paths must be strings."); BOOL d=NO; NSString *c=[self canonicalReadableAbsolutePath:raw isDirectory:&d error:&error]; if (c==nil||!d) return PCBLEXModelRefusal(@"SYMBOL_SET_REPOSITORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, (error!=nil?error:@"Repository must be a readable directory.")); if (![repositories containsObject:c]) [repositories addObject:c]; if ([repositories count]>8U) return PCBLEXModelRefusal(@"SYMBOL_SET_REPOSITORY_LIMIT", PC_PROV_MODEL_CHOICE, PC_DISP_MODEL_OBLIGATION, @"At most eight repositories may be analysed."); }
    NSString *nm=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/nm",@"/Developer/usr/bin/nm",nil]]; if ([nm length]==0U) return PCBLEXEnvironmentRefusal(@"SYMBOL_SET_NM_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Leopard-compatible nm is required.", nil);
    NSString *kextfind=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/kextfind",@"/usr/sbin/kextfind",nil]];
    PCBLEXHashFailure consumerHashFailure=PCBLEXHashFailureNone, targetHashFailure=PCBLEXHashFailureNone;
    NSString *consumerHashBefore=[self sha256ForRegularFileAtPath:consumer failure:&consumerHashFailure], *targetHashBefore=[self sha256ForRegularFileAtPath:target failure:&targetHashFailure];
    if ([consumerHashBefore length]==0U) return PCBLEXHashFailureRefusal(@"SYMBOL_SET_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, consumerHashFailure, consumer, @"Consumer and target provider must be hashable before comparison.");
    if ([targetHashBefore length]==0U) return PCBLEXHashFailureRefusal(@"SYMBOL_SET_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, targetHashFailure, target, @"Consumer and target provider must be hashable before comparison.");
    NSMutableDictionary *comparisonProviderHashes=[NSMutableDictionary dictionary];
    for (NSString *comparisonPath in comparisons) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *hash=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        if ([hash length]==0U) return PCBLEXHashFailureRefusal(@"SYMBOL_SET_HASH_FAILED",PC_DISP_MODEL_OBLIGATION,failure,comparisonPath,@"Comparison providers must be hashable before comparison.");
        [comparisonProviderHashes setObject:hash forKey:comparisonPath];
    }
    {   /* G5C16 rule NM */
        NSDictionary *notPPC=PCBLEXRequirePowerPCSlice(consumer,@"consumer");
        if (notPPC==nil) notPPC=PCBLEXRequirePowerPCSlice(target,@"target provider");
        if (notPPC!=nil) return notPPC;
    }
    NSMutableString *report=[NSMutableString stringWithFormat:@"Pantheon Code — Consumer/Provider Symbol-Set Comparison\nCreated: %@\nConsumer: %@\nTarget provider: %@\nComparisons: %@\nRepositories: %@\nBoundary: READ_ONLY_DIFFERENCE_REPORT_NO_ALIAS_PROOF_NO_CANDIDATE\n",[NSDate date],consumer,target,comparisons,repositories];
    NSDictionary *cu=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",consumer,nil] operation:@"symbol_set_consumer_undefined" subject:[consumer lastPathComponent] timeout:60.0]; [self appendTaskResult:cu title:@"CONSUMER REQUIRED SYMBOLS" toReport:report];
    NSDictionary *tg=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",target,nil] operation:@"symbol_set_target_globals" subject:[target lastPathComponent] timeout:120.0]; [self appendTaskResult:tg title:@"TARGET PROVIDER GLOBAL SYMBOLS" toReport:report];
    NSDictionary *tu=(PCBLEXSystemKPIProvider(target) ? tg : [self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",target,nil] operation:@"symbol_set_target_undefined" subject:[target lastPathComponent] timeout:120.0]); if (!PCBLEXSystemKPIProvider(target)) [self appendTaskResult:tu title:@"TARGET PROVIDER UNDEFINED SYMBOLS" toReport:report];
    NSArray *required=PCBLEXSymbolInventoryFromTask(cu); NSArray *targetGlobals=PCBLEXSymbolInventoryFromTask(tg); NSArray *targetUndefined=PCBLEXSymbolInventoryFromTask(tu);
    if (required==nil) return PCBLEXNMFailureRefusal(@"SYMBOL_SET_CONSUMER_INVENTORY_FAILED", cu, consumer, @"nm could not inventory the consumer's PPC undefined symbols; no required-symbol set was measured.");
    if (targetGlobals==nil || targetUndefined==nil) return PCBLEXNMFailureRefusal(@"SYMBOL_SET_TARGET_INVENTORY_FAILED", PCBLEXFailedTaskOf(tg,tu), target, @"nm could not inventory the target provider's PPC symbols; absence from the target cannot be claimed.");
    NSArray *targetExports=PCBLEXProviderExports(target,targetGlobals,targetUndefined);
    PCBLEXNoteKPIBasis(report,target);
    NSArray *present=PCBLEXStringSetIntersection(required,targetExports), *missing=PCBLEXStringSetDifference(required,targetExports);
    BOOL providerReady=NO; if ([kextfind length]>0U && [repositories count]>0U) { NSDictionary *kh=[self runTaskAtPath:kextfind arguments:[NSArray arrayWithObject:@"-help"] operation:@"symbol_set_kextfind_help" subject:@"kextfind" timeout:30.0]; [self appendTaskResult:kh title:@"KEXTFIND PROVIDER CAPABILITY PROBE" toReport:report]; providerReady=([PCBLEXTaskText(kh) rangeOfString:@"defines-symbol" options:NSCaseInsensitiveSearch].location!=NSNotFound); }
    NSMutableArray *comparisonSummaries=[NSMutableArray array]; NSMutableDictionary *comparisonPresence=[NSMutableDictionary dictionary]; e=[comparisons objectEnumerator]; NSString *cp=nil;
    while ((cp=[e nextObject])!=nil) { NSDictionary *ng=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",cp,nil] operation:@"symbol_set_comparison_globals" subject:[cp lastPathComponent] timeout:120.0]; [self appendTaskResult:ng title:[NSString stringWithFormat:@"COMPARISON PROVIDER GLOBAL SYMBOLS — %@",cp] toReport:report]; NSDictionary *nu=(PCBLEXSystemKPIProvider(cp) ? ng : [self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",cp,nil] operation:@"symbol_set_comparison_undefined" subject:[cp lastPathComponent] timeout:120.0]); if (!PCBLEXSystemKPIProvider(cp)) [self appendTaskResult:nu title:[NSString stringWithFormat:@"COMPARISON PROVIDER UNDEFINED SYMBOLS — %@",cp] toReport:report]; else PCBLEXNoteKPIBasis(report,cp); NSArray *globals=PCBLEXSymbolInventoryFromTask(ng); NSArray *undefinedProvider=PCBLEXSymbolInventoryFromTask(nu); BOOL inventoryOK=(globals!=nil && undefinedProvider!=nil); NSArray *exports=(inventoryOK?PCBLEXProviderExports(cp,globals,undefinedProvider):[NSArray array]); NSArray *hits=PCBLEXStringSetIntersection(required,exports); [comparisonSummaries addObject:[NSDictionary dictionaryWithObjectsAndKeys:cp,@"provider_path",[comparisonProviderHashes objectForKey:cp],@"provider_sha256",hits,@"required_symbols_present",[NSNumber numberWithBool:inventoryOK],@"inventory_ok",nil]]; NSEnumerator *he=[hits objectEnumerator]; NSString *hs=nil; while ((hs=[he nextObject])!=nil) { NSMutableArray *arr=[comparisonPresence objectForKey:hs]; if (arr==nil) { arr=[NSMutableArray array]; [comparisonPresence setObject:arr forKey:hs]; } [arr addObject:cp]; } }
    NSUInteger providerSymbolCount=([required count]<128U?[required count]:128U);
    NSArray *providerSymbols=(providerSymbolCount>0U?[required subarrayWithRange:NSMakeRange(0U,providerSymbolCount)]:[NSArray array]);
    NSDictionary *providerMap=[self providerProvenancesForSymbols:providerSymbols repositoryPaths:repositories
        kextfindPath:kextfind providerProbeReady:providerReady operation:@"kext_symbol_provider_provenance"
        reportTitlePrefix:@"PROVIDER PROVENANCE" report:report];
    NSMutableArray *symbolRecords=[NSMutableArray array]; unsigned int providerQueries=0U; NSEnumerator *se=[required objectEnumerator]; NSString *sym=nil;
    while ((sym=[se nextObject])!=nil) {
        BOOL exact=[targetExports containsObject:sym]; NSDictionary *provenance=nil;
        if (providerQueries<128U) { provenance=[providerMap objectForKey:sym]; if(provenance==nil) provenance=[self providerProvenanceForSymbol:sym repositoryPaths:repositories kextfindPath:kextfind providerProbeReady:providerReady report:report]; providerQueries++; } else provenance=[NSDictionary dictionaryWithObjectsAndKeys:sym,@"symbol",@"UNKNOWN",@"provenance_class",@"PROVIDER_QUERY_LIMIT",@"classification_basis",[NSArray array],@"provider_paths",[NSArray array],@"bundle_identifiers",nil];
        NSDictionary *bindingRefusal=nil;
        NSDictionary *metadataBindings=[self providerMetadataBindingsForProvenance:provenance changedCode:@"SYMBOL_SET_SOURCE_CHANGED" refusal:&bindingRefusal];
        if (metadataBindings==nil) return bindingRefusal;
        NSMutableDictionary *record=[NSMutableDictionary dictionaryWithDictionary:provenance]; [record setObject:metadataBindings forKey:@"provider_metadata_bindings"]; [record setObject:(exact?@"PRESENT_EXACT":([[comparisonPresence objectForKey:sym] count]>0U?@"PRESENT_ONLY_IN_COMPARISON":@"MISSING")) forKey:@"target_status"]; [record setObject:([comparisonPresence objectForKey:sym]!=nil?[comparisonPresence objectForKey:sym]:[NSArray array]) forKey:@"comparison_provider_hits"];
        if (!exact) { NSMutableArray *hints=[NSMutableArray array]; NSEnumerator *te=[targetExports objectEnumerator]; NSString *candidate=nil; while ((candidate=[te nextObject])!=nil) { double score=PCBLEXSymbolNameSimilarity(sym,candidate); if (score>=0.70) { [hints addObject:[NSDictionary dictionaryWithObjectsAndKeys:candidate,@"symbol",[NSNumber numberWithDouble:score],@"name_similarity_score",@"NAME_ONLY_NOT_ALIAS_PROOF",@"basis",nil]]; if ([hints count]>=5U) break; } } [record setObject:hints forKey:@"possible_rename_or_alias_candidates"]; }
        else [record setObject:[NSArray array] forKey:@"possible_rename_or_alias_candidates"];
        [symbolRecords addObject:record];
    }
    [report appendFormat:@"\nSTRUCTURED SUMMARY\nREQUIRED=%u\nPRESENT_EXACT=%u\nMISSING=%u\nPRESENT_ONLY_IN_COMPARISON_KEYS=%u\nALIAS_RULE=Name similarity creates a candidate only; use retained semantic/correspondence evidence before asserting rename or equivalence.\n",(unsigned int)[required count],(unsigned int)[present count],(unsigned int)[missing count],(unsigned int)[comparisonPresence count]];
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error]; if (root==nil) return PCBLEXHostFault(@"SYMBOL_SET_DESTINATION_INVALID", @"SYMBOL_SET_DESTINATION_VALID", PCBLEXStage(@"compareSymbolSetsForConsumerAtAbsolutePath"), error); NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"SymbolSetComparisons",YES); if (analysisRoot==nil) return PCBLEXHostFault(@"SYMBOL_SET_DESTINATION_CREATE_FAILED", @"SYMBOL_SET_DESTINATION_CREATABLE", PCBLEXStage(@"compareSymbolSetsForConsumerAtAbsolutePath"), @"Could not create SymbolSetComparisons."); NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"COMPARE"); if (container==nil) return PCBLEXOutputMintFault(@"SYMBOL_SET_DESTINATION_CREATE_FAILED", @"SYMBOL_SET_DESTINATION_CREATABLE", PCBLEXStage(@"compareSymbolSetsForConsumerAtAbsolutePath"), @"Could not create an owned comparison container."); NSString *reportPath=[container stringByAppendingPathComponent:@"symbol-set-comparison.txt"], *provPath=[container stringByAppendingPathComponent:@"provenance.plist"]; if (!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"SYMBOL_SET_REPORT_WRITE_FAILED", @"SYMBOL_SET_REPORT_DURABLE", PCBLEXStage(@"compareSymbolSetsForConsumerAtAbsolutePath"), @"Could not retain symbol-set report."), container, dirsBefore); }
    NSArray *symbolPaths=[NSArray arrayWithObjects:consumer,target,nil], *symbolHashes=[NSArray arrayWithObjects:consumerHashBefore,targetHashBefore,nil];
    NSUInteger symbolIndex=0;
    for (symbolIndex=0; symbolIndex<[symbolPaths count]; symbolIndex++) {
        NSString *path=[symbolPaths objectAtIndex:symbolIndex];
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:path failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([symbolHashes objectAtIndex:symbolIndex],after,failure,path,@"SYMBOL_SET_SOURCE_CHANGED",@"Consumer or target provider changed during read-only comparison; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore);
        }
    }
    for (NSString *comparisonPath in comparisons) {
        PCBLEXHashFailure failure=PCBLEXHashFailureNone;
        NSString *after=[self sha256ForRegularFileAtPath:comparisonPath failure:&failure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([comparisonProviderHashes objectForKey:comparisonPath],after,failure,comparisonPath,@"SYMBOL_SET_SOURCE_CHANGED",@"A comparison provider changed during read-only comparison; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal,container,dirsBefore);
        }
    }
    NSDictionary *providerRefusal=[self recheckProviderMetadataForRecords:symbolRecords changedCode:@"SYMBOL_SET_SOURCE_CHANGED"];
    if (providerRefusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(providerRefusal,container,dirsBefore); }
    providerRefusal=[self recheckProviderDiscoveryForRecords:symbolRecords repositories:repositories kextfind:kextfind changedCode:@"SYMBOL_SET_SOURCE_CHANGED"];
    if (providerRefusal!=nil) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(providerRefusal,container,dirsBefore); }
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"SYMBOL_SET_REPORT_WRITE_FAILED",@"SYMBOL_SET_REPORT_DURABLE",@"compareSymbolSetsForConsumerAtAbsolutePath",[NSArray arrayWithObjects:container,reportPath,nil],[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",required,@"requiredSymbols",present,@"presentExact",missing,@"missingFromTarget",nil]);
    NSMutableDictionary *prov=[NSMutableDictionary dictionaryWithObjectsAndKeys:consumer,@"consumerPath",consumerHashBefore,@"consumerSHA256",target,@"targetProviderPath",targetHashBefore,@"targetProviderSHA256",comparisons,@"comparisonProviderPaths",repositories,@"repositoryPaths",required,@"requiredSymbols",present,@"presentExact",missing,@"missingFromTarget",comparisonSummaries,@"comparisonProviders",symbolRecords,@"symbolRecords",@"SYMBOL_SET_DIFFERENCE_ONLY_ALIAS_SEMANTICS_NOT_PROVEN",@"analysisStatus",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",reportPath,@"reportWorkspaceAbsolutePath",[reportIdentity objectForKey:@"sha256"],@"reportSHA256",[NSDate date],@"analysedAt",nil]; if (consumerBundle!=nil) [prov setObject:consumerBundle forKey:@"consumerBundlePath"];
    if (!PCDurableWriteObject(prov, provPath)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"SYMBOL_SET_PROVENANCE_FAILED", @"SYMBOL_SET_PROVENANCE_DURABLE", PCBLEXStage(@"compareSymbolSetsForConsumerAtAbsolutePath"), @"Could not persist comparison provenance."), container, dirsBefore); } return PCBLEXOK(@"binary_lab_compare_symbol_sets",prov);
}

- (NSDictionary *)compareKextAtAbsolutePath:(NSString *)leftKextAbsolutePath
                       withKextAtAbsolutePath:(NSString *)rightKextAbsolutePath
{
    NSString *error=nil,*leftBundle=nil,*rightBundle=nil,*leftPlistPath=nil,*rightPlistPath=nil; NSDictionary *leftInfo=nil,*rightInfo=nil;
    /* R2: a bad kext path is the model's INPUT (as every sibling *_KEXT_INVALID), never its CHOICE; F-READ: a plist read that failed
     * or changed under us is routed by the shared split. */
    PCBLEXHashFailure leftReadFailure=PCBLEXHashFailureNone, rightReadFailure=PCBLEXHashFailureNone;
    NSString *leftExe=[self resolvedMachOPathAtAbsolutePath:leftKextAbsolutePath bundlePath:&leftBundle bundleInfo:&leftInfo bundleInfoPath:&leftPlistPath readFailure:&leftReadFailure error:&error]; if (leftExe==nil||leftBundle==nil) return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_LEFT_INVALID", PC_DISP_MODEL_OBLIGATION, (leftExe==nil ? leftReadFailure : PCBLEXHashFailureNotRegular), leftKextAbsolutePath, (error!=nil?error:@"Left input must be a readable kext bundle."));
    NSString *rightExe=[self resolvedMachOPathAtAbsolutePath:rightKextAbsolutePath bundlePath:&rightBundle bundleInfo:&rightInfo bundleInfoPath:&rightPlistPath readFailure:&rightReadFailure error:&error]; if (rightExe==nil||rightBundle==nil) return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_RIGHT_INVALID", PC_DISP_MODEL_OBLIGATION, (rightExe==nil ? rightReadFailure : PCBLEXHashFailureNotRegular), rightKextAbsolutePath, (error!=nil?error:@"Right input must be a readable kext bundle."));
    NSString *nm=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/nm",@"/Developer/usr/bin/nm",nil]], *otool=[self firstExecutablePathFromCandidates:[NSArray arrayWithObjects:@"/usr/bin/otool",@"/Developer/usr/bin/otool",nil]]; if ([nm length]==0U||[otool length]==0U) return PCBLEXEnvironmentRefusal(@"KEXT_COMPARE_REQUIRED_TOOL_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"Leopard-compatible nm and otool are required.", nil);
    PCBLEXHashFailure leftHashFailure=PCBLEXHashFailureNone, rightHashFailure=PCBLEXHashFailureNone, leftPlistHashFailure=PCBLEXHashFailureNone, rightPlistHashFailure=PCBLEXHashFailureNone;
    NSString *leftHash=[self sha256ForRegularFileAtPath:leftExe failure:&leftHashFailure],*rightHash=[self sha256ForRegularFileAtPath:rightExe failure:&rightHashFailure],*leftPlistHash=[self sha256ForRegularFileAtPath:leftPlistPath failure:&leftPlistHashFailure],*rightPlistHash=[self sha256ForRegularFileAtPath:rightPlistPath failure:&rightPlistHashFailure];
    /* A comparison describes additions and removals on the right relative to the left. */
    if (![leftHash isKindOfClass:[NSString class]] || [leftHash length] != 64U ||
        ![rightHash isKindOfClass:[NSString class]] || [rightHash length] != 64U ||
        ![leftPlistHash isKindOfClass:[NSString class]] || [leftPlistHash length] != 64U ||
        ![rightPlistHash isKindOfClass:[NSString class]] || [rightPlistHash length] != 64U) {
        NSString *hashMessage=@"Both kext executables and Info.plists must be fingerprintable before comparison.";
        if ([leftHash length] != 64U) return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_INPUT_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, leftHashFailure, leftExe, hashMessage);
        if ([rightHash length] != 64U) return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_INPUT_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, rightHashFailure, rightExe, hashMessage);
        if ([leftPlistHash length] != 64U) return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_INPUT_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, leftPlistHashFailure, leftPlistPath, hashMessage);
        return PCBLEXHashFailureRefusal(@"KEXT_COMPARE_INPUT_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, rightPlistHashFailure, rightPlistPath, hashMessage);
    }
    {   /* G5C16 rule NM */
        NSDictionary *notPPC=PCBLEXRequirePowerPCSlice(leftExe,@"left kext executable");
        if (notPPC==nil) notPPC=PCBLEXRequirePowerPCSlice(rightExe,@"right kext executable");
        if (notPPC!=nil) return notPPC;
    }
    NSString *leftSpecimen=[NSString stringWithFormat:@"%@:%@",leftHash,leftPlistHash];
    NSString *rightSpecimen=[NSString stringWithFormat:@"%@:%@",rightHash,rightPlistHash];
    NSString *analysisFingerprint=PCBLEXHashString([NSString stringWithFormat:
        @"KEXT_COMPARE_SCIENCE_V3|LEFT=%@|RIGHT=%@", leftSpecimen, rightSpecimen]);
    /* G5C16 amend-contract §8.2 row 24: Debug-only fault point for the unreachable O-12 invariant. */
    if (PC_FAULT_FAILS("G5C16.HOST.KEXT_COMPARE_FINGERPRINT") || ![analysisFingerprint isKindOfClass:[NSString class]] || [analysisFingerprint length] != 64U)
        return PCBLEXHostFault(@"KEXT_COMPARE_SCIENCE_FINGERPRINT_FAILED", @"KEXT_COMPARE_IDENTITY_COMPUTABLE", PCBLEXStage(@"compareKextAtAbsolutePath"), @"Pantheon Code could not derive the stable scientific identity for this kext comparison.");
    NSMutableString *report=[NSMutableString stringWithFormat:@"Pantheon Code — Kext Structural Comparison\nCreated: %@\nLEFT: %@\nRIGHT: %@\nBoundary: READ_ONLY_STRUCTURAL_COMPARISON_SEMANTIC_EQUIVALENCE_NOT_ASSUMED\n",[NSDate date],leftBundle,rightBundle];
    NSDictionary *lu=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",leftExe,nil] operation:@"kext_compare_left_undefined" subject:[leftExe lastPathComponent] timeout:60.0]; [self appendTaskResult:lu title:@"LEFT UNDEFINED SYMBOLS" toReport:report]; NSDictionary *ru=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-u",rightExe,nil] operation:@"kext_compare_right_undefined" subject:[rightExe lastPathComponent] timeout:60.0]; [self appendTaskResult:ru title:@"RIGHT UNDEFINED SYMBOLS" toReport:report]; NSDictionary *lg=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",leftExe,nil] operation:@"kext_compare_left_globals" subject:[leftExe lastPathComponent] timeout:60.0]; [self appendTaskResult:lg title:@"LEFT GLOBAL SYMBOLS" toReport:report]; NSDictionary *rg=[self runTaskAtPath:nm arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-g",rightExe,nil] operation:@"kext_compare_right_globals" subject:[rightExe lastPathComponent] timeout:60.0]; [self appendTaskResult:rg title:@"RIGHT GLOBAL SYMBOLS" toReport:report]; NSDictionary *ll=[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-l",leftExe,nil] operation:@"kext_compare_left_load_commands" subject:[leftExe lastPathComponent] timeout:60.0]; [self appendTaskResult:ll title:@"LEFT MACH-O LOAD STRUCTURE" toReport:report]; NSDictionary *rl=[self runTaskAtPath:otool arguments:[NSArray arrayWithObjects:@"-arch",@"ppc",@"-l",rightExe,nil] operation:@"kext_compare_right_load_commands" subject:[rightExe lastPathComponent] timeout:60.0]; [self appendTaskResult:rl title:@"RIGHT MACH-O LOAD STRUCTURE" toReport:report];
    id leftLibsRaw=[leftInfo objectForKey:@"OSBundleLibraries"], rightLibsRaw=[rightInfo objectForKey:@"OSBundleLibraries"]; NSDictionary *leftLibs=([leftLibsRaw isKindOfClass:[NSDictionary class]]?leftLibsRaw:[NSDictionary dictionary]), *rightLibs=([rightLibsRaw isKindOfClass:[NSDictionary class]]?rightLibsRaw:[NSDictionary dictionary]); NSArray *leftDepKeys=PCBLEXSortedUniqueStrings([leftLibs allKeys]), *rightDepKeys=PCBLEXSortedUniqueStrings([rightLibs allKeys]); NSMutableArray *versionChanges=[NSMutableArray array]; NSArray *commonDeps=PCBLEXStringSetIntersection(leftDepKeys,rightDepKeys); NSEnumerator *de=[commonDeps objectEnumerator]; NSString *dep=nil; while ((dep=[de nextObject])!=nil) { id lv=[leftLibs objectForKey:dep],rv=[rightLibs objectForKey:dep]; if ((lv!=nil||rv!=nil)&&![lv isEqual:rv]) [versionChanges addObject:[NSDictionary dictionaryWithObjectsAndKeys:dep,@"bundle_identifier",(lv!=nil?lv:@""),@"left_version",(rv!=nil?rv:@""),@"right_version",nil]]; }
    NSArray *leftU=PCBLEXSymbolInventoryFromTask(lu),*rightU=PCBLEXSymbolInventoryFromTask(ru); NSArray *leftGAll=PCBLEXSymbolInventoryFromTask(lg),*rightGAll=PCBLEXSymbolInventoryFromTask(rg);
    if (leftU==nil || leftGAll==nil) return PCBLEXNMFailureRefusal(@"KEXT_COMPARE_LEFT_INVENTORY_FAILED", PCBLEXFailedTaskOf(lu,lg), leftExe, @"nm could not inventory the left kext's PPC symbols; no symbol difference was measured.");
    if (rightU==nil || rightGAll==nil) return PCBLEXNMFailureRefusal(@"KEXT_COMPARE_RIGHT_INVENTORY_FAILED", PCBLEXFailedTaskOf(ru,rg), rightExe, @"nm could not inventory the right kext's PPC symbols; no symbol difference was measured.");
    BOOL structureAvailable=(PCBLEXTaskSucceeded(ll) && PCBLEXTaskSucceeded(rl)); NSArray *leftG=PCBLEXStringSetDifference(leftGAll,leftU),*rightG=PCBLEXStringSetDifference(rightGAll,rightU),*leftStructure=(structureAvailable?PCBLEXSegmentSectionNamesFromLoadText(PCBLEXTaskText(ll)):[NSArray array]),*rightStructure=(structureAvailable?PCBLEXSegmentSectionNamesFromLoadText(PCBLEXTaskText(rl)):[NSArray array]); NSDictionary *leftAttrs=[[NSFileManager defaultManager] attributesOfItemAtPath:leftExe error:NULL],*rightAttrs=[[NSFileManager defaultManager] attributesOfItemAtPath:rightExe error:NULL];
    [report appendFormat:@"\nSTRUCTURED SUMMARY\nDEPENDENCIES_ADDED_ON_RIGHT=%@\nDEPENDENCIES_REMOVED_ON_RIGHT=%@\nDEPENDENCY_VERSION_CHANGES=%@\nUNDEFINED_ADDED_ON_RIGHT=%@\nUNDEFINED_REMOVED_ON_RIGHT=%@\nGLOBALS_ADDED_ON_RIGHT=%@\nGLOBALS_REMOVED_ON_RIGHT=%@\nMACHO_STRUCTURE_ADDED_ON_RIGHT=%@\nMACHO_STRUCTURE_REMOVED_ON_RIGHT=%@\nPRIVATE_KPI_LEFT=%@\nPRIVATE_KPI_RIGHT=%@\n",PCBLEXStringSetDifference(rightDepKeys,leftDepKeys),PCBLEXStringSetDifference(leftDepKeys,rightDepKeys),versionChanges,PCBLEXStringSetDifference(rightU,leftU),PCBLEXStringSetDifference(leftU,rightU),PCBLEXStringSetDifference(rightG,leftG),PCBLEXStringSetDifference(leftG,rightG),PCBLEXStringSetDifference(rightStructure,leftStructure),PCBLEXStringSetDifference(leftStructure,rightStructure),([leftLibs objectForKey:@"com.apple.kpi.private"]!=nil?@"YES":@"NO"),([rightLibs objectForKey:@"com.apple.kpi.private"]!=nil?@"YES":@"NO")];
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *root=[self safeExternalEvidenceRoot:&error]; if (root==nil) return PCBLEXHostFault(@"KEXT_COMPARE_DESTINATION_INVALID", @"KEXT_COMPARE_DESTINATION_VALID", PCBLEXStage(@"compareKextAtAbsolutePath"), error); NSString *analysisRoot=PCBLEXOwnedDirectoryChild(root,@"KextComparisons",YES); if (analysisRoot==nil) return PCBLEXHostFault(@"KEXT_COMPARE_DESTINATION_CREATE_FAILED", @"KEXT_COMPARE_DESTINATION_CREATABLE", PCBLEXStage(@"compareKextAtAbsolutePath"), @"Could not create KextComparisons."); NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"COMPARE"); if (container==nil) return PCBLEXOutputMintFault(@"KEXT_COMPARE_DESTINATION_CREATE_FAILED", @"KEXT_COMPARE_DESTINATION_CREATABLE", PCBLEXStage(@"compareKextAtAbsolutePath"), @"Could not create an owned comparison container."); NSString *reportPath=[container stringByAppendingPathComponent:@"kext-structural-comparison.txt"],*provPath=[container stringByAppendingPathComponent:@"provenance.plist"]; if (!PCDurableWriteString(report, reportPath, NSUTF8StringEncoding, NULL)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_COMPARE_REPORT_WRITE_FAILED", @"KEXT_COMPARE_REPORT_DURABLE", PCBLEXStage(@"compareKextAtAbsolutePath"), @"Could not retain kext comparison report."), container, dirsBefore); }
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    NSString *reportHash=[reportIdentity objectForKey:@"sha256"];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"KEXT_COMPARE_REPORT_HASH_FAILED",@"KEXT_COMPARE_REPORT_HASHABLE",@"compareKextAtAbsolutePath",[NSArray arrayWithObjects:container,reportPath,nil],[NSDictionary dictionaryWithObjectsAndKeys:report,@"report_text",PCBLEXStringSetDifference(rightDepKeys,leftDepKeys),@"dependenciesAdded",PCBLEXStringSetDifference(leftDepKeys,rightDepKeys),@"dependenciesRemoved",PCBLEXStringSetDifference(rightU,leftU),@"undefinedAdded",PCBLEXStringSetDifference(leftU,rightU),@"undefinedRemoved",[NSNumber numberWithBool:structureAvailable],@"structureAvailable",nil]);
    NSArray *followOnTools=[NSArray arrayWithObjects:
        @"binary_lab_analyze_kext_symbol_usage",
        @"binary_lab_compare_symbol_sets",
        @"binary_lab_compare_ppc_code_semantics",nil];
    NSDictionary *semanticAvenue=[NSDictionary dictionaryWithObjectsAndKeys:
        @"KEXT_SEMANTIC_CORRESPONDENCE",@"avenueCode",
        @"Determine whether the structurally different PPC kext implementations are semantically correspondent before treating structural divergence as dispositive.",@"question",
        @"Resolve the semantic/correspondence boundary using retained local specimens and read-only analysis; do not infer equivalence or non-equivalence from structure alone.",@"resolutionObjective",
        @"This comparison is intentionally structural-only. Its result leaves a material local semantic/correspondence question open until dispositive retained evidence resolves or supersedes that question.",@"rationale",
        followOnTools,@"suggestedTools",nil];
    NSMutableDictionary *prov=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        leftBundle,@"leftKextPath",rightBundle,@"rightKextPath",leftExe,@"leftExecutablePath",rightExe,@"rightExecutablePath",
        (leftHash!=nil?leftHash:@""),@"leftExecutableSHA256",(rightHash!=nil?rightHash:@""),@"rightExecutableSHA256",
        (leftPlistHash!=nil?leftPlistHash:@""),@"leftInfoPlistSHA256",(rightPlistHash!=nil?rightPlistHash:@""),@"rightInfoPlistSHA256",
        ([leftInfo objectForKey:@"CFBundleIdentifier"]!=nil?[leftInfo objectForKey:@"CFBundleIdentifier"]:@""),@"leftBundleIdentifier",
        ([rightInfo objectForKey:@"CFBundleIdentifier"]!=nil?[rightInfo objectForKey:@"CFBundleIdentifier"]:@""),@"rightBundleIdentifier",
        ([leftInfo objectForKey:@"CFBundleVersion"]!=nil?[leftInfo objectForKey:@"CFBundleVersion"]:@""),@"leftBundleVersion",
        ([rightInfo objectForKey:@"CFBundleVersion"]!=nil?[rightInfo objectForKey:@"CFBundleVersion"]:@""),@"rightBundleVersion",
        leftLibs,@"leftOSBundleLibraries",rightLibs,@"rightOSBundleLibraries",
        PCBLEXStringSetDifference(rightDepKeys,leftDepKeys),@"dependenciesAddedOnRight",
        PCBLEXStringSetDifference(leftDepKeys,rightDepKeys),@"dependenciesRemovedOnRight",versionChanges,@"dependencyVersionChanges",
        PCBLEXStringSetDifference(rightU,leftU),@"undefinedSymbolsAddedOnRight",PCBLEXStringSetDifference(leftU,rightU),@"undefinedSymbolsRemovedOnRight",
        PCBLEXStringSetDifference(rightG,leftG),@"globalSymbolsAddedOnRight",PCBLEXStringSetDifference(leftG,rightG),@"globalSymbolsRemovedOnRight",
        PCBLEXStringSetDifference(rightStructure,leftStructure),@"machoStructureAddedOnRight",PCBLEXStringSetDifference(leftStructure,rightStructure),@"machoStructureRemovedOnRight",
        @"KEXT_STRUCTURAL_COMPARISON_ONLY_SEMANTIC_EQUIVALENCE_NOT_PROVEN",@"analysisStatus",
        [NSNumber numberWithBool:structureAvailable],@"machoStructureComparisonAvailable",
        followOnTools,@"recommendedFollowOnTools",
        analysisFingerprint,@"analysisResultFingerprint",
        [NSArray arrayWithObject:semanticAvenue],@"unresolvedAvenues",
        reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",[NSDate date],@"analysedAt",nil];
    if ([leftAttrs objectForKey:NSFileSize]!=nil) [prov setObject:[leftAttrs objectForKey:NSFileSize] forKey:@"leftExecutableSize"];
    if ([rightAttrs objectForKey:NSFileSize]!=nil) [prov setObject:[rightAttrs objectForKey:NSFileSize] forKey:@"rightExecutableSize"];
    NSArray *sourcePaths=[NSArray arrayWithObjects:leftExe,rightExe,leftPlistPath,rightPlistPath,nil];
    NSArray *sourceHashes=[NSArray arrayWithObjects:leftHash,rightHash,leftPlistHash,rightPlistHash,nil];
    NSUInteger sourceIndex=0;
    for (sourceIndex=0; sourceIndex<[sourcePaths count]; sourceIndex++) {
        NSString *sourcePath=[sourcePaths objectAtIndex:sourceIndex];
        PCBLEXHashFailure afterFailure=PCBLEXHashFailureNone;
        NSString *afterHash=[self sha256ForRegularFileAtPath:sourcePath failure:&afterFailure];
        NSDictionary *refusal=PCBLEXSourceRecheckRefusal([sourceHashes objectAtIndex:sourceIndex],afterHash,afterFailure,sourcePath,@"KEXT_COMPARE_SOURCE_CHANGED",@"A source kext changed during read-only comparison; derived evidence was discarded.");
        if (refusal!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved(refusal, container, dirsBefore);
        }
    }
    if (!PCDurableWriteObject(prov, provPath)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"KEXT_COMPARE_PROVENANCE_FAILED", @"KEXT_COMPARE_PROVENANCE_DURABLE", PCBLEXStage(@"compareKextAtAbsolutePath"), @"Could not persist kext comparison provenance."), container, dirsBefore); } return PCBLEXOK(@"binary_lab_compare_kexts",prov);
}

- (NSDictionary *)infoForAbsolutePath:(NSString *)absolutePath
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"EXTERNAL_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:[self basicInfoForCanonicalPath:canonical isDirectory:isDirectory]];
    [payload setObject:absolutePath forKey:@"requested_path"];
    return PCBLEXOK(@"binary_lab_external_info", payload);
}

- (NSDictionary *)reconstructDyldSharedCacheImageAtAbsolutePath:(NSString *)absolutePath
                                                   imagePath:(NSString *)imagePath
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil)
        return PCBLEXModelRefusal(@"DYLD_CACHE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory)
        return PCBLEXModelRefusal(@"DYLD_CACHE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length] == 0 || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_CACHE_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_reconstruct_dyld_cache_image requires the exact absolute image install path stored in the cache.");

    PCBLEXHashFailure sourceHashFailure=PCBLEXHashFailureNone; NSString *sourceHash=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashFailure];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHash length] == 0)
        return PCBLEXHashFailureRefusal(@"DYLD_CACHE_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashFailure, canonical, @"The shared-cache source could not be SHA-256 hashed before reconstruction.");

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil)
        return PCBLEXHostFault(@"DYLD_CACHE_DESTINATION_INVALID", @"DYLD_CACHE_DESTINATION_VALID", PCBLEXStage(@"reconstructDyldSharedCacheImageAtAbsolutePath"), error);
    NSString *reconstructionRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheReconstructions",YES);
    if (reconstructionRoot == nil)
        return PCBLEXHostFault(@"DYLD_CACHE_DESTINATION_CREATE_FAILED", @"DYLD_CACHE_DESTINATION_CREATABLE", PCBLEXStage(@"reconstructDyldSharedCacheImageAtAbsolutePath"), @"Could not create an owned reconstruction directory.");

    NSString *container = PCBLEXMintOwnedOutputContainer(reconstructionRoot,@"RECONOUT");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_CACHE_DESTINATION_CREATE_FAILED", @"DYLD_CACHE_DESTINATION_CREATABLE", PCBLEXStage(@"reconstructDyldSharedCacheImageAtAbsolutePath"), @"Could not create an owned reconstruction container.");

    NSString *baseName = [imagePath lastPathComponent];
    if ([baseName length] == 0 || [baseName isEqualToString:@"/"])
        baseName = @"cached-image";
    NSString *outputPath = [container stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.structural.macho", baseName]];
    NSString *reportPath = [container stringByAppendingPathComponent:@"reconstruction-report.txt"];
    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];

    PCDyldSharedCacheReconstructionResult reconstruction;
    memset(&reconstruction, 0, sizeof(reconstruction));
    int status = PCDyldSharedCacheReconstructImage(
        [canonical fileSystemRepresentation],
        [imagePath fileSystemRepresentation],
        [outputPath fileSystemRepresentation],
        [reportPath fileSystemRepresentation],
        &reconstruction);
    if (status != 0) {
        NSString *message = ([NSString stringWithUTF8String:reconstruction.errorMessage] != nil
            ? [NSString stringWithUTF8String:reconstruction.errorMessage]
            : @"Dyld shared-cache structural reconstruction failed.");
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(reconstruction.failureClass, @"DYLD_CACHE_RECONSTRUCTION_FAILED", @"DYLD_CACHE_PROVENANCE_FAILED", message, container), container, dirsBefore);
    }

    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    BOOL sourceRecheckCancelled=NO;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure cancelled:&sourceRecheckCancelled];
    if (sourceRecheckCancelled || [self externalEvidenceCancellationRequested]) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED",PC_DISP_SCIENTIFIC,@"The reconstruction was cancelled during its source recheck.",nil),container,dirsBefore);
    }
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHash,sourceHashAfter,sourceRecheckFailure,canonical,
        @"EXTERNAL_SPECIMEN_UNSTABLE",@"The shared-cache source changed during reconstruction; derived output was discarded.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }

    NSString *outputHash = [self sha256ForRegularFileAtPath:outputPath failure:NULL];
    if ([outputHash length] == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_CACHE_RECONSTRUCTION_HASH_FAILED", @"DYLD_CACHE_RECONSTRUCTION_HASHABLE", PCBLEXStage(@"reconstructDyldSharedCacheImageAtAbsolutePath"), @"Reconstruction completed but its workspace artifacts could not be SHA-256 hashed."), container, dirsBefore);
    }
    NSDictionary *reportIdentity=[self retainedReportIdentityAtPath:reportPath];
    NSString *reportHash=[reportIdentity objectForKey:@"sha256"];
    if (reportIdentity==nil) return PCBLEXReportIdentityFailure(@"DYLD_CACHE_RECONSTRUCTION_HASH_FAILED",@"DYLD_CACHE_RECONSTRUCTION_HASHABLE",@"reconstructDyldSharedCacheImageAtAbsolutePath",[NSArray arrayWithObjects:container,outputPath,reportPath,nil],
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:(reconstruction.structuralValid!=0)],@"structuralValid",
            [NSNumber numberWithBool:(reconstruction.standaloneValidated!=0)],@"standaloneValidated",[NSNumber numberWithBool:(reconstruction.cacheBigEndian!=0)],@"cacheBigEndian",
            ([NSString stringWithUTF8String:reconstruction.cacheMagic]?:@""),@"cacheMagic",[NSNumber numberWithUnsignedInt:reconstruction.mappingCount],@"mappingCount",
            [NSNumber numberWithUnsignedInt:reconstruction.imageCount],@"imageCount",[NSNumber numberWithUnsignedInt:reconstruction.cpuType],@"cpuType",
            [NSNumber numberWithUnsignedInt:reconstruction.cpuSubtype],@"cpuSubtype",[NSNumber numberWithUnsignedInt:reconstruction.fileType],@"fileType",
            [NSNumber numberWithUnsignedInt:reconstruction.commandCount],@"commandCount",[NSNumber numberWithUnsignedInt:reconstruction.commandBytes],@"commandBytes",
            [NSNumber numberWithUnsignedInt:reconstruction.segmentCount],@"segmentCount",[NSNumber numberWithUnsignedInt:reconstruction.unresolvedOffsetCount],@"unresolvedLinkeditOffsetCount",
            [NSNumber numberWithUnsignedInt:reconstruction.unresolvedSectionOffsetCount],@"unresolvedSectionOffsetCount",[NSNumber numberWithUnsignedLongLong:reconstruction.imageAddress],@"imageAddress",
            [NSNumber numberWithUnsignedLongLong:reconstruction.imageCacheOffset],@"imageCacheOffset",[NSNumber numberWithUnsignedLongLong:reconstruction.outputSize],@"reconstructedSize",nil]);

    NSString *relativeOutput = [outputPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeOutput hasPrefix:@"/"]) relativeOutput = [relativeOutput substringFromIndex:1];
    NSString *relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];

    NSString *cacheMagic = [NSString stringWithUTF8String:reconstruction.cacheMagic];
    if (cacheMagic == nil) cacheMagic = @"";
    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath, @"requestedSourcePath",
        canonical, @"canonicalSourcePath",
        sourceHash, @"sourceSHA256",
        imagePath, @"imagePath",
        @"DYLD_SHARED_CACHE_STRUCTURAL_RECONSTRUCTION", @"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED", @"trustClassification",
        @"STRUCTURAL_ONLY_NOT_STANDALONE", @"reconstructionStatus",
        [NSNumber numberWithBool:(reconstruction.structuralValid != 0)], @"structuralValid",
        [NSNumber numberWithBool:NO], @"standalone_validated",
        [NSNumber numberWithBool:NO], @"candidate_created",
        cacheMagic, @"cacheMagic",
        [NSNumber numberWithBool:(reconstruction.cacheBigEndian != 0)], @"cacheBigEndian",
        [NSNumber numberWithUnsignedInt:reconstruction.mappingCount], @"mappingCount",
        [NSNumber numberWithUnsignedInt:reconstruction.imageCount], @"imageCount",
        [NSNumber numberWithUnsignedInt:reconstruction.cpuType], @"cpuType",
        [NSNumber numberWithUnsignedInt:reconstruction.cpuSubtype], @"cpuSubtype",
        [NSNumber numberWithUnsignedInt:reconstruction.fileType], @"fileType",
        [NSNumber numberWithUnsignedInt:reconstruction.segmentCount], @"segmentCount",
        [NSNumber numberWithUnsignedInt:reconstruction.unresolvedOffsetCount], @"unresolvedLinkeditOffsetCount",
        [NSNumber numberWithUnsignedLongLong:reconstruction.imageAddress], @"imageAddress",
        [NSNumber numberWithUnsignedLongLong:reconstruction.imageCacheOffset], @"imageCacheOffset",
        [NSNumber numberWithUnsignedLongLong:reconstruction.outputSize], @"reconstructedSize",
        relativeOutput, @"reconstructedWorkspaceRelativePath",
        outputPath, @"reconstructedWorkspaceAbsolutePath",
        outputHash, @"reconstructedSHA256",
        relativeReport, @"reportWorkspaceRelativePath",
        reportPath, @"reportWorkspaceAbsolutePath",
        reportHash, @"reportSHA256",
        relativeProvenance, @"provenanceWorkspaceRelativePath",
        [NSDate date], @"reconstructedAt",
        nil];
    if ([sourceAttrs objectForKey:NSFileSize] != nil)
        [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];

    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_CACHE_PROVENANCE_FAILED", @"DYLD_CACHE_PROVENANCE_DURABLE", PCBLEXStage(@"reconstructDyldSharedCacheImageAtAbsolutePath"), @"Structural reconstruction completed but provenance could not be persisted."), container, dirsBefore);
    }

    return PCBLEXOK(@"binary_lab_reconstruct_dyld_cache_image", provenance);
}


- (NSDictionary *)materializeDyldSharedCacheStandaloneImageAtAbsolutePath:(NSString *)absolutePath
                                                             imagePath:(NSString *)imagePath
{
    BOOL isDirectory=NO;
    NSString *error=nil;
    NSString *canonical=[self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical==nil) return PCBLEXModelRefusal(@"DYLD_STANDALONE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory) return PCBLEXModelRefusal(@"DYLD_STANDALONE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length]==0U || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_STANDALONE_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_materialize_dyld_cache_standalone requires the exact absolute image install path stored in the cache.");

    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];
    NSDictionary *sourceAttrs=[[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHashBefore length]!=64U)
        return PCBLEXHashFailureRefusal(@"DYLD_STANDALONE_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The source cache could not be SHA-256 hashed before standalone materialization.");

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot=[self safeExternalEvidenceRoot:&error];
    if (evidenceRoot==nil) return PCBLEXHostFault(@"DYLD_STANDALONE_DESTINATION_INVALID", @"DYLD_STANDALONE_DESTINATION_VALID", PCBLEXStage(@"materializeDyldSharedCacheStandaloneImageAtAbsolutePath"), error);
    NSString *materializationRoot=PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheStandaloneMaterializations",YES);
    if (materializationRoot==nil) return PCBLEXHostFault(@"DYLD_STANDALONE_DESTINATION_CREATE_FAILED", @"DYLD_STANDALONE_DESTINATION_CREATABLE", PCBLEXStage(@"materializeDyldSharedCacheStandaloneImageAtAbsolutePath"), @"Could not create an owned standalone-materialization directory.");
    NSString *container = PCBLEXMintOwnedOutputContainer(materializationRoot,@"STANDALONE");
    if (container==nil) return PCBLEXOutputMintFault(@"DYLD_STANDALONE_DESTINATION_CREATE_FAILED", @"DYLD_STANDALONE_DESTINATION_CREATABLE", PCBLEXStage(@"materializeDyldSharedCacheStandaloneImageAtAbsolutePath"), @"Could not create an owned standalone-materialization container.");

    NSString *baseName=[imagePath lastPathComponent];
    if ([baseName length]==0U || [baseName isEqualToString:@"/"]) baseName=@"cached-image";
    NSString *outputPath=[container stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.standalone-analysis.macho",baseName]];
    NSString *reportPath=[container stringByAppendingPathComponent:@"standalone-materialization-report.txt"];
    NSString *provenancePath=[container stringByAppendingPathComponent:@"provenance.plist"];

    PCDyldSharedCacheStandaloneMaterializationResult materialization;
    memset(&materialization,0,sizeof(materialization));
    int status=PCDyldSharedCacheMaterializeStandaloneImage([canonical fileSystemRepresentation],
        [imagePath fileSystemRepresentation],[outputPath fileSystemRepresentation],
        [reportPath fileSystemRepresentation],&materialization);
    if (status!=0 || !materialization.materializationValid || !materialization.standaloneValidated) {
        NSString *message=([NSString stringWithUTF8String:materialization.errorMessage]!=nil
            ? [NSString stringWithUTF8String:materialization.errorMessage]
            : @"Validated standalone analysis materialization failed closed.");
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(materialization.failureClass, @"DYLD_STANDALONE_MATERIALIZATION_FAILED", @"DYLD_STANDALONE_PROVENANCE_FAILED", message, container), container, dirsBefore);
    }

    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_STANDALONE_SOURCE_CHANGED",@"The source dyld cache changed during materialization; all derived output was discarded.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }
    NSString *outputHash=[self sha256ForRegularFileAtPath:outputPath failure:NULL];
    NSString *reportHash=[self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([outputHash length]!=64U || [reportHash length]!=64U) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_STANDALONE_OUTPUT_HASH_FAILED", @"DYLD_STANDALONE_OUTPUT_HASHABLE", PCBLEXStage(@"materializeDyldSharedCacheStandaloneImageAtAbsolutePath"), @"Standalone materialization completed but its retained artifacts could not be independently hashed."), container, dirsBefore);
    }

    NSString *relativeOutput=[outputPath substringFromIndex:[_workspaceRoot length]];
    while([relativeOutput hasPrefix:@"/"]) relativeOutput=[relativeOutput substringFromIndex:1];
    NSString *relativeReport=[reportPath substringFromIndex:[_workspaceRoot length]];
    while([relativeReport hasPrefix:@"/"]) relativeReport=[relativeReport substringFromIndex:1];
    NSString *relativeProvenance=[provenancePath substringFromIndex:[_workspaceRoot length]];
    while([relativeProvenance hasPrefix:@"/"]) relativeProvenance=[relativeProvenance substringFromIndex:1];

    NSMutableDictionary *provenance=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath,@"requestedSourcePath",canonical,@"canonicalSourcePath",sourceHashBefore,@"sourceSHA256",
        imagePath,@"imagePath",@"DYLD_SHARED_CACHE_STANDALONE_ANALYSIS_IMAGE",@"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",
        @"STANDALONE_ANALYSIS_VALIDATED",@"materializationStatus",
        [NSNumber numberWithBool:YES],@"standaloneValidated",
        [NSNumber numberWithBool:NO],@"runtimeLoadValidated",
        [NSNumber numberWithBool:NO],@"installable",
        [NSNumber numberWithBool:NO],@"candidate_created",
        @"NOT_INSTALLABLE_NOT_A_REPAIR_CANDIDATE",@"safetyBoundary",
        [NSNumber numberWithUnsignedInt:materialization.preservedRangeCount],@"preservedRangeCount",
        [NSNumber numberWithUnsignedInt:materialization.rewriteCount],@"rewriteCount",
        [NSNumber numberWithUnsignedInt:materialization.unresolvedLinkeditReferenceCount],@"unresolvedLinkeditReferenceCount",
        [NSNumber numberWithUnsignedLongLong:(unsigned long long)materialization.unsupportedFixupCount],@"unsupportedFixupCount",
        [NSNumber numberWithUnsignedLongLong:materialization.outputSize],@"outputSize",
        relativeOutput,@"standaloneWorkspaceRelativePath",outputPath,@"standaloneWorkspaceAbsolutePath",outputHash,@"standaloneSHA256",
        relativeReport,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",
        relativeProvenance,@"provenanceWorkspaceRelativePath",[NSDate date],@"materializedAt",nil];
    if ([sourceAttrs objectForKey:NSFileSize]!=nil) [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];
    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_STANDALONE_PROVENANCE_FAILED", @"DYLD_STANDALONE_PROVENANCE_DURABLE", PCBLEXStage(@"materializeDyldSharedCacheStandaloneImageAtAbsolutePath"), @"Standalone analysis image was created but its provenance could not be persisted."), container, dirsBefore);
    }
    return PCBLEXOK(@"binary_lab_materialize_dyld_cache_standalone",provenance);
}

- (NSDictionary *)analyzeDyldSharedCacheLinkeditAtAbsolutePath:(NSString *)absolutePath
                                                        imagePath:(NSString *)imagePath
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil)
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory)
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length] == 0 || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_macho_linkedit requires the exact absolute image install path stored in the cache.");

    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHashBefore length] == 0)
        return PCBLEXHashFailureRefusal(@"DYLD_LINKEDIT_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The shared-cache source could not be SHA-256 hashed before LINKEDIT analysis.");

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil)
        return PCBLEXHostFault(@"DYLD_LINKEDIT_DESTINATION_INVALID", @"DYLD_LINKEDIT_DESTINATION_VALID", PCBLEXStage(@"analyzeDyldSharedCacheLinkeditAtAbsolutePath"), error);
    NSString *analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheLinkeditAnalyses",YES);
    if (analysisRoot == nil)
        return PCBLEXHostFault(@"DYLD_LINKEDIT_DESTINATION_CREATE_FAILED", @"DYLD_LINKEDIT_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheLinkeditAtAbsolutePath"), @"Could not create an owned linkedit-analysis directory.");

    NSString *container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_LINKEDIT_DESTINATION_CREATE_FAILED", @"DYLD_LINKEDIT_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheLinkeditAtAbsolutePath"), @"Could not create an owned linkedit-analysis container.");

    NSString *reportPath = [container stringByAppendingPathComponent:@"linkedit-analysis.txt"];
    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];

    PCDyldSharedCacheLinkeditAnalysisResult analysis;
    memset(&analysis, 0, sizeof(analysis));
    int status = PCDyldSharedCacheAnalyzeLinkedit(
        [canonical fileSystemRepresentation],
        [imagePath fileSystemRepresentation],
        [reportPath fileSystemRepresentation],
        &analysis);
    if (status != 0) {
        NSString *message = ([NSString stringWithUTF8String:analysis.errorMessage] != nil
            ? [NSString stringWithUTF8String:analysis.errorMessage]
            : @"Dyld shared-cache LINKEDIT semantic analysis failed.");
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_LINKEDIT_ANALYSIS_FAILED", @"DYLD_LINKEDIT_PROVENANCE_FAILED", message, container), container, dirsBefore);
    }

    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_LINKEDIT_SOURCE_CHANGED",@"The shared-cache source hash changed across read-only LINKEDIT analysis; the derived report was discarded.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }

    NSString *reportHash = [self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([reportHash length] == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_LINKEDIT_REPORT_HASH_FAILED", @"DYLD_LINKEDIT_REPORT_HASHABLE", PCBLEXStage(@"analyzeDyldSharedCacheLinkeditAtAbsolutePath"), @"LINKEDIT analysis completed but its workspace report could not be SHA-256 hashed."), container, dirsBefore);
    }

    NSString *relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];

    NSString *cacheMagic = [NSString stringWithUTF8String:analysis.cacheMagic];
    if (cacheMagic == nil) cacheMagic = @"";
    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath, @"requestedSourcePath",
        canonical, @"canonicalSourcePath",
        sourceHashBefore, @"sourceSHA256",
        imagePath, @"imagePath",
        @"DYLD_SHARED_CACHE_PPC_LINKEDIT_SEMANTIC_ANALYSIS", @"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED", @"trustClassification",
        @"LINKEDIT_ANALYSIS_ONLY_NO_CANDIDATE", @"analysisStatus",
        [NSNumber numberWithBool:(analysis.analysisValid != 0)], @"analysisValid",
        [NSNumber numberWithBool:NO], @"candidate_created",
        [NSNumber numberWithBool:NO], @"sourceCacheModified",
        cacheMagic, @"cacheMagic",
        [NSNumber numberWithBool:(analysis.cacheBigEndian != 0)], @"cacheBigEndian",
        [NSNumber numberWithUnsignedInt:analysis.mappingCount], @"mappingCount",
        [NSNumber numberWithUnsignedInt:analysis.imageCount], @"imageCount",
        [NSNumber numberWithUnsignedInt:analysis.cpuType], @"cpuType",
        [NSNumber numberWithUnsignedInt:analysis.cpuSubtype], @"cpuSubtype",
        [NSNumber numberWithUnsignedInt:analysis.fileType], @"fileType",
        [NSNumber numberWithUnsignedInt:analysis.commandCount], @"commandCount",
        [NSNumber numberWithUnsignedInt:analysis.segmentCount], @"segmentCount",
        [NSNumber numberWithUnsignedInt:analysis.referenceCount], @"referenceCount",
        [NSNumber numberWithUnsignedInt:analysis.resolvedReferenceCount], @"resolvedReferenceCount",
        [NSNumber numberWithUnsignedInt:analysis.unresolvedReferenceCount], @"unresolvedReferenceCount",
        [NSNumber numberWithUnsignedInt:analysis.zeroReferenceCount], @"zeroReferenceCount",
        [NSNumber numberWithUnsignedInt:analysis.closureRangeCount], @"closureRangeCount",
        [NSNumber numberWithUnsignedLongLong:analysis.imageAddress], @"imageAddress",
        [NSNumber numberWithUnsignedLongLong:analysis.imageCacheOffset], @"imageCacheOffset",
        relativeReport, @"reportWorkspaceRelativePath",
        reportPath, @"reportWorkspaceAbsolutePath",
        reportHash, @"reportSHA256",
        relativeProvenance, @"provenanceWorkspaceRelativePath",
        [NSDate date], @"analysedAt",
        nil];
    if ([sourceAttrs objectForKey:NSFileSize] != nil)
        [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];

    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_LINKEDIT_PROVENANCE_FAILED", @"DYLD_LINKEDIT_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeDyldSharedCacheLinkeditAtAbsolutePath"), @"LINKEDIT analysis completed but provenance could not be persisted."), container, dirsBefore);
    }

    return PCBLEXOK(@"binary_lab_analyze_macho_linkedit", provenance);
}

- (NSDictionary *)planDyldSharedCacheStandaloneLinkeditAtAbsolutePath:(NSString *)absolutePath
                                                               imagePath:(NSString *)imagePath
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil)
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_PLAN_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory)
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_PLAN_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length] == 0 || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_LINKEDIT_PLAN_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_plan_macho_linkedit_standalone requires the exact absolute image install path stored in the cache.");

    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHashBefore length] == 0)
        return PCBLEXHashFailureRefusal(@"DYLD_LINKEDIT_PLAN_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The shared-cache source could not be SHA-256 hashed before standalone LINKEDIT planning.");

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil)
        return PCBLEXHostFault(@"DYLD_LINKEDIT_PLAN_DESTINATION_INVALID", @"DYLD_LINKEDIT_PLAN_DESTINATION_VALID", PCBLEXStage(@"planDyldSharedCacheStandaloneLinkeditAtAbsolutePath"), error);
    NSString *analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheLinkeditStandalonePlans",YES);
    if (analysisRoot == nil)
        return PCBLEXHostFault(@"DYLD_LINKEDIT_PLAN_DESTINATION_CREATE_FAILED", @"DYLD_LINKEDIT_PLAN_DESTINATION_CREATABLE", PCBLEXStage(@"planDyldSharedCacheStandaloneLinkeditAtAbsolutePath"), @"Could not create an owned standalone-plan directory.");

    NSString *container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"PLANOUT");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_LINKEDIT_PLAN_DESTINATION_CREATE_FAILED", @"DYLD_LINKEDIT_PLAN_DESTINATION_CREATABLE", PCBLEXStage(@"planDyldSharedCacheStandaloneLinkeditAtAbsolutePath"), @"Could not create an owned standalone-plan container.");

    NSString *reportPath = [container stringByAppendingPathComponent:@"linkedit-standalone-plan.txt"];
    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];

    PCDyldSharedCacheStandaloneLinkeditPlanResult plan;
    memset(&plan, 0, sizeof(plan));
    int status = PCDyldSharedCachePlanStandaloneLinkedit(
        [canonical fileSystemRepresentation],
        [imagePath fileSystemRepresentation],
        [reportPath fileSystemRepresentation],
        &plan);
    if (status != 0) {
        NSString *message = ([NSString stringWithUTF8String:plan.errorMessage] != nil
            ? [NSString stringWithUTF8String:plan.errorMessage]
            : @"Dyld shared-cache standalone LINKEDIT planning failed.");
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(plan.failureClass, @"DYLD_LINKEDIT_PLAN_FAILED", @"DYLD_LINKEDIT_PLAN_PROVENANCE_FAILED", message, container), container, dirsBefore);
    }

    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_LINKEDIT_PLAN_SOURCE_CHANGED",@"The shared-cache source hash changed across read-only standalone LINKEDIT planning; the derived report was discarded.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }

    NSString *reportHash = [self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([reportHash length] == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_LINKEDIT_PLAN_REPORT_HASH_FAILED", @"DYLD_LINKEDIT_PLAN_REPORT_HASHABLE", PCBLEXStage(@"planDyldSharedCacheStandaloneLinkeditAtAbsolutePath"), @"Standalone LINKEDIT planning completed but its workspace report could not be SHA-256 hashed."), container, dirsBefore);
    }

    NSString *relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];

    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath, @"requestedSourcePath",
        canonical, @"canonicalSourcePath",
        sourceHashBefore, @"sourceSHA256",
        imagePath, @"imagePath",
        @"DYLD_SHARED_CACHE_PPC_LINKEDIT_STANDALONE_PLAN", @"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED", @"trustClassification",
        @"LINKEDIT_STANDALONE_PLAN_ONLY_NO_CANDIDATE", @"analysisStatus",
        [NSNumber numberWithBool:(plan.planValid != 0)], @"planValid",
        [NSNumber numberWithBool:(plan.packingComplete != 0)], @"packingComplete",
        [NSNumber numberWithBool:NO], @"candidate_created",
        [NSNumber numberWithBool:NO], @"sourceCacheModified",
        [NSNumber numberWithBool:(plan.cacheBigEndian != 0)], @"cacheBigEndian",
        [NSNumber numberWithUnsignedInt:plan.packingAlignment], @"packingAlignment",
        [NSNumber numberWithUnsignedInt:plan.sourceReferenceCount], @"sourceReferenceCount",
        [NSNumber numberWithUnsignedInt:plan.preservedRangeCount], @"preservedRangeCount",
        [NSNumber numberWithUnsignedInt:plan.omittedRangeCount], @"omittedRangeCount",
        [NSNumber numberWithUnsignedInt:plan.regeneratedRangeCount], @"regeneratedRangeCount",
        [NSNumber numberWithUnsignedInt:plan.rewriteCount], @"rewriteCount",
        [NSNumber numberWithUnsignedInt:plan.deferredRewriteCount], @"deferredRewriteCount",
        [NSNumber numberWithUnsignedInt:plan.unresolvedOtherCount], @"unresolvedOtherCount",
        [NSNumber numberWithUnsignedLongLong:plan.linkeditOutputBase], @"linkeditOutputBase",
        [NSNumber numberWithUnsignedLongLong:plan.packedDataEnd], @"packedDataEnd",
        relativeReport, @"reportWorkspaceRelativePath",
        reportPath, @"reportWorkspaceAbsolutePath",
        reportHash, @"reportSHA256",
        relativeProvenance, @"provenanceWorkspaceRelativePath",
        [NSDate date], @"analysedAt",
        nil];
    if ([sourceAttrs objectForKey:NSFileSize] != nil)
        [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];

    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_LINKEDIT_PLAN_PROVENANCE_FAILED", @"DYLD_LINKEDIT_PLAN_PROVENANCE_DURABLE", PCBLEXStage(@"planDyldSharedCacheStandaloneLinkeditAtAbsolutePath"), @"Standalone LINKEDIT planning completed but provenance could not be persisted."), container, dirsBefore);
    }

    return PCBLEXOK(@"binary_lab_plan_macho_linkedit_standalone", provenance);
}


- (NSDictionary *)analyzeDyldSharedCacheSymbolsAtAbsolutePath:(NSString *)absolutePath
                                                       imagePath:(NSString *)imagePath
{
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"DYLD_SYMBOL_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory) return PCBLEXModelRefusal(@"DYLD_SYMBOL_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length] == 0 || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_SYMBOL_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_macho_symbols requires the exact absolute image install path stored in the cache.");

    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHashBefore length] == 0) return PCBLEXHashFailureRefusal(@"DYLD_SYMBOL_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The shared-cache source could not be SHA-256 hashed before symbol analysis.");
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil) return PCBLEXHostFault(@"DYLD_SYMBOL_DESTINATION_INVALID", @"DYLD_SYMBOL_DESTINATION_VALID", PCBLEXStage(@"analyzeDyldSharedCacheSymbolsAtAbsolutePath"), error);
    NSString *analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheSymbolAnalyses",YES);
    if (analysisRoot == nil)
        return PCBLEXHostFault(@"DYLD_SYMBOL_DESTINATION_CREATE_FAILED", @"DYLD_SYMBOL_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheSymbolsAtAbsolutePath"), @"Could not create an owned symbol-analysis directory.");
    NSString *container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_SYMBOL_DESTINATION_CREATE_FAILED", @"DYLD_SYMBOL_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheSymbolsAtAbsolutePath"), @"Could not create an owned symbol-analysis container.");
    NSString *reportPath = [container stringByAppendingPathComponent:@"symbol-analysis.txt"];
    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];
    PCDyldSharedCacheSymbolAnalysisResult analysis; memset(&analysis, 0, sizeof(analysis));
    int status = PCDyldSharedCacheAnalyzeSymbols([canonical fileSystemRepresentation], [imagePath fileSystemRepresentation], [reportPath fileSystemRepresentation], &analysis);
    if (status != 0) {
        NSString *message = [NSString stringWithUTF8String:analysis.errorMessage];
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_SYMBOL_ANALYSIS_FAILED", @"DYLD_SYMBOL_PROVENANCE_FAILED", (message != nil ? message : @"PPC symbol analysis failed."), container), container, dirsBefore);
    }
    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_SYMBOL_SOURCE_CHANGED",@"The shared-cache source hash changed across read-only symbol analysis; the report was discarded.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }
    NSString *reportHash = [self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([reportHash length] == 0) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_SYMBOL_REPORT_HASH_FAILED", @"DYLD_SYMBOL_REPORT_HASHABLE", PCBLEXStage(@"analyzeDyldSharedCacheSymbolsAtAbsolutePath"), @"Symbol analysis report could not be hashed."), container, dirsBefore); }
    NSString *relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]]; while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]]; while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];
    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath,@"requestedSourcePath",canonical,@"canonicalSourcePath",sourceHashBefore,@"sourceSHA256",imagePath,@"imagePath",
        @"DYLD_SHARED_CACHE_PPC_SYMBOL_ANALYSIS",@"evidenceRole",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",
        @"SYMBOL_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",[NSNumber numberWithBool:(analysis.analysisValid != 0)],@"analysisValid",
        [NSNumber numberWithBool:NO],@"candidate_created",[NSNumber numberWithBool:NO],@"sourceCacheModified",
        [NSNumber numberWithUnsignedInt:analysis.symbolCount],@"symbolCount",[NSNumber numberWithUnsignedInt:analysis.validNameCount],@"validNameCount",
        [NSNumber numberWithUnsignedInt:analysis.invalidNameCount],@"invalidNameCount",[NSNumber numberWithUnsignedInt:analysis.localSymbolCount],@"localSymbolCount",
        [NSNumber numberWithUnsignedInt:analysis.externalDefinedCount],@"externalDefinedCount",[NSNumber numberWithUnsignedInt:analysis.undefinedCount],@"undefinedCount",
        [NSNumber numberWithUnsignedInt:analysis.unpartitionedCount],@"unpartitionedCount",
        [NSNumber numberWithUnsignedInt:analysis.indirectSymbolCount],@"indirectSymbolCount",[NSNumber numberWithUnsignedInt:analysis.indirectExternalCount],@"indirectExternalCount",
        [NSNumber numberWithUnsignedInt:analysis.indirectLocalCount],@"indirectLocalCount",[NSNumber numberWithUnsignedInt:analysis.indirectAbsoluteCount],@"indirectAbsoluteCount",[NSNumber numberWithUnsignedInt:analysis.indirectInvalidCount],@"indirectInvalidCount",
        [NSNumber numberWithBool:analysis.indirectSymbolsComplete],@"indirectSymbolsComplete",[NSNumber numberWithBool:analysis.cacheLocalSymbolsComplete],@"cacheLocalSymbolsComplete",
        [NSString stringWithUTF8String:analysis.indirectSymbolsLimitation],@"indirectSymbolsLimitation",[NSString stringWithUTF8String:analysis.cacheLocalSymbolsLimitation],@"cacheLocalSymbolsLimitation",
        [NSNumber numberWithBool:analysis.cacheLocalSymbolsPresent],@"cacheLocalSymbolsPresent",[NSNumber numberWithUnsignedInt:analysis.cacheLocalSymbolsEntryCount],@"cacheLocalSymbolsEntryCount",
        [NSNumber numberWithUnsignedInt:analysis.cacheLocalSymbolsAttributedCount],@"cacheLocalSymbolsAttributedCount",[NSNumber numberWithUnsignedInt:analysis.cacheLocalSymbolsValidNameCount],@"cacheLocalSymbolsValidNameCount",
        relativeReport,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",relativeProvenance,@"provenanceWorkspaceRelativePath",[NSDate date],@"analysedAt",nil];
    if ([sourceAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];
    if (!PCDurableWriteObject(provenance, provenancePath)) { [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_SYMBOL_PROVENANCE_FAILED", @"DYLD_SYMBOL_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeDyldSharedCacheSymbolsAtAbsolutePath"), @"Symbol analysis provenance could not be persisted."), container, dirsBefore); }
    return PCBLEXOK(@"binary_lab_analyze_macho_symbols", provenance);
}

- (NSDictionary *)analyzeDyldSharedCacheObjCUniquingAtAbsolutePath:(NSString *)absolutePath
                                                             imagePath:(NSString *)imagePath
{
    BOOL isDirectory = NO; NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"DYLD_OBJC_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory) return PCBLEXModelRefusal(@"DYLD_OBJC_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if (![imagePath isKindOfClass:[NSString class]] || [imagePath length] == 0 || ![imagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_OBJC_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_objc_uniquing requires the exact absolute image install path stored in the cache.");
    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    if ([sourceHashBefore length] == 0) return PCBLEXHashFailureRefusal(@"DYLD_OBJC_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The shared-cache source could not be hashed before Objective-C analysis.");
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error]; if (evidenceRoot == nil) return PCBLEXHostFault(@"DYLD_OBJC_DESTINATION_INVALID", @"DYLD_OBJC_DESTINATION_VALID", PCBLEXStage(@"analyzeDyldSharedCacheObjCUniquingAtAbsolutePath"), error);
    NSString *analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheObjCUniquingAnalyses",YES);
    if (analysisRoot == nil) return PCBLEXHostFault(@"DYLD_OBJC_DESTINATION_CREATE_FAILED", @"DYLD_OBJC_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheObjCUniquingAtAbsolutePath"), @"Could not create an owned Objective-C analysis directory.");
    NSString *container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container == nil) return PCBLEXOutputMintFault(@"DYLD_OBJC_DESTINATION_CREATE_FAILED", @"DYLD_OBJC_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheObjCUniquingAtAbsolutePath"), @"Could not create an owned Objective-C analysis container.");
    NSString *reportPath = [container stringByAppendingPathComponent:@"objc-uniquing-analysis.txt"]; NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];
    PCDyldSharedCacheObjCUniquingAnalysisResult analysis; memset(&analysis,0,sizeof(analysis));
    int status = PCDyldSharedCacheAnalyzeObjCUniquing([canonical fileSystemRepresentation],[imagePath fileSystemRepresentation],[reportPath fileSystemRepresentation],&analysis);
    if (status != 0) { NSString *message=[NSString stringWithUTF8String:analysis.errorMessage]; [[NSFileManager defaultManager] removeItemAtPath:container error:NULL]; return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_OBJC_ANALYSIS_FAILED", @"DYLD_OBJC_PROVENANCE_FAILED", (message!=nil?message:@"PPC Objective-C uniquing analysis failed."), container), container, dirsBefore); }
    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_OBJC_SOURCE_CHANGED",@"The source cache changed across read-only Objective-C analysis.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }
    NSString *reportHash=[self sha256ForRegularFileAtPath:reportPath failure:NULL]; if([reportHash length]==0){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_OBJC_REPORT_HASH_FAILED", @"DYLD_OBJC_REPORT_HASHABLE", PCBLEXStage(@"analyzeDyldSharedCacheObjCUniquingAtAbsolutePath"), @"Objective-C analysis report could not be hashed."), container, dirsBefore);}
    NSString *relativeReport=[reportPath substringFromIndex:[_workspaceRoot length]];while([relativeReport hasPrefix:@"/"])relativeReport=[relativeReport substringFromIndex:1];NSString *relativeProvenance=[provenancePath substringFromIndex:[_workspaceRoot length]];while([relativeProvenance hasPrefix:@"/"])relativeProvenance=[relativeProvenance substringFromIndex:1];
    NSMutableDictionary *provenance=[NSMutableDictionary dictionaryWithObjectsAndKeys:absolutePath,@"requestedSourcePath",canonical,@"canonicalSourcePath",sourceHashBefore,@"sourceSHA256",imagePath,@"imagePath",@"DYLD_SHARED_CACHE_PPC_OBJC_UNIQUING_ANALYSIS",@"evidenceRole",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",@"OBJC_UNIQUING_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",[NSNumber numberWithBool:(analysis.analysisValid!=0)],@"analysisValid",[NSNumber numberWithBool:NO],@"candidate_created",[NSNumber numberWithBool:NO],@"sourceCacheModified",[NSNumber numberWithUnsignedInt:analysis.objcSectionCount],@"objcSectionCount",[NSNumber numberWithUnsignedInt:analysis.pointerSlotCount],@"pointerSlotCount",[NSNumber numberWithUnsignedInt:analysis.cacheExternalPointerCount],@"cacheExternalPointerCount",[NSNumber numberWithUnsignedInt:analysis.provedUniquedPointerCount],@"provedUniquedPointerCount",[NSNumber numberWithUnsignedInt:analysis.structuredCandidatePointerCount],@"structuredCandidatePointerCount",relativeReport,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",relativeProvenance,@"provenanceWorkspaceRelativePath",[NSDate date],@"analysedAt",nil];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.pointerTableSectionCount] forKey:@"pointerTableSectionCount"];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.zeroPointerCount] forKey:@"zeroPointerCount"];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.imageOwnedPointerCount] forKey:@"imageOwnedPointerCount"];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.outsideCachePointerCount] forKey:@"outsideCachePointerCount"];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.malformedSectionCount] forKey:@"malformedSectionCount"];
    [provenance setObject:[NSNumber numberWithBool:(analysis.malformedSectionCount==0U)] forKey:@"sectionsComplete"];
    if(analysis.malformedSectionCount!=0U) [provenance setObject:@"One or more Objective-C sections or pointer-table tails could not be fully inspected; see the retained report." forKey:@"sectionsLimitation"];
    if([sourceAttrs objectForKey:NSFileSize]!=nil)[provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"]; if(!PCDurableWriteObject(provenance, provenancePath)){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_OBJC_PROVENANCE_FAILED", @"DYLD_OBJC_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeDyldSharedCacheObjCUniquingAtAbsolutePath"), @"Objective-C analysis provenance could not be persisted."), container, dirsBefore);} return PCBLEXOK(@"binary_lab_analyze_objc_uniquing",provenance);
}

- (NSDictionary *)analyzeDyldSharedCacheFixupsAtAbsolutePath:(NSString *)absolutePath
                                                      imagePath:(NSString *)imagePath
{
    BOOL isDirectory=NO;NSString *error=nil;NSString *canonical=[self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if(canonical==nil)return PCBLEXModelRefusal(@"DYLD_FIXUP_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);if(isDirectory)return PCBLEXModelRefusal(@"DYLD_FIXUP_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Dyld shared-cache source must be a regular local file.");
    if(![imagePath isKindOfClass:[NSString class]]||[imagePath length]==0||![imagePath hasPrefix:@"/"])return PCBLEXModelRefusal(@"DYLD_FIXUP_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_macho_fixups requires the exact absolute image install path stored in the cache.");
    PCBLEXHashFailure sourceHashBeforeFailure=PCBLEXHashFailureNone; NSString *sourceHashBefore=[self sha256ForRegularFileAtPath:canonical failure:&sourceHashBeforeFailure];NSDictionary *sourceAttrs=[[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];if([sourceHashBefore length]==0)return PCBLEXHashFailureRefusal(@"DYLD_FIXUP_SOURCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashBeforeFailure, canonical, @"The shared-cache source could not be hashed before fixup analysis.");
    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot=[self safeExternalEvidenceRoot:&error];if(evidenceRoot==nil)return PCBLEXHostFault(@"DYLD_FIXUP_DESTINATION_INVALID", @"DYLD_FIXUP_DESTINATION_VALID", PCBLEXStage(@"analyzeDyldSharedCacheFixupsAtAbsolutePath"), error);NSString *analysisRoot=PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheFixupAnalyses",YES);if(analysisRoot==nil)return PCBLEXHostFault(@"DYLD_FIXUP_DESTINATION_CREATE_FAILED", @"DYLD_FIXUP_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheFixupsAtAbsolutePath"), @"Could not create an owned fixup-analysis directory.");
    NSString *container=PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");if(container==nil)return PCBLEXOutputMintFault(@"DYLD_FIXUP_DESTINATION_CREATE_FAILED", @"DYLD_FIXUP_DESTINATION_CREATABLE", PCBLEXStage(@"analyzeDyldSharedCacheFixupsAtAbsolutePath"), @"Could not create an owned fixup-analysis container.");
    NSString *reportPath=[container stringByAppendingPathComponent:@"fixup-analysis.txt"];NSString *provenancePath=[container stringByAppendingPathComponent:@"provenance.plist"];PCDyldSharedCacheFixupAnalysisResult analysis;memset(&analysis,0,sizeof(analysis));int status=PCDyldSharedCacheAnalyzeFixups((const char *)[canonical fileSystemRepresentation],(const char *)[imagePath fileSystemRepresentation],(const char *)[reportPath fileSystemRepresentation],&analysis);if(status!=0){NSString *message=[NSString stringWithUTF8String:analysis.errorMessage];[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_FIXUP_ANALYSIS_FAILED", @"DYLD_FIXUP_PROVENANCE_FAILED", (message!=nil?message:@"PPC fixup analysis failed."), container), container, dirsBefore);}
    PCBLEXHashFailure sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:canonical failure:&sourceRecheckFailure];
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,canonical,@"DYLD_FIXUP_SOURCE_CHANGED",@"The source cache changed across read-only fixup analysis.");
    if (sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(sourceRecheck,container,dirsBefore);
    }NSString *reportHash=[self sha256ForRegularFileAtPath:reportPath failure:NULL];if([reportHash length]==0){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_FIXUP_REPORT_HASH_FAILED", @"DYLD_FIXUP_REPORT_HASHABLE", PCBLEXStage(@"analyzeDyldSharedCacheFixupsAtAbsolutePath"), @"Fixup analysis report could not be hashed."), container, dirsBefore);}
    NSString *relativeReport=[reportPath substringFromIndex:[_workspaceRoot length]];while([relativeReport hasPrefix:@"/"])relativeReport=[relativeReport substringFromIndex:1];NSString *relativeProvenance=[provenancePath substringFromIndex:[_workspaceRoot length]];while([relativeProvenance hasPrefix:@"/"])relativeProvenance=[relativeProvenance substringFromIndex:1];
    NSMutableDictionary *provenance=[NSMutableDictionary dictionaryWithObjectsAndKeys:absolutePath,@"requestedSourcePath",canonical,@"canonicalSourcePath",sourceHashBefore,@"sourceSHA256",imagePath,@"imagePath",@"DYLD_SHARED_CACHE_PPC_FIXUP_ANALYSIS",@"evidenceRole",@"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED",@"trustClassification",@"FIXUP_ANALYSIS_ONLY_NO_CANDIDATE",@"analysisStatus",[NSNumber numberWithBool:(analysis.analysisValid!=0)],@"analysisValid",[NSNumber numberWithBool:NO],@"candidate_created",[NSNumber numberWithBool:NO],@"sourceCacheModified",[NSNumber numberWithUnsignedInt:analysis.externalRelocationBindingCount],@"externalRelocationBindingCount",[NSNumber numberWithUnsignedInt:analysis.localRelocationRebaseCount],@"localRelocationRebaseCount",[NSNumber numberWithUnsignedLongLong:(unsigned long long)analysis.indirectExternalBindingCount],@"indirectExternalBindingCount",[NSNumber numberWithUnsignedInt:analysis.dyldRebaseActionCount],@"dyldRebaseActionCount",[NSNumber numberWithUnsignedInt:analysis.dyldBindActionCount],@"dyldBindActionCount",[NSNumber numberWithUnsignedInt:analysis.dyldWeakBindActionCount],@"dyldWeakBindActionCount",[NSNumber numberWithUnsignedInt:analysis.dyldLazyBindActionCount],@"dyldLazyBindActionCount",[NSNumber numberWithUnsignedLongLong:(unsigned long long)analysis.unsupportedOrUnresolvedCount],@"unsupportedOrUnresolvedCount",[NSNumber numberWithBool:(analysis.streamParseIncomplete!=0)],@"streamParseIncomplete",[NSNumber numberWithUnsignedInt:analysis.abandonedStreamCount],@"abandonedStreamCount",[NSNumber numberWithUnsignedLongLong:analysis.abandonedStreamByteCount],@"abandonedStreamByteCount",relativeReport,@"reportWorkspaceRelativePath",reportPath,@"reportWorkspaceAbsolutePath",reportHash,@"reportSHA256",relativeProvenance,@"provenanceWorkspaceRelativePath",[NSDate date],@"analysedAt",nil];
    [provenance setObject:[NSNumber numberWithUnsignedInt:analysis.relocationRecordCount] forKey:@"relocationRecordCount"];
    [provenance setObject:[NSNumber numberWithUnsignedLongLong:analysis.indirectSiteCount] forKey:@"indirectSiteCount"];
    [provenance setObject:[NSNumber numberWithUnsignedLongLong:analysis.indirectLocalCount] forKey:@"indirectLocalCount"];
    [provenance setObject:[NSNumber numberWithUnsignedLongLong:analysis.indirectAbsoluteCount] forKey:@"indirectAbsoluteCount"];
    [provenance setObject:[NSNumber numberWithUnsignedLongLong:analysis.indirectInvalidCount] forKey:@"indirectInvalidCount"];
    if([sourceAttrs objectForKey:NSFileSize]!=nil)[provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];if(!PCDurableWriteObject(provenance, provenancePath)){[[NSFileManager defaultManager] removeItemAtPath:container error:NULL];return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_FIXUP_PROVENANCE_FAILED", @"DYLD_FIXUP_PROVENANCE_DURABLE", PCBLEXStage(@"analyzeDyldSharedCacheFixupsAtAbsolutePath"), @"Fixup analysis provenance could not be persisted."), container, dirsBefore);}return PCBLEXOK(@"binary_lab_analyze_macho_fixups",provenance);
}

- (NSDictionary *)analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath:(NSString *)targetCachePath
                                                            targetImagePath:(NSString *)targetImagePath
                                                 sourceCacheAtAbsolutePath:(NSString *)sourceCachePath
                                                            sourceImagePath:(NSString *)sourceImagePath
{
    BOOL targetIsDirectory = NO;
    BOOL sourceIsDirectory = NO;
    NSString *error = nil;
    NSString *targetCanonical = [self canonicalReadableAbsolutePath:targetCachePath isDirectory:&targetIsDirectory error:&error];
    if (targetCanonical == nil) return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_TARGET_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (targetIsDirectory) return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_TARGET_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Target dyld cache must be a regular local file.");
    error = nil;
    NSString *sourceCanonical = [self canonicalReadableAbsolutePath:sourceCachePath isDirectory:&sourceIsDirectory error:&error];
    if (sourceCanonical == nil) return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (sourceIsDirectory) return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Source dyld cache must be a regular local file.");
    if ([targetCanonical isEqualToString:sourceCanonical])
        return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_SOURCE_NOT_INDEPENDENT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Target and source cache paths name the same local file.");
    if (![targetImagePath isKindOfClass:[NSString class]] || [targetImagePath length] == 0 || ![targetImagePath hasPrefix:@"/"] ||
        ![sourceImagePath isKindOfClass:[NSString class]] || [sourceImagePath length] == 0 || ![sourceImagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_ppc_metadata_correspondence requires exact absolute target_image_path and source_image_path values stored in their respective PPC caches.");

    PCBLEXHashFailure targetHashFailure=PCBLEXHashFailureNone, sourceHashFailure=PCBLEXHashFailureNone;
    NSString *targetHashBefore = [self sha256ForRegularFileAtPath:targetCanonical failure:&targetHashFailure];
    NSString *sourceHashBefore = [self sha256ForRegularFileAtPath:sourceCanonical failure:&sourceHashFailure];
    if ([targetHashBefore length] == 0)
        return PCBLEXHashFailureRefusal(@"DYLD_CORRESPONDENCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, targetHashFailure, targetCanonical, @"Both PPC cache specimens must be SHA-256 hashable before correspondence analysis.");
    if ([sourceHashBefore length] == 0)
        return PCBLEXHashFailureRefusal(@"DYLD_CORRESPONDENCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashFailure, sourceCanonical, @"Both PPC cache specimens must be SHA-256 hashable before correspondence analysis.");
    { NSString *identityFailurePath=nil; PCBLEXHashFailure identityFailure=PCBLEXHashFailureNone;
      int same=PCBLEXSameRegularObject(targetCanonical,sourceCanonical,&identityFailurePath,&identityFailure);
      if (same<0) return PCBLEXHashFailureRefusal(@"DYLD_CORRESPONDENCE_HASH_FAILED",PC_DISP_MODEL_OBLIGATION,identityFailure,identityFailurePath,@"The specimen file identities could not be established.");
      if (same>0) return PCBLEXModelRefusal(@"DYLD_CORRESPONDENCE_SOURCE_NOT_INDEPENDENT",PC_PROV_MODEL_INPUT,PC_DISP_SCIENTIFIC,@"Target and source cache paths name the same local file."); }
    NSDictionary *targetAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:targetCanonical error:NULL];
    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:sourceCanonical error:NULL];

    unsigned int dirsBefore=PCBLEXDirectoriesCreated(); NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil) return PCBLEXHostFault(@"DYLD_CORRESPONDENCE_DESTINATION_INVALID", @"DYLD_CORRESPONDENCE_DESTINATION_VALID", PCBLEXStage(@"analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath"), error);
    NSString *analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldCacheMetadataCorrespondenceAnalyses",YES);
    if (analysisRoot == nil)
        return PCBLEXHostFault(@"DYLD_CORRESPONDENCE_DESTINATION_CREATE_FAILED", @"DYLD_CORRESPONDENCE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Could not create an owned metadata-correspondence directory.");
    NSString *container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_CORRESPONDENCE_DESTINATION_CREATE_FAILED", @"DYLD_CORRESPONDENCE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Could not create an owned metadata-correspondence container.");

    NSString *reportPath = [container stringByAppendingPathComponent:@"metadata-correspondence-analysis.txt"];
    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];
    PCDyldSharedCacheMetadataCorrespondenceResult analysis;
    memset(&analysis, 0, sizeof(analysis));
    int status = PCDyldSharedCacheAnalyzeMetadataCorrespondence(
        [targetCanonical fileSystemRepresentation], [targetImagePath fileSystemRepresentation],
        [sourceCanonical fileSystemRepresentation], [sourceImagePath fileSystemRepresentation],
        [reportPath fileSystemRepresentation], &analysis);
    if (status != 0) {
        NSString *message = [NSString stringWithUTF8String:analysis.errorMessage];
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_CORRESPONDENCE_ANALYSIS_FAILED", @"DYLD_CORRESPONDENCE_PROVENANCE_FAILED", (message != nil ? message : @"PPC metadata correspondence analysis failed."), container), container, dirsBefore);
    }

    PCBLEXHashFailure targetRecheckFailure=PCBLEXHashFailureNone, sourceRecheckFailure=PCBLEXHashFailureNone;
    NSString *targetHashAfter=[self sha256ForRegularFileAtPath:targetCanonical failure:&targetRecheckFailure];
    NSString *sourceHashAfter=[self sha256ForRegularFileAtPath:sourceCanonical failure:&sourceRecheckFailure];
    NSDictionary *targetRecheck=PCBLEXSourceRecheckRefusal(targetHashBefore,targetHashAfter,targetRecheckFailure,targetCanonical,@"DYLD_CORRESPONDENCE_SOURCE_CHANGED",@"A PPC cache specimen changed across read-only correspondence analysis; derived evidence was discarded.");
    NSDictionary *sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,sourceCanonical,@"DYLD_CORRESPONDENCE_SOURCE_CHANGED",@"A PPC cache specimen changed across read-only correspondence analysis; derived evidence was discarded.");
    if (targetRecheck!=nil || sourceRecheck!=nil) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved((targetRecheck!=nil?targetRecheck:sourceRecheck),container,dirsBefore);
    }
    NSString *reportHash = [self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([reportHash length] == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_CORRESPONDENCE_REPORT_HASH_FAILED", @"DYLD_CORRESPONDENCE_REPORT_HASHABLE", PCBLEXStage(@"analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Metadata correspondence report could not be hashed."), container, dirsBefore);
    }
    NSString *relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];

    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        targetCachePath, @"requestedTargetCachePath", targetCanonical, @"canonicalTargetCachePath", targetHashBefore, @"targetCacheSHA256", targetImagePath, @"targetImagePath",
        sourceCachePath, @"requestedSourceCachePath", sourceCanonical, @"canonicalSourceCachePath", sourceHashBefore, @"sourceCacheSHA256", sourceImagePath, @"sourceImagePath",
        ([targetHashBefore isEqualToString:sourceHashBefore] ? @"SAME_SHA256" : @"DIFFERENT_SHA256"), @"specimenDigestRelationship",
        @"NOT_ESTABLISHED", @"acquisitionIndependence",
        @"DYLD_SHARED_CACHE_PPC_METADATA_CORRESPONDENCE_ANALYSIS", @"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED", @"trustClassification",
        @"PPC_METADATA_CORRESPONDENCE_ONLY_NO_CANDIDATE", @"analysisStatus",
        [NSNumber numberWithBool:(analysis.analysisValid != 0)], @"analysisValid",
        [NSNumber numberWithBool:(analysis.implementationCorrespondenceEstablished != 0)], @"implementationCorrespondenceEstablished",
        [NSNumber numberWithBool:(analysis.heuristicCorrespondenceObserved != 0)], @"heuristicCorrespondenceObserved",   /* W1-16-012 */
        [NSNumber numberWithBool:NO], @"candidate_created",
        [NSNumber numberWithBool:NO], @"targetCacheModified",
        [NSNumber numberWithBool:NO], @"sourceCacheModified",
        [NSNumber numberWithUnsignedInt:analysis.pairedSectionCount], @"pairedSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.correspondingExecutableSectionCount], @"correspondingExecutableSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.nonCorrespondingExecutableSectionCount], @"nonCorrespondingExecutableSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.exactAnchorCount], @"exactAnchorCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDefinedSymbolCount], @"recoveredDefinedSymbolCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredCacheLocalSymbolCount], @"recoveredCacheLocalSymbolCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredIndirectBindingCount], @"recoveredIndirectBindingCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredRelocationCount], @"recoveredRelocationCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDyldRebaseCount], @"recoveredDyldRebaseCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDyldBindCount], @"recoveredDyldBindCount",
        [NSNumber numberWithUnsignedInt:analysis.ambiguousOrUnsupportedCount], @"ambiguousOrUnsupportedCount",
        [NSNumber numberWithBool:(analysis.streamParseIncomplete != 0)], @"streamParseIncomplete", /* F3b-003 */
        [NSNumber numberWithUnsignedInt:analysis.abandonedStreamCount], @"abandonedStreamCount",
        [NSNumber numberWithUnsignedLongLong:analysis.abandonedStreamByteCount], @"abandonedStreamByteCount",
        relativeReport, @"reportWorkspaceRelativePath", reportPath, @"reportWorkspaceAbsolutePath", reportHash, @"reportSHA256",
        relativeProvenance, @"provenanceWorkspaceRelativePath", [NSDate date], @"analysedAt", nil];
    if ([targetAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[targetAttrs objectForKey:NSFileSize] forKey:@"targetCacheSize"];
    if ([sourceAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceCacheSize"];
    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_CORRESPONDENCE_PROVENANCE_FAILED", @"DYLD_CORRESPONDENCE_PROVENANCE_DURABLE", PCBLEXStage(@"analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"PPC metadata correspondence provenance could not be persisted."), container, dirsBefore);
    }
    return PCBLEXOK(@"binary_lab_analyze_ppc_metadata_correspondence", provenance);
}

- (NSDictionary *)analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath:(NSString *)targetCachePath
                                                                      targetImagePath:(NSString *)targetImagePath
                                                       sourceMachOAtAbsolutePath:(NSString *)sourceMachOPath
{
    BOOL targetIsDirectory = NO;
    BOOL sourceIsDirectory = NO;
    NSString *error = nil;
    NSString *targetCanonical = [self canonicalReadableAbsolutePath:targetCachePath isDirectory:&targetIsDirectory error:&error];
    NSString *sourceCanonical;
    NSString *targetHashBefore;
    NSString *sourceHashBefore;
    NSDictionary *targetAttrs;
    NSDictionary *sourceAttrs;
    unsigned int dirsBefore;
    NSString *evidenceRoot;
    NSString *analysisRoot;
    NSString *container;
    NSString *reportPath;
    NSString *provenancePath;
    PCDyldStandaloneMetadataCorrespondenceResult analysis;
    int status;
    NSString *targetHashAfter;
    NSString *sourceHashAfter;
    NSString *reportHash;
    NSString *relativeReport;
    NSString *relativeProvenance;
    NSMutableDictionary *provenance;

    if (targetCanonical == nil) return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_TARGET_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (targetIsDirectory) return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_TARGET_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Target dyld cache must be a regular local file.");
    error = nil;
    sourceCanonical = [self canonicalReadableAbsolutePath:sourceMachOPath isDirectory:&sourceIsDirectory error:&error];
    if (sourceCanonical == nil) return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (sourceIsDirectory) return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Standalone/KDK donor must be a regular local file.");
    if ([targetCanonical isEqualToString:sourceCanonical])
        return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_NOT_INDEPENDENT", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Target cache and donor paths name the same local file.");
    if (![targetImagePath isKindOfClass:[NSString class]] || [targetImagePath length] == 0 || ![targetImagePath hasPrefix:@"/"])
        return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_IMAGE_PATH_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_analyze_ppc_standalone_correspondence requires the exact target_image_path stored in the target PPC cache.");

    {
        PCBLEXHashFailure targetHashFailure=PCBLEXHashFailureNone, sourceHashFailure=PCBLEXHashFailureNone;
        targetHashBefore = [self sha256ForRegularFileAtPath:targetCanonical failure:&targetHashFailure];
        sourceHashBefore = [self sha256ForRegularFileAtPath:sourceCanonical failure:&sourceHashFailure];
        if ([targetHashBefore length] == 0)
            return PCBLEXHashFailureRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, targetHashFailure, targetCanonical, @"Target PPC cache and standalone donor must be SHA-256 hashable before correspondence analysis.");
        if ([sourceHashBefore length] == 0)
            return PCBLEXHashFailureRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_HASH_FAILED", PC_DISP_MODEL_OBLIGATION, sourceHashFailure, sourceCanonical, @"Target PPC cache and standalone donor must be SHA-256 hashable before correspondence analysis.");
    }
    /* D-06: byte-identical target and donor are not independent. */
    { NSString *identityFailurePath=nil; PCBLEXHashFailure identityFailure=PCBLEXHashFailureNone;
      int same=PCBLEXSameRegularObject(targetCanonical,sourceCanonical,&identityFailurePath,&identityFailure);
      if (same<0) return PCBLEXHashFailureRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_HASH_FAILED",PC_DISP_MODEL_OBLIGATION,identityFailure,identityFailurePath,@"The specimen file identities could not be established.");
      if (same>0) return PCBLEXModelRefusal(@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_NOT_INDEPENDENT",PC_PROV_MODEL_INPUT,PC_DISP_SCIENTIFIC,@"Target cache and donor paths name the same local file."); }
    targetAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:targetCanonical error:NULL];
    sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:sourceCanonical error:NULL];

    dirsBefore = PCBLEXDirectoriesCreated();
    evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil) return PCBLEXHostFault(@"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_INVALID", @"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_VALID", PCBLEXStage(@"analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath"), error);
    analysisRoot = PCBLEXOwnedDirectoryChild(evidenceRoot,@"DyldStandaloneMetadataCorrespondenceAnalyses",YES);
    if (analysisRoot == nil)
        return PCBLEXHostFault(@"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_CREATE_FAILED", @"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Could not create an owned standalone-correspondence directory.");
    container = PCBLEXMintOwnedOutputContainer(analysisRoot,@"ANALYSIS");
    if (container == nil)
        return PCBLEXOutputMintFault(@"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_CREATE_FAILED", @"DYLD_STANDALONE_CORRESPONDENCE_DESTINATION_CREATABLE", PCBLEXStage(@"analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Could not create an owned standalone-correspondence container.");

    reportPath = [container stringByAppendingPathComponent:@"standalone-metadata-correspondence-analysis.txt"];
    provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];
    memset(&analysis, 0, sizeof(analysis));
    status = PCDyldSharedCacheAnalyzeStandaloneMetadataCorrespondence(
        [targetCanonical fileSystemRepresentation], [targetImagePath fileSystemRepresentation],
        [sourceCanonical fileSystemRepresentation], [reportPath fileSystemRepresentation], &analysis);
    if (status != 0) {
        NSString *message = [NSString stringWithUTF8String:analysis.errorMessage];
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXDyldFailureRefusal(analysis.failureClass, @"DYLD_STANDALONE_CORRESPONDENCE_ANALYSIS_FAILED", @"DYLD_STANDALONE_CORRESPONDENCE_PROVENANCE_FAILED", (message != nil ? message : @"PPC standalone/KDK metadata correspondence analysis failed."), container), container, dirsBefore);
    }

    {
        PCBLEXHashFailure targetRecheckFailure=PCBLEXHashFailureNone, sourceRecheckFailure=PCBLEXHashFailureNone;
        NSDictionary *targetRecheck, *sourceRecheck;
        targetHashAfter=[self sha256ForRegularFileAtPath:targetCanonical failure:&targetRecheckFailure];
        sourceHashAfter=[self sha256ForRegularFileAtPath:sourceCanonical failure:&sourceRecheckFailure];
        targetRecheck=PCBLEXSourceRecheckRefusal(targetHashBefore,targetHashAfter,targetRecheckFailure,targetCanonical,@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_CHANGED",@"Target cache or standalone donor changed across read-only analysis; derived evidence was discarded.");
        sourceRecheck=PCBLEXSourceRecheckRefusal(sourceHashBefore,sourceHashAfter,sourceRecheckFailure,sourceCanonical,@"DYLD_STANDALONE_CORRESPONDENCE_SOURCE_CHANGED",@"Target cache or standalone donor changed across read-only analysis; derived evidence was discarded.");
        if (targetRecheck!=nil || sourceRecheck!=nil) {
            [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
            return PCBLEXRefusalWithMutationAfterContainerRemoved((targetRecheck!=nil?targetRecheck:sourceRecheck),container,dirsBefore);
        }
    }
    reportHash = [self sha256ForRegularFileAtPath:reportPath failure:NULL];
    if ([reportHash length] == 0) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_STANDALONE_CORRESPONDENCE_REPORT_HASH_FAILED", @"DYLD_STANDALONE_CORRESPONDENCE_REPORT_HASHABLE", PCBLEXStage(@"analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"Standalone correspondence report could not be hashed."), container, dirsBefore);
    }
    relativeReport = [reportPath substringFromIndex:[_workspaceRoot length]];
    while ([relativeReport hasPrefix:@"/"]) relativeReport = [relativeReport substringFromIndex:1];
    relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];

    provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        targetCachePath, @"requestedTargetCachePath", targetCanonical, @"canonicalTargetCachePath", targetHashBefore, @"targetCacheSHA256", targetImagePath, @"targetImagePath",
        sourceMachOPath, @"requestedSourceMachOPath", sourceCanonical, @"canonicalSourceMachOPath", sourceHashBefore, @"sourceMachOSHA256",
        ([targetHashBefore isEqualToString:sourceHashBefore] ? @"SAME_SHA256" : @"DIFFERENT_SHA256"), @"specimenDigestRelationship",
        @"NOT_ESTABLISHED", @"acquisitionIndependence",
        @"PPC_STANDALONE_KDK_METADATA_CORRESPONDENCE_ANALYSIS", @"evidenceRole",
        @"DERIVED_EXTERNAL_EVIDENCE_UNVERIFIED", @"trustClassification",
        @"PPC_STANDALONE_METADATA_CORRESPONDENCE_ONLY_NO_CANDIDATE", @"analysisStatus",
        [NSNumber numberWithBool:(analysis.analysisValid != 0)], @"analysisValid",
        [NSNumber numberWithBool:(analysis.implementationCorrespondenceEstablished != 0)], @"implementationCorrespondenceEstablished",
        [NSNumber numberWithBool:(analysis.heuristicCorrespondenceObserved != 0)], @"heuristicCorrespondenceObserved",   /* W1-16-012 */
        [NSNumber numberWithBool:NO], @"candidate_created",
        [NSNumber numberWithBool:NO], @"targetCacheModified",
        [NSNumber numberWithBool:NO], @"sourceMachOModified",
        [NSNumber numberWithUnsignedInt:analysis.pairedSectionCount], @"pairedSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.correspondingExecutableSectionCount], @"correspondingExecutableSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.nonCorrespondingExecutableSectionCount], @"nonCorrespondingExecutableSectionCount",
        [NSNumber numberWithUnsignedInt:analysis.exactAnchorCount], @"exactOrUniqueAnchorCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDefinedSymbolCount], @"recoveredDefinedSymbolCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredIndirectBindingCount], @"recoveredIndirectBindingCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredRelocationCount], @"recoveredRelocationCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDyldRebaseCount], @"recoveredDyldRebaseCount",
        [NSNumber numberWithUnsignedInt:analysis.recoveredDyldBindCount], @"recoveredDyldBindCount",
        [NSNumber numberWithUnsignedInt:analysis.ambiguousOrUnsupportedCount], @"ambiguousOrUnsupportedCount",
        [NSNumber numberWithBool:(analysis.streamParseIncomplete != 0)], @"streamParseIncomplete", /* F3b-003 */
        [NSNumber numberWithUnsignedInt:analysis.abandonedStreamCount], @"abandonedStreamCount",
        [NSNumber numberWithUnsignedLongLong:analysis.abandonedStreamByteCount], @"abandonedStreamByteCount",
        relativeReport, @"reportWorkspaceRelativePath", reportPath, @"reportWorkspaceAbsolutePath", reportHash, @"reportSHA256",
        relativeProvenance, @"provenanceWorkspaceRelativePath", [NSDate date], @"analysedAt", nil];
    if ([targetAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[targetAttrs objectForKey:NSFileSize] forKey:@"targetCacheSize"];
    if ([sourceAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceMachOSize"];
    if (!PCDurableWriteObject(provenance, provenancePath)) {
        [[NSFileManager defaultManager] removeItemAtPath:container error:NULL];
        return PCBLEXRefusalWithMutationAfterContainerRemoved(PCBLEXHostFault(@"DYLD_STANDALONE_CORRESPONDENCE_PROVENANCE_FAILED", @"DYLD_STANDALONE_CORRESPONDENCE_PROVENANCE_DURABLE", PCBLEXStage(@"analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath"), @"PPC standalone/KDK correspondence provenance could not be persisted."), container, dirsBefore);
    }
    return PCBLEXOK(@"binary_lab_analyze_ppc_standalone_correspondence", provenance);
}

/* Attachment identity comes from hdiutil's listing. An unavailable or
 * ambiguous listing is never an empty set. */
- (NSArray *)attachmentDevicesForImage:(NSString *)canonical operation:(NSString *)operation
{
    NSDictionary *info=[self runTaskAtPath:@"/usr/bin/hdiutil" arguments:[NSArray arrayWithObjects:@"info",@"-plist",nil]
        operation:operation subject:[canonical lastPathComponent] timeout:60.0];
    if (([info objectForKey:@"ok"]!=nil && ![[info objectForKey:@"ok"] boolValue]) || !PCBLEXTaskSucceeded(info)) return nil;
    NSData *data=PCBLEXHdiutilPropertyListData([info objectForKey:@"stdout_data"]);
    id plist=[NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (![plist isKindOfClass:[NSDictionary class]]) return nil;
    id images=[plist objectForKey:@"images"];
    if (![images isKindOfClass:[NSArray class]]) return nil;
    NSMutableSet *devices=[NSMutableSet set];
    for (id image in images) {
        if (![image isKindOfClass:[NSDictionary class]]) return nil;
        NSString *path=[image objectForKey:@"image-path"];
        if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"]) return nil;
        if (![[path stringByResolvingSymlinksInPath] isEqual:canonical]) continue;
        id entities=[image objectForKey:@"system-entities"]; BOOL found=NO;
        if (![entities isKindOfClass:[NSArray class]]) return nil;
        for (id entity in entities) {
            NSString *device=([entity isKindOfClass:[NSDictionary class]] ? [entity objectForKey:@"dev-entry"] : nil);
            if ([device isKindOfClass:[NSString class]] && [device hasPrefix:@"/dev/disk"] && [device length]>9U &&
                [[device substringFromIndex:9U] rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location==NSNotFound) {
                found=YES; [devices addObject:device];
            }
        }
        if (!found) return nil;
    }
    return [[devices allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

/* A path in attach output is not sufficient: bind it to the same device and
 * image in a fresh mount listing, and reject a duplicate path claim. */
- (BOOL)attachmentMountPoint:(NSString *)point device:(NSString *)device image:(NSString *)canonical
{
    if (![point isKindOfClass:[NSString class]] || ![point hasPrefix:@"/"] || ![device isKindOfClass:[NSString class]]) return NO;
    NSDictionary *info=[self runTaskAtPath:@"/usr/bin/hdiutil" arguments:[NSArray arrayWithObjects:@"info",@"-plist",nil]
        operation:@"image_attach_cleanup" subject:[canonical lastPathComponent] timeout:60.0];
    if (([info objectForKey:@"ok"]!=nil && ![[info objectForKey:@"ok"] boolValue]) || !PCBLEXTaskSucceeded(info)) return NO;
    id plist=[NSPropertyListSerialization propertyListFromData:PCBLEXHdiutilPropertyListData([info objectForKey:@"stdout_data"]) mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    id images=([plist isKindOfClass:[NSDictionary class]]?[plist objectForKey:@"images"]:nil); NSUInteger matches=0U;
    if (![images isKindOfClass:[NSArray class]]) return NO;
    for (id image in images) {
        if (![image isKindOfClass:[NSDictionary class]]) return NO;
        id path=[image objectForKey:@"image-path"], entities=[image objectForKey:@"system-entities"];
        if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"] || ![entities isKindOfClass:[NSArray class]]) return NO;
        for (id entity in entities) {
            if (![entity isKindOfClass:[NSDictionary class]]) return NO;
            id mount=[entity objectForKey:@"mount-point"];
            if (mount!=nil && ![mount isKindOfClass:[NSString class]]) return NO;
            if ([mount isEqual:point]) {
                if (![[path stringByResolvingSymlinksInPath] isEqual:canonical] || ![[entity objectForKey:@"dev-entry"] isEqual:device]) return NO;
                matches++;
            }
        }
    }
    return matches==1U;
}

/* Only exact whole-device identities emitted by this attach may be detached,
 * and only when absent from the prior observed set. Unattributed or missing
 * prior devices make the outcome unknown, not permission to detach by path. */
- (NSString *)cleanupImage:(NSString *)canonical baseline:(NSArray *)baseline ownedDevices:(NSArray *)owned
{
    NSArray *after=[self attachmentDevicesForImage:canonical operation:@"image_attach_cleanup"];
    if (after==nil) return @"CLEANUP_UNPROVEN";
    if (baseline==nil) return ([after count]==0U ? @"NOTHING_ATTACHED" : @"CLEANUP_UNPROVEN");
    for (NSString *device in owned) if ([baseline containsObject:device]) return @"CLEANUP_UNPROVEN";
    for (NSString *device in baseline) if (![after containsObject:device]) return @"CLEANUP_UNPROVEN";
    NSMutableArray *newDevices=[NSMutableArray array];
    for (NSString *device in after) if (![baseline containsObject:device]) {
        if (![owned containsObject:device]) return @"CLEANUP_UNPROVEN";
        [newDevices addObject:device];
    }
    if ([newDevices count]==0U) return @"NOTHING_NEW_ATTACHED";
    for (NSString *device in newDevices)
        (void)[self runTaskAtPath:@"/usr/bin/hdiutil" arguments:[NSArray arrayWithObjects:@"detach",device,nil]
            operation:@"image_attach_cleanup" subject:device timeout:60.0];
    NSArray *verified=[self attachmentDevicesForImage:canonical operation:@"image_attach_cleanup"];
    return (verified!=nil && [verified isEqual:baseline] ? @"DETACHED" : @"CLEANUP_UNPROVEN");
}

/* A successful result is eligible for managed cleanup only when the whole
 * attachment is attributed to this invocation and the observed prior set is
 * intact. A mount point alone does not establish ownership. */
- (BOOL)attachmentOwnedForImage:(NSString *)canonical baseline:(NSArray *)baseline devices:(NSArray *)owned
{
    if (baseline==nil || [owned count]==0U) return NO;
    for (NSString *device in owned) if ([baseline containsObject:device]) return NO;
    NSArray *after=[self attachmentDevicesForImage:canonical operation:@"image_attach_cleanup"];
    if (after==nil) return NO;
    NSMutableSet *expected=[NSMutableSet setWithArray:baseline];
    [expected addObjectsFromArray:owned];
    return [expected isEqualToSet:[NSSet setWithArray:after]];
}

- (NSArray *)ownedDevicesFromAttachResult:(NSDictionary *)result raw:(BOOL)raw
{
    id witness=[result objectForKey:@"attach_device_witness"];
    if ([witness isKindOfClass:[NSArray class]] && [witness count]>0U) return witness;
    return PCBLEXAttachDevicesFromData([result objectForKey:@"stdout_data"],raw);
}

- (NSDictionary *)attachRefusal:(NSDictionary *)refusal afterCleanupOfImage:(NSString *)canonical baseline:(NSArray *)baseline ownedDevices:(NSArray *)owned
{
    NSString *cleanup=[self cleanupImage:canonical baseline:baseline ownedDevices:owned];
    BOOL proven=([cleanup isEqualToString:@"DETACHED"] || [cleanup isEqualToString:@"NOTHING_ATTACHED"] || [cleanup isEqualToString:@"NOTHING_NEW_ATTACHED"]);
    NSMutableDictionary *cleanRefusal=[NSMutableDictionary dictionaryWithDictionary:(refusal!=nil?refusal:[NSDictionary dictionary])];
    [cleanRefusal removeObjectForKey:@"attach_device_witness"];
    NSDictionary *result=cleanRefusal;
    if (!proven)
        result=PCBLEXHostFaultUnknown(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_ATTACHMENT_CLEANUP_PROVEN",
            [NSDictionary dictionaryWithObjectsAndKeys:(canonical!=nil?canonical:@""),@"image_path",cleanRefusal,@"original_refusal",nil],
            @"The interrupted image attachment could not be attributed and safely cleaned up; its outcome remains unknown.");
    return PCRefusalWithExtras(result, [NSDictionary dictionaryWithObjectsAndKeys:(cleanup!=nil?cleanup:@"CLEANUP_UNPROVEN"), @"attachment_cleanup",
        [NSNumber numberWithBool:proven], @"attachment_cleanup_proven", nil]);
}


/* Keep a mount-root vnode open and watch for forced/unforced unmount.  The
 * descriptor is a process-local witness, not a durable ownership record. */
- (NSDictionary *)mountWitnessForPoint:(NSString *)point
{
    int fd=open([point fileSystemRepresentation],O_EVTONLY|O_NOFOLLOW), queue=-1; struct statfs info; struct kevent change; struct timespec zero={0,0};
    if (fd<0 || fstatfs(fd,&info)!=0 || !(info.f_flags&MNT_RDONLY) || strcmp(info.f_mntonname,[point fileSystemRepresentation])!=0) { if(fd>=0) close(fd); return nil; }
    queue=kqueue(); if(queue<0) { close(fd); return nil; }
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)<0 || fcntl(queue,F_SETFD,FD_CLOEXEC)<0) { close(queue); close(fd); return nil; }
    EV_SET(&change,fd,EVFILT_VNODE,EV_ADD|EV_ENABLE|EV_CLEAR,NOTE_REVOKE,0,NULL);
    if (kevent(queue,&change,1,NULL,0,&zero)<0) { close(queue); close(fd); return nil; }
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:fd],@"fd",[NSNumber numberWithInt:queue],@"queue",nil];
}
- (void)closeMountWitness:(NSDictionary *)witness
{
    if (![witness isKindOfClass:[NSDictionary class]]) return;
    int queue=[[witness objectForKey:@"queue"] intValue], fd=[[witness objectForKey:@"fd"] intValue];
    if(queue>=0) close(queue); if(fd>=0) close(fd);
}
- (BOOL)mountWitnessStillMatches:(NSString *)point
{
    NSDictionary *w=[_managedMountWitnesses objectForKey:point]; if (![w isKindOfClass:[NSDictionary class]]) return NO;
    int fd=[[w objectForKey:@"fd"] intValue], queue=[[w objectForKey:@"queue"] intValue]; struct statfs held,current; struct stat heldStat,pathStat; struct kevent event; struct timespec zero={0,0};
    int events=kevent(queue,NULL,0,&event,1,&zero);
    BOOL matches=(events==0 && fstat(fd,&heldStat)==0 && stat([point fileSystemRepresentation],&pathStat)==0 && heldStat.st_dev==pathStat.st_dev && heldStat.st_ino==pathStat.st_ino &&
        fstatfs(fd,&held)==0 && statfs([point fileSystemRepresentation],&current)==0 && (held.f_flags&MNT_RDONLY) && (current.f_flags&MNT_RDONLY) &&
        memcmp(&held.f_fsid,&current.f_fsid,sizeof(held.f_fsid))==0 && strcmp(held.f_mntonname,[point fileSystemRepresentation])==0 && strcmp(current.f_mntonname,[point fileSystemRepresentation])==0);
    if (!matches) { [self closeMountWitness:w]; [_managedMountWitnesses removeObjectForKey:point]; }
    return matches;
}

/* PERF-4: observation only; never changes an outcome. Nested operations (inspection mounts) share the outer meter. */
- (void)beginImageMeter
{
    if (_meterDepth++==0U) { [_meteredImage release]; _meteredImage=nil; _meteredImagePasses=0U; _meteredImageBytes=0ULL; _meteredImageBytesOverflow=NO; _meterStartedAt=[NSDate timeIntervalSinceReferenceDate]; }
}

- (void)meterImage:(NSString *)image
{
    if (_meterDepth>0U && _meteredImage==nil && [image isKindOfClass:[NSString class]]) _meteredImage=[image copy];
}

- (NSDictionary *)endImageMeter:(NSDictionary *)result
{
    if (_meterDepth==0U || --_meterDepth>0U) return result;
    NSDictionary *payload=[result objectForKey:@"result"];
    if ([[result objectForKey:@"ok"] boolValue] && [payload isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *metered=[NSMutableDictionary dictionaryWithDictionary:payload];
        [metered setObject:[NSNumber numberWithDouble:([NSDate timeIntervalSinceReferenceDate]-_meterStartedAt)] forKey:@"elapsed_seconds"];
        if (_meteredImage!=nil) {
            [metered setObject:[NSNumber numberWithUnsignedInt:_meteredImagePasses] forKey:@"backing_image_hash_passes"];
            if (!_meteredImageBytesOverflow)
                [metered setObject:[NSNumber numberWithUnsignedLongLong:_meteredImageBytes] forKey:@"backing_image_bytes_hashed"];
        }
        NSMutableDictionary *wrapped=[NSMutableDictionary dictionaryWithDictionary:result];
        [wrapped setObject:metered forKey:@"result"]; result=wrapped;
    }
    [_meteredImage release]; _meteredImage=nil;
    return result;
}

- (NSDictionary *)mountReadOnlyImageAtAbsolutePath:(NSString *)absolutePath
{
    BOOL isDirectory=NO; NSString *error=nil;
    NSString *canonical=[self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    NSDictionary *result=nil;
    [self beginImageMeter]; [self meterImage:canonical];
    @try { result=[self unmeteredMountReadOnlyImageAtAbsolutePath:absolutePath]; }
    @finally { result=[self endImageMeter:result]; }
    return result;
}

- (NSDictionary *)unmeteredMountReadOnlyImageAtAbsolutePath:(NSString *)absolutePath
{
    if ([self externalEvidenceCancellationRequested])
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The image attachment was cancelled by the user before launch.", nil);
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"EXTERNAL_IMAGE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (isDirectory) return PCBLEXModelRefusal(@"EXTERNAL_IMAGE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Disk-image source must be a regular local file.");

    /* Rebind the existing mount to the current image identity. */
    NSMutableArray *existing=[NSMutableArray array]; NSString *imageIdentity=nil;
    for (NSString *point in [[_managedMounts allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
        if (![[_managedMounts objectForKey:point] isEqual:canonical]) continue;
        NSString *expected=[_managedMountImageIdentities objectForKey:point];
        if (imageIdentity!=nil && ![imageIdentity isEqual:expected])
            return PCBLEXHostFault(@"EXTERNAL_MANAGED_MOUNT_CHANGED", @"MANAGED_MOUNT_IDENTITY_CURRENT", PCBLEXStage(@"mountReadOnlyImageAtAbsolutePath"),
                @"The managed volumes no longer agree on their image identity; no attachment or detachment was attempted.");
        if (![self managedMountStillOwned:point]) {
            if ([self managedMountBindingHolds:point])
                return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC,
                    @"Continuous image attribution could not be established for the existing mount. No attachment or detachment was attempted. If the image file has changed, detach this mount with binary_lab_unmount_image and mount the image again.",
                    [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"image_path",point,@"mount_point",nil]);
            return PCBLEXHostFault(@"EXTERNAL_MANAGED_MOUNT_CHANGED", @"MANAGED_MOUNT_IDENTITY_CURRENT", PCBLEXStage(@"mountReadOnlyImageAtAbsolutePath"),
                @"An existing application-owned image mount cannot be verified; no attachment or detachment was attempted.");
        }
        imageIdentity=expected; [existing addObject:point];
    }
    if ([existing count]>0U) {
        NSString *first=[existing objectAtIndex:0], *raw=[_managedRawMountDevices objectForKey:first];
        NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:canonical,@"image_path",imageIdentity,@"image_stat_identity",existing,@"mount_points",[NSNumber numberWithBool:YES],@"read_only",(raw!=nil ? @"CRAWDISKIMAGE_APPLE_HFS_FALLBACK" : @"STANDARD_HDIUTIL_READ_ONLY"),@"attachment_mode",[NSNumber numberWithBool:YES],@"reused_owned_mount",nil];
        if (raw!=nil) { [payload setObject:raw forKey:@"raw_device"]; [payload setObject:[_managedMountDevices objectForKey:first] forKey:@"hfs_slice"]; }
        return PCBLEXOK(@"binary_lab_mount_image",payload);
    }
    imageIdentity=PCBLEXImageStatIdentity(canonical);
    if ([imageIdentity length]==0U) return PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, @"The image identity could not be read before attachment.", nil);
    if ([self externalEvidenceCancellationRequested])
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The image attachment was cancelled by the user before launch.", nil);
    NSArray *baseline=[self attachmentDevicesForImage:canonical operation:@"image_attach_preflight"];
    if ([self externalEvidenceCancellationRequested])
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The image attachment was cancelled by the user before launch.", nil);
    if (baseline==nil || [baseline count]>0U)
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_OWNERSHIP_UNPROVEN", PC_DISP_SCIENTIFIC,
            (baseline==nil ? @"The system's list of attached disk images could not be read. No attachment was attempted. Check the system disk-image service and try again."
                           : [NSString stringWithFormat:@"This disk image is already attached outside this Pantheon Code operation (for example opened in Finder, or left by an earlier run). No attachment was attempted. Eject these devices, then try again: %@.", [baseline componentsJoinedByString:@", "]]),
            [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"image_path",(baseline!=nil?baseline:[NSArray array]),@"attached_devices",
                (baseline==nil?@"ATTACHMENT_LIST_UNREADABLE":@"ALREADY_ATTACHED_BEFORE_OPERATION"),@"reason",nil]);

    NSDictionary *taskResult = [self runTaskAtPath:@"/usr/bin/hdiutil"
        arguments:[NSArray arrayWithObjects:@"attach", @"-readonly", @"-nobrowse", @"-noautoopen", @"-noverify", @"-plist", canonical, nil]
        operation:@"mount_image"
        subject:[canonical lastPathComponent]
        timeout:300.0];
    NSArray *owned=[self ownedDevicesFromAttachResult:taskResult raw:NO];
    /* S4: what the owner and the user-authority machinery decided about this image's licence is RETAINED as a typed receipt (information; it refuses nothing) */
    if (([[taskResult objectForKey:@"licence_prompt_detected"] boolValue] && ![PCBLEXImageStatIdentity(canonical) isEqual:imageIdentity]) || ![self recordLicenceReceiptFromTaskResult:taskResult imageIdentity:imageIdentity]) taskResult = [self taskResult:taskResult markingLicenceReceiptNotDurable:YES];
    else if ([[taskResult objectForKey:@"licence_prompt_detected"] boolValue]) taskResult = [self taskResult:taskResult markingLicenceReceiptNotDurable:NO];
    if ([[taskResult objectForKey:@"licence_declined_by_policy"] boolValue])   /* W1-09-004: A5, the user must authorise */
        return [self attachRefusal:PCRefusalWithExtras(PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_LICENCE_DECLINED_BY_POLICY", PC_DISP_SCIENTIFIC,
            @"The disk image requires a recognised hdiutil licence acknowledgement, and automatic acceptance is disabled in Preferences.", nil),
            [self licenceUserActionFactsForTaskResult:taskResult]) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if ([taskResult objectForKey:@"ok"] != nil && ![[taskResult objectForKey:@"ok"] boolValue])
        return [self attachRefusal:taskResult afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];   /* B6-011: a stopped attach may have attached */

    int attachExit;
    if (!PCBLEXTaskExitStatus([taskResult objectForKey:@"exit_status"], &attachExit))
        return [self attachRefusal:PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_ATTACH_STATUS_VALID", PCBLEXStage(@"mountReadOnlyImageAtAbsolutePath"), @"The image attachment returned a malformed exit status; no mount was published.") afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if (attachExit == 0) {
        NSData *plistData = PCBLEXHdiutilPropertyListData([taskResult objectForKey:@"stdout_data"]);
        NSString *plistError = nil;
        NSPropertyListFormat format = NSPropertyListXMLFormat_v1_0;
        id plist = [NSPropertyListSerialization propertyListFromData:plistData
            mutabilityOption:NSPropertyListImmutable format:&format errorDescription:&plistError];
        if (![plist isKindOfClass:[NSDictionary class]]) {
            if (plistError != nil) [plistError autorelease];
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_ATTACH_PARSE_FAILED", PC_DISP_SCIENTIFIC, @"hdiutil attached the image but its plist result could not be parsed safely.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        }
        if (plistError != nil) [plistError autorelease];

        NSArray *entities = [plist objectForKey:@"system-entities"];
        NSMutableArray *mountPoints = [NSMutableArray array];
        NSMutableDictionary *mountDevices = [NSMutableDictionary dictionary];
        NSEnumerator *enumerator = nil;
        NSDictionary *entity = nil;
        /* R4 F2: hdiutil's plist is external input; establish system-entities as an array of dictionaries before any message is sent
         * (a string or a string element raised CAPABILITY_EXECUTION_EXCEPTION).  Checked before _managedMounts is touched. */
        if (entities != nil && ![entities isKindOfClass:[NSArray class]])
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_ATTACH_PARSE_FAILED", PC_DISP_SCIENTIFIC, @"hdiutil attached the image but its plist result could not be parsed safely.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        enumerator = [entities objectEnumerator];
        while ((entity = [enumerator nextObject]) != nil)
            if (![entity isKindOfClass:[NSDictionary class]])
                return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_ATTACH_PARSE_FAILED", PC_DISP_SCIENTIFIC, @"hdiutil attached the image but its plist result could not be parsed safely.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        if (![self attachmentOwnedForImage:canonical baseline:baseline devices:owned])
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_OWNERSHIP_UNPROVEN", PC_DISP_SCIENTIFIC, @"The successful attachment could not be attributed safely to this operation.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        enumerator = [entities objectEnumerator];
        while ((entity = [enumerator nextObject]) != nil) {
            id mountPoint=[entity objectForKey:@"mount-point"];
            if (mountPoint==nil) continue;
            id device=[entity objectForKey:@"dev-entry"]; BOOL belongs=NO;
            for (NSString *whole in owned) if (PCBLEXDeviceBelongsToWhole(device,whole)) belongs=YES;
            if (![mountPoint isKindOfClass:[NSString class]] || [mountPoint length]==0U || !belongs ||
                [mountPoints containsObject:mountPoint] || ![self attachmentMountPoint:mountPoint device:device image:canonical])
                return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_COMPONENT_BINDING_UNPROVEN", PC_DISP_SCIENTIFIC, @"The mount point could not be bound to a device owned by this attachment.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
            [mountPoints addObject:mountPoint]; [mountDevices setObject:device forKey:mountPoint];
        }

        if ([mountPoints count] == 0)
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_NO_MOUNT_POINT", PC_DISP_SCIENTIFIC, @"hdiutil reported success but no mounted filesystem was exposed.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        if ([self externalEvidenceCancellationRequested])
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The image attachment was cancelled before publication.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        NSString *afterIdentity=PCBLEXImageStatIdentity(canonical);
        if (![afterIdentity isEqual:imageIdentity])
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, ([afterIdentity length]==0U ? @"The image could not be rechecked during attachment; no mount was published." : @"The image identity changed during attachment; no mount was published."), nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        if ([self externalEvidenceCancellationRequested])
            return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The image attachment was cancelled before publication.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
        NSMutableDictionary *witnesses=[NSMutableDictionary dictionary];
        for (NSString *point in mountPoints) {
            NSDictionary *witness=[self mountWitnessForPoint:point];
            if (witness==nil) { for (NSDictionary *existing in [witnesses allValues]) [self closeMountWitness:existing]; return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_MOUNT_WITNESS_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"The mounted filesystem could not be watched for replacement; no mount was published.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned]; }
            [witnesses setObject:witness forKey:point];
        }
        for (NSString *mountPoint in mountPoints) {
            [_managedMountWitnesses setObject:[witnesses objectForKey:mountPoint] forKey:mountPoint];
            [_managedMounts setObject:canonical forKey:mountPoint];
            [_managedMountDevices setObject:[mountDevices objectForKey:mountPoint] forKey:mountPoint];
            [_managedMountImageIdentities setObject:imageIdentity forKey:mountPoint];
        }

        NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            canonical, @"image_path", imageIdentity, @"image_stat_identity", mountPoints, @"mount_points",
            [NSNumber numberWithBool:YES], @"read_only",
            @"STANDARD_HDIUTIL_READ_ONLY", @"attachment_mode",
            [NSNumber numberWithBool:[[taskResult objectForKey:@"licence_prompt_detected"] boolValue]], @"licence_prompt_detected",
            [NSNumber numberWithBool:[[taskResult objectForKey:@"licence_accepted"] boolValue]], @"licence_accepted",
            @"RECOGNISED_HDIUTIL_LICENCE_GATE_ONLY", @"interactive_policy_scope", nil];
        id authority=[taskResult objectForKey:@"licence_authority"], durable=[taskResult objectForKey:@"licence_receipt_durable"];
        if (authority!=nil) [payload setObject:authority forKey:@"licence_authority"];
        if (durable!=nil) [payload setObject:durable forKey:@"licence_receipt_durable"];
        return PCBLEXOK(@"binary_lab_mount_image", payload);
    }

    /* LEOPARD_RAW_IMAGE_READ_ONLY_FALLBACK.
     * Some known-good optical/raw ISO media is readable on Leopard only when
     * hdiutil is told explicitly to treat the file as CRawDiskImage. This is a
     * format-recognition fallback, not a generic retry: invoke it only for the
     * specific ordinary-attach 'not recognized' failure. Other errors retain
     * their original meaning and never cross into raw-device handling. */
    NSString *ordinaryFailure=PCBLEXTaskText(taskResult);
    if ([ordinaryFailure rangeOfString:@"not recognized" options:NSCaseInsensitiveSearch].location==NSNotFound)
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_ATTACH_FAILED", PC_DISP_SCIENTIFIC, [taskResult objectForKey:@"stderr"], nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    /* An unsuccessful ordinary attach may still have changed the mount table.
     * Prove its cleanup before attempting a second attachment. */
    NSString *ordinaryCleanup=[self cleanupImage:canonical baseline:baseline ownedDevices:owned];
    if (![ordinaryCleanup isEqualToString:@"DETACHED"] && ![ordinaryCleanup isEqualToString:@"NOTHING_ATTACHED"] && ![ordinaryCleanup isEqualToString:@"NOTHING_NEW_ATTACHED"])
        return PCRefusalWithExtras(PCBLEXHostFaultUnknown(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_ATTACHMENT_CLEANUP_PROVEN",
            [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"image_path",
                ([[taskResult objectForKey:@"exit_status"] isKindOfClass:[NSNumber class]]?[taskResult objectForKey:@"exit_status"]:[NSNumber numberWithInt:-1]),@"original_exit_status",
                ([[taskResult objectForKey:@"stderr"] isKindOfClass:[NSString class]]?[taskResult objectForKey:@"stderr"]:@""),@"original_stderr",nil],
            @"The first image attachment could not be proved absent; no fallback was attempted."),
            [NSDictionary dictionaryWithObjectsAndKeys:(ordinaryCleanup!=nil?ordinaryCleanup:@"CLEANUP_UNPROVEN"),@"attachment_cleanup",[NSNumber numberWithBool:NO],@"attachment_cleanup_proven",nil]);

    NSDictionary *rawAttach=[self runTaskAtPath:@"/usr/bin/hdiutil"
        arguments:[NSArray arrayWithObjects:@"attach",@"-nomount",@"-readonly",
            @"-imagekey",@"diskimage-class=CRawDiskImage",canonical,nil]
        operation:@"mount_image_raw_attach"
        subject:[canonical lastPathComponent]
        timeout:300.0];
    owned=[self ownedDevicesFromAttachResult:rawAttach raw:YES];
    if (([[rawAttach objectForKey:@"licence_prompt_detected"] boolValue] && ![PCBLEXImageStatIdentity(canonical) isEqual:imageIdentity]) || ![self recordLicenceReceiptFromTaskResult:rawAttach imageIdentity:imageIdentity]) rawAttach = [self taskResult:rawAttach markingLicenceReceiptNotDurable:YES];
    else if ([[rawAttach objectForKey:@"licence_prompt_detected"] boolValue]) rawAttach = [self taskResult:rawAttach markingLicenceReceiptNotDurable:NO];
    if ([[rawAttach objectForKey:@"licence_declined_by_policy"] boolValue])   /* W1-09-004: A5, the user must authorise */
        return [self attachRefusal:PCRefusalWithExtras(PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_LICENCE_DECLINED_BY_POLICY", PC_DISP_SCIENTIFIC,
            @"The raw disk image requires a recognised hdiutil licence acknowledgement, and automatic acceptance is disabled in Preferences.", nil),
            [self licenceUserActionFactsForTaskResult:rawAttach]) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if ([rawAttach objectForKey:@"ok"] != nil && ![[rawAttach objectForKey:@"ok"] boolValue])
        return [self attachRefusal:rawAttach afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];   /* B6-011: the raw path detached nothing on timeout */
    int rawExit;
    if (!PCBLEXTaskExitStatus([rawAttach objectForKey:@"exit_status"], &rawExit))
        return [self attachRefusal:PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_RAW_ATTACH_STATUS_VALID", PCBLEXStage(@"mountReadOnlyImageAtAbsolutePath"), @"The raw attachment returned a malformed exit status; no mount was published.") afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if (rawExit != 0)
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_RAW_ATTACH_FAILED", PC_DISP_SCIENTIFIC, PCBLEXTaskText(rawAttach), nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    NSString *rawText=PCBLEXTaskText(rawAttach);
    NSString *rawDisk=PCBLEXRawAttachDeviceForPartitionType(rawText,@"Apple_partition_scheme",YES);
    NSString *hfsSlice=PCBLEXRawAttachDeviceForPartitionType(rawText,@"Apple_HFS",NO);
    /* W3G3-05/W1-09-006: raw-path refusals use witnessed cleanup (hdiutil info, detach, re-check) and
     * reports the proven outcome in attachment_cleanup; it never claims a detach that was not made or not checked. */
    if ([rawDisk length]==0U || [hfsSlice length]==0U || !PCBLEXDeviceBelongsToWhole(hfsSlice,rawDisk) || [hfsSlice isEqual:rawDisk])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_RAW_HFS_SLICE_NOT_FOUND", PC_DISP_SCIENTIFIC,
            @"Raw read-only attachment succeeded but Pantheon Code could not bind an Apple_HFS slice to its whole disk; the cleanup outcome is in attachment_cleanup.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    if (![self attachmentOwnedForImage:canonical baseline:baseline devices:owned])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_OWNERSHIP_UNPROVEN", PC_DISP_SCIENTIFIC, @"The raw attachment could not be attributed safely to this operation.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    if ([self externalEvidenceCancellationRequested])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The raw attachment was cancelled before mounting.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    NSDictionary *diskutilMount=[self runTaskAtPath:@"/usr/sbin/diskutil"
        arguments:[NSArray arrayWithObjects:@"mount",@"readOnly",hfsSlice,nil]
        operation:@"mount_image_raw_hfs_mount" subject:hfsSlice timeout:90.0];
    if ([diskutilMount objectForKey:@"ok"] != nil && ![[diskutilMount objectForKey:@"ok"] boolValue])
        return [self attachRefusal:diskutilMount afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    int mountExit;
    if (!PCBLEXTaskExitStatus([diskutilMount objectForKey:@"exit_status"], &mountExit))
        return [self attachRefusal:PCBLEXHostFault(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_RAW_MOUNT_STATUS_VALID", PCBLEXStage(@"mountReadOnlyImageAtAbsolutePath"), @"The raw mount returned a malformed exit status; no mount was published.") afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if (mountExit != 0) {
        NSString *mountFailure=PCBLEXTaskText(diskutilMount);
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_RAW_HFS_MOUNT_FAILED", PC_DISP_SCIENTIFIC, mountFailure, nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    }

    NSDictionary *mountTable=[self runTaskAtPath:@"/sbin/mount" arguments:[NSArray array]
        operation:@"mount_image_raw_verify" subject:hfsSlice timeout:30.0];
    if (!PCBLEXTaskSucceeded(mountTable))
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_RAW_READ_ONLY_VERIFICATION_FAILED", PC_DISP_SCIENTIFIC, @"The mount table could not be read successfully; no mount was published.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    NSString *mountText=PCBLEXTaskText(mountTable);
    NSString *mountPoint=PCBLEXMountPointForDeviceFromMountOutput(mountText,hfsSlice);
    if ([mountPoint length]==0U || !PCBLEXMountOutputConfirmsReadOnly(mountText,hfsSlice,mountPoint))
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_RAW_READ_ONLY_VERIFICATION_FAILED", PC_DISP_SCIENTIFIC,
            @"The raw HFS slice could not be mechanically rebound to a mounted read-only volume, so the mount was not admitted; the outcome of detaching the raw attachment is in attachment_cleanup.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];

    if ([self externalEvidenceCancellationRequested])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The raw attachment was cancelled before publication.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    NSString *afterRawIdentity=PCBLEXImageStatIdentity(canonical);
    if (![afterRawIdentity isEqual:imageIdentity])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, ([afterRawIdentity length]==0U ? @"The image could not be rechecked during raw attachment; no mount was published." : @"The image identity changed during raw attachment; no mount was published."), nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    if ([self externalEvidenceCancellationRequested])
        return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_TASK_CANCELLED", PC_DISP_SCIENTIFIC, @"The raw attachment was cancelled before publication.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    NSDictionary *rawWitness=[self mountWitnessForPoint:mountPoint];
    if (rawWitness==nil) return [self attachRefusal:PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_MOUNT_WITNESS_UNAVAILABLE", PC_DISP_SCIENTIFIC, @"The mounted filesystem could not be watched for replacement; no mount was published.", nil) afterCleanupOfImage:canonical baseline:baseline ownedDevices:owned];
    [_managedMountWitnesses setObject:rawWitness forKey:mountPoint];
    [_managedMounts setObject:canonical forKey:mountPoint];
    [_managedMountDevices setObject:hfsSlice forKey:mountPoint];
    [_managedMountImageIdentities setObject:imageIdentity forKey:mountPoint];
    [_managedRawMountDevices setObject:rawDisk forKey:mountPoint];
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        canonical,@"image_path",imageIdentity,@"image_stat_identity",
        [NSArray arrayWithObject:mountPoint],@"mount_points",
        [NSNumber numberWithBool:YES],@"read_only",
        @"CRAWDISKIMAGE_APPLE_HFS_FALLBACK",@"attachment_mode",
        rawDisk,@"raw_device",hfsSlice,@"hfs_slice",
        [NSNumber numberWithBool:[[rawAttach objectForKey:@"licence_prompt_detected"] boolValue]],@"licence_prompt_detected",
        [NSNumber numberWithBool:[[rawAttach objectForKey:@"licence_accepted"] boolValue]],@"licence_accepted",
        @"RECOGNISED_HDIUTIL_LICENCE_GATE_ONLY",@"interactive_policy_scope",nil];
    id authority=[rawAttach objectForKey:@"licence_authority"], durable=[rawAttach objectForKey:@"licence_receipt_durable"];
    if (authority!=nil) [payload setObject:authority forKey:@"licence_authority"];
    if (durable!=nil) [payload setObject:durable forKey:@"licence_receipt_durable"];
    return PCBLEXOK(@"binary_lab_mount_image", payload);
}

/* A positively different identity invalidates the attachment's original
 * attribution for every dependent volume, even on the fallback path. */
- (void)invalidateManagedImageIdentity:(NSString *)image
{
    for (NSString *point in [_managedMounts allKeys])
        if ([[_managedMounts objectForKey:point] isEqual:image]) [_managedMountImageIdentities removeObjectForKey:point];
}

/* The attachment made by this process is still the one at this path: image,
 * device, mount instance, read-only state and raw device all rebind. No
 * content digest is consulted, so this never supplies provenance; it only
 * permits detaching this process's own attachment. */
- (BOOL)managedMountBindingHolds:(NSString *)mountPath
{
    NSString *image=[_managedMounts objectForKey:mountPath], *device=[_managedMountDevices objectForKey:mountPath];
    NSString *raw=[_managedRawMountDevices objectForKey:mountPath];
    struct statfs mountInfo;
    if (![image isKindOfClass:[NSString class]] || ![device isKindOfClass:[NSString class]] ||
        ![self attachmentMountPoint:mountPath device:device image:image] || ![self mountWitnessStillMatches:mountPath]) return NO;
    if (statfs([mountPath fileSystemRepresentation],&mountInfo)!=0 ||
        !(mountInfo.f_flags & MNT_RDONLY) || strcmp(mountInfo.f_mntonname,[mountPath fileSystemRepresentation])!=0) return NO;
    if (raw!=nil) {
        NSArray *devices=[self attachmentDevicesForImage:image operation:@"image_attach_cleanup"];
        if (!PCBLEXDeviceBelongsToWhole(device,raw) || ![devices containsObject:raw]) return NO;
    }
    return YES;
}

/* Cached mount paths can be rebound between calls. Re-read the image/device/
 * path relationship before an owner action or a provenance claim. */
- (BOOL)managedMountStillOwned:(NSString *)mountPath
{
    NSString *image=[_managedMounts objectForKey:mountPath], *device=[_managedMountDevices objectForKey:mountPath];
    NSString *raw=[_managedRawMountDevices objectForKey:mountPath];
    NSString *expectedIdentity=[_managedMountImageIdentities objectForKey:mountPath];
    if (![image isKindOfClass:[NSString class]] || ![device isKindOfClass:[NSString class]] ||
        ![expectedIdentity isKindOfClass:[NSString class]] || [expectedIdentity length]==0U ||
        ![self attachmentMountPoint:mountPath device:device image:image] || ![self mountWitnessStillMatches:mountPath]) return NO;
    struct statfs mountInfo;
    if (statfs([mountPath fileSystemRepresentation],&mountInfo)!=0 ||
        !(mountInfo.f_flags & MNT_RDONLY) || strcmp(mountInfo.f_mntonname,[mountPath fileSystemRepresentation])!=0) return NO;
    NSString *currentIdentity=PCBLEXImageStatIdentity(image);
    if ([currentIdentity length]>0U && ![currentIdentity isEqual:expectedIdentity]) { [self invalidateManagedImageIdentity:image]; return NO; }
    if ([currentIdentity length]==0U) return NO;
    if (raw!=nil) {
        NSArray *devices=[self attachmentDevicesForImage:image operation:@"image_attach_cleanup"];
        if (!PCBLEXDeviceBelongsToWhole(device,raw) || ![devices containsObject:raw]) return NO;
    }
    return YES;
}

/* Bounded inventory reads the names it reports; unavailable data is not absence. */
static void PCBLEXInventoryMount(NSString *mountPoint, NSString *exactMember, unsigned long maximumMemberBytes,
                                 unsigned int maxEntries, unsigned int *visited, BOOL *truncated,
                                 BOOL *incomplete, NSMutableArray *unreadable, NSMutableArray *entries,
                                 NSString **exactPath, NSString **status)
{
    NSFileManager *fm=[NSFileManager defaultManager];
    NSMutableArray *pending=[NSMutableArray arrayWithObject:@""];
    struct stat st;
    while ([pending count]>0U && !*truncated) {
        NSString *dirRel=[[[pending lastObject] retain] autorelease];
        NSString *dirPath=([dirRel length] ? [mountPoint stringByAppendingPathComponent:dirRel] : mountPoint);
        DIR *dir; struct dirent *de; BOOL failed=NO;
        [pending removeLastObject];
        if (lstat([dirPath fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) dir=NULL;
        else dir=opendir([dirPath fileSystemRepresentation]);
        if (dir==NULL) {
            *incomplete=YES; if ([unreadable count]<64U) [unreadable addObject:dirPath];
            continue;
        }
        for (;;) {
            NSString *name,*rel,*full,*type; NSDictionary *attrs; NSNumber *size; NSMutableDictionary *item;
            errno=0; de=readdir(dir);
            if (de==NULL) { if (errno!=0) failed=YES; break; }
            if (!strcmp(de->d_name,".") || !strcmp(de->d_name,"..")) continue;
            if (*visited>=maxEntries) { *truncated=YES; break; }
            (*visited)++;
            name=[fm stringWithFileSystemRepresentation:de->d_name length:strlen(de->d_name)];
            if (name==nil) { failed=YES; continue; }
            rel=([dirRel length] ? [dirRel stringByAppendingPathComponent:name] : name);
            full=[mountPoint stringByAppendingPathComponent:rel];
            attrs=[fm fileAttributesAtPath:full traverseLink:NO]; type=[attrs objectForKey:NSFileType];
            if (attrs==nil || type==nil) {
                *incomplete=YES; if ([unreadable count]<64U) [unreadable addObject:full]; continue;
            }
            if ([type isEqualToString:NSFileTypeSymbolicLink]) continue;
            if ([type isEqualToString:NSFileTypeDirectory]) {
                [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:rel,@"name",@"DIRECTORY",@"classification",mountPoint,@"mount_point",nil]];
                [pending addObject:rel]; continue;
            }
            if (![type isEqualToString:NSFileTypeRegular]) continue;
            size=[attrs objectForKey:NSFileSize];
            item=[NSMutableDictionary dictionaryWithObjectsAndKeys:rel,@"name",@"REGULAR_MEMBER",@"classification",mountPoint,@"mount_point",nil];
            if (size==nil) { *incomplete=YES; if ([unreadable count]<64U) [unreadable addObject:full]; }
            else [item setObject:size forKey:@"size"];
            [entries addObject:item];
            if ([exactMember length]>0U && [rel isEqualToString:exactMember] && size!=nil) {
                if ([size unsignedLongLongValue] <= (unsigned long long)maximumMemberBytes) {
                    *exactPath=full; *status=@"MOUNTED_EXACT_MEMBER_AVAILABLE_FOR_BINARY_LAB_IMPORT_EXTERNAL";
                } else if ([*exactPath length]==0U) *status=@"MEMBER_RESOURCE_LIMIT_HIT";
            }
        }
        if (closedir(dir)!=0) failed=YES;
        if (failed) { *incomplete=YES; if ([unreadable count]<64U) [unreadable addObject:dirPath]; }
    }
}

/* Resolve only the requested components.  lstat rejects links before advancing;
 * every component must remain on the root filesystem, including nested mounts. */
static NSString *PCBLEXLookupMountedMember(NSString *root, NSString *member, unsigned long maximumBytes,
                                          NSString **path, NSNumber **size)
{
    struct stat rootStat, st, named; struct statfs rootFS, currentFS;
    NSMutableArray *fds=[NSMutableArray array], *paths=[NSMutableArray array];
    NSString *current=root, *result=@"UNAVAILABLE";
    NSArray *components=[member componentsSeparatedByString:@"/"];
    int fd=-1;
    if ([components count]>256U) return @"UNAVAILABLE";
    fd=open([root fileSystemRepresentation],O_RDONLY|O_NOFOLLOW);
    if (fd<0) return @"UNAVAILABLE";
    [fds addObject:[NSNumber numberWithInt:fd]]; [paths addObject:root];
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)!=0) goto done;
    if (fstat(fd,&rootStat)!=0 || !S_ISDIR(rootStat.st_mode) || fstatfs(fd,&rootFS)!=0) goto done;
    NSUInteger index=0U;
    for (NSString *component in components) {
        current=[current stringByAppendingPathComponent:component]; index++;
        if (lstat([current fileSystemRepresentation],&st)!=0) {
            if (errno==ENOENT) { result=@"ABSENT"; goto rebind; }
            else if (errno==ENOTDIR || errno==ELOOP) result=@"UNSUPPORTED";
            goto done;
        }
        if (S_ISLNK(st.st_mode) || (index<[components count] && !S_ISDIR(st.st_mode)) ||
            (index==[components count] && !S_ISREG(st.st_mode))) { result=@"UNSUPPORTED"; goto done; }
        fd=open([current fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (fd<0) { if (errno==ELOOP) result=@"UNSUPPORTED"; goto done; }
        [fds addObject:[NSNumber numberWithInt:fd]]; [paths addObject:current];
        if (fcntl(fd,F_SETFD,FD_CLOEXEC)!=0) goto done;
        if (fstat(fd,&named)!=0 || named.st_dev!=st.st_dev || named.st_ino!=st.st_ino ||
            fstatfs(fd,&currentFS)!=0) goto done;
        if (named.st_dev!=rootStat.st_dev || memcmp(&rootFS.f_fsid,&currentFS.f_fsid,sizeof(rootFS.f_fsid))!=0 ||
            strcmp(rootFS.f_mntonname,currentFS.f_mntonname)!=0) { result=@"UNSUPPORTED"; goto done; }
        st=named;
    }
    /* Rebind every opened component before returning a usable path or absence. */
rebind:
    for (NSUInteger n=0U; n<[fds count]; n++) {
        if (fstat([[fds objectAtIndex:n] intValue],&st)!=0 ||
            lstat([[paths objectAtIndex:n] fileSystemRepresentation],&named)!=0 ||
            S_ISLNK(named.st_mode) || st.st_dev!=named.st_dev || st.st_ino!=named.st_ino) { result=@"UNAVAILABLE"; goto done; }
    }
    if ([result isEqualToString:@"ABSENT"]) {
        if (lstat([current fileSystemRepresentation],&named)==0 || errno!=ENOENT) result=@"UNAVAILABLE";
        goto done;
    }
    if (st.st_size<0 || (unsigned long long)st.st_size>(unsigned long long)maximumBytes) { result=@"OVERSIZED"; goto done; }
    *path=current; *size=[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_size]; result=@"FOUND";
done:
    for (NSNumber *handle in fds) if (close([handle intValue])!=0) result=@"UNAVAILABLE";
    return result;
}

- (NSDictionary *)inspectReadOnlyDiskImageAtAbsolutePath:(NSString *)absolutePath
                                             exactMember:(NSString *)exactMember
                                      maximumMemberBytes:(unsigned long)maximumMemberBytes
                                              maxEntries:(unsigned int)maxEntries
{
    NSDictionary *result=nil;
    [self beginImageMeter];
    @try { result=[self unmeteredInspectReadOnlyDiskImageAtAbsolutePath:absolutePath exactMember:exactMember maximumMemberBytes:maximumMemberBytes maxEntries:maxEntries]; }
    @finally { result=[self endImageMeter:result]; }
    return result;
}

- (NSDictionary *)unmeteredInspectReadOnlyDiskImageAtAbsolutePath:(NSString *)absolutePath
                                                      exactMember:(NSString *)exactMember
                                               maximumMemberBytes:(unsigned long)maximumMemberBytes
                                                       maxEntries:(unsigned int)maxEntries
{
    if (maxEntries < 1U) maxEntries = 1U;
    if (maxEntries > 10000U) maxEntries = 10000U;
    if (maximumMemberBytes == 0UL) maximumMemberBytes = 8UL * 1024UL * 1024UL;

    /* D-10 (A1): an exact_member that is not a plain relative path inside the image is malformed input; refuse before anything is
     * mounted instead of returning a complete-looking inventory that merely reports the rejection. */
    if ([exactMember isKindOfClass:[NSString class]] && [exactMember length] > 0U && !PCBLEXSafeMountedMemberName(exactMember))
        return PCBLEXModelRefusal(@"EXTERNAL_IMAGE_MEMBER_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"exact_member must be a relative path inside the image with no empty, '.' or '..' component.");

    NSDictionary *mount = [self mountReadOnlyImageAtAbsolutePath:absolutePath];
    if (![[mount objectForKey:@"ok"] boolValue]) return mount;
    /* The nested mount is part of this inspection. */
    NSDictionary *mountResult = [mount objectForKey:@"result"];
    NSArray *mountPoints = [mountResult objectForKey:@"mount_points"];
    NSString *canonicalImage = [mountResult objectForKey:@"image_path"];
    NSString *imageIdentityBefore = [mountResult objectForKey:@"image_stat_identity"];
    for (NSString *point in mountPoints) if (![self managedMountStillOwned:point]) {
        return PCBLEXHostFaultUnknown(@"EXTERNAL_MANAGED_MOUNT_CHANGED", @"MANAGED_MOUNT_IDENTITY_CURRENT",
            [NSDictionary dictionaryWithObjectsAndKeys:canonicalImage,@"image_path",mountPoints,@"mount_points",nil],
            @"The image mount could not be rebound before inventory; no inventory evidence was returned.");
    }
    NSString *attachmentMode=([[mountResult objectForKey:@"attachment_mode"] isKindOfClass:[NSString class]]
        ? [mountResult objectForKey:@"attachment_mode"] : @"STANDARD_HDIUTIL_READ_ONLY");
    NSString *archiveToolPolicy=([attachmentMode isEqualToString:@"CRAWDISKIMAGE_APPLE_HFS_FALLBACK"]
        ? @"HDIUTIL_RAW_READ_ONLY_ATTACH_DISKUTIL_HFS_READ_ONLY_MOUNT_AND_FILESYSTEM_INVENTORY"
        : @"HDIUTIL_READ_ONLY_MOUNT_AND_FILESYSTEM_INVENTORY");
    NSMutableArray *entries = [NSMutableArray array];
    BOOL truncated = NO;
    NSString *exactAbsolutePath = @"";
    NSString *materializationStatus = @"INVENTORY_ONLY_MOUNT_RETAINED_FOR_FOLLOW_UP";
    unsigned int visited = 0U;

    BOOL wantsExactMember = ([exactMember isKindOfClass:[NSString class]] && [exactMember length] > 0U);

    BOOL incomplete = NO;
    NSMutableArray *unreadablePaths=[NSMutableArray array];
    NSMutableArray *matchingRoots=[NSMutableArray array], *lookupResults=[NSMutableArray array];
    BOOL unsupported=NO, oversized=NO;
    NSArray *orderedMountPoints=[mountPoints sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *mountPoint in orderedMountPoints) {
        if (!wantsExactMember) {
            if (!truncated) PCBLEXInventoryMount(mountPoint,nil,maximumMemberBytes,maxEntries,&visited,&truncated,&incomplete,unreadablePaths,entries,&exactAbsolutePath,&materializationStatus);
        } else {
            NSString *candidate=nil; NSNumber *size=nil;
            NSString *lookup=PCBLEXLookupMountedMember(mountPoint,exactMember,maximumMemberBytes,&candidate,&size);
            if ([lookupResults count]<64U) [lookupResults addObject:[NSDictionary dictionaryWithObjectsAndKeys:mountPoint,@"mount_point",lookup,@"status",nil]];
            if ([lookup isEqualToString:@"FOUND"]) {
                [matchingRoots addObject:mountPoint];
                if ([exactAbsolutePath length]==0U) exactAbsolutePath=candidate;
                [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:exactMember,@"name",@"REGULAR_MEMBER",@"classification",mountPoint,@"mount_point",size,@"size",nil]];
            } else if ([lookup isEqualToString:@"UNAVAILABLE"]) {
                incomplete=YES; if ([unreadablePaths count]<64U) [unreadablePaths addObject:mountPoint];
            } else if ([lookup isEqualToString:@"UNSUPPORTED"]) unsupported=YES;
            else if ([lookup isEqualToString:@"OVERSIZED"]) oversized=YES;
        }
    }
    if (wantsExactMember) {
        if ([exactAbsolutePath length]>0U) materializationStatus=@"MOUNTED_EXACT_MEMBER_AVAILABLE_FOR_BINARY_LAB_IMPORT_EXTERNAL";
        else if (incomplete) materializationStatus=@"EXACT_MEMBER_LOOKUP_INCOMPLETE";
        else if (oversized) materializationStatus=@"MEMBER_RESOURCE_LIMIT_HIT";
        else if (unsupported) materializationStatus=@"EXACT_MEMBER_UNSUPPORTED_OBJECT";
        else materializationStatus=@"EXACT_MEMBER_NOT_FOUND_IN_CHECKED_ROOTS";
    }
    /* PERF-5: presentation only. A member that starts with the volume's own name is almost always a path written from
     * /Volumes; say that member paths are relative to the volume root. The lookup result is unchanged. */
    NSString *materializationGuidance=@"Use binary_lab_import_external on exactMemberAbsolutePath before detaching the managed image.";
    if (wantsExactMember && [materializationStatus isEqualToString:@"EXACT_MEMBER_NOT_FOUND_IN_CHECKED_ROOTS"]) {
        NSArray *memberComponents=[exactMember pathComponents];
        if ([memberComponents count]>1U) for (NSString *point in mountPoints) {
            if ([PCBLEXVolumeBaseName([memberComponents objectAtIndex:0]) isEqualToString:PCBLEXVolumeBaseName([point lastPathComponent])]) {
                materializationGuidance=[NSString stringWithFormat:@"exact_member is relative to the volume root, and its first component '%@' is the volume's name. If that was not intended, retry with exact_member '%@'.",
                    [memberComponents objectAtIndex:0],[NSString pathWithComponents:[memberComponents subarrayWithRange:NSMakeRange(1U,[memberComponents count]-1U)]]];
                break;
            }
        }
    }

    for (NSString *point in mountPoints) if (![self managedMountStillOwned:point]) {
        return PCBLEXHostFaultUnknown(@"EXTERNAL_MANAGED_MOUNT_CHANGED", @"MANAGED_MOUNT_IDENTITY_CURRENT",
            [NSDictionary dictionaryWithObjectsAndKeys:canonicalImage,@"image_path",mountPoints,@"mount_points",nil],
            @"The image mount could not be rebound after inventory; no inventory evidence was returned.");
    }
    NSString *imageIdentityAfter=PCBLEXImageStatIdentity(canonicalImage);
    if ([imageIdentityAfter length] == 0U || ![imageIdentityAfter isEqualToString:imageIdentityBefore]) {
        NSArray *cleanupMounts = [NSArray arrayWithArray:mountPoints];
        NSEnumerator *cleanupEnumerator = [cleanupMounts objectEnumerator];
        NSString *cleanupMount = nil;
        NSMutableArray *stillAttached = [NSMutableArray array];
        while ((cleanupMount = [cleanupEnumerator nextObject]) != nil) {
            NSDictionary *unmounted = [self unmountManagedPath:cleanupMount];   /* W4BL-01/D-04: the result is checked */
            if (![[unmounted objectForKey:@"ok"] boolValue]) [stillAttached addObject:cleanupMount];
        }
        return PCRefusalWithExtras(PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_CHANGED_DURING_INVENTORY", PC_DISP_SCIENTIFIC,
            ([stillAttached count] == 0U
                ? @"The disk image changed while Pantheon Code was performing read-only inventory; the inventory was rejected and its managed mounts were detached."
                : @"The disk image changed while Pantheon Code was performing read-only inventory; the inventory was rejected, but detaching one or more managed mounts FAILED and they remain attached (see mounts_still_attached; detach them with binary_lab_unmount_image)."), nil),
            [NSDictionary dictionaryWithObjectsAndKeys:stillAttached,@"mounts_still_attached",
                [NSNumber numberWithBool:([stillAttached count] == 0U)],@"managed_mounts_detached",nil]);
    }

    return PCBLEXOK(@"binary_lab_inspect_archive_package",
        [NSDictionary dictionaryWithObjectsAndKeys:
            canonicalImage, @"path",
            imageIdentityBefore, @"image_stat_identity",
            @"APPLE_DISK_IMAGE_READ_ONLY_MOUNT", @"format",
            archiveToolPolicy, @"archiveToolPolicy",
            attachmentMode, @"attachment_mode",
            ([mountResult objectForKey:@"raw_device"] != nil ? [mountResult objectForKey:@"raw_device"] : @""), @"raw_device",
            ([mountResult objectForKey:@"hfs_slice"] != nil ? [mountResult objectForKey:@"hfs_slice"] : @""), @"hfs_slice",
            entries, @"entries",
            mountPoints, @"mount_points",
            [NSNumber numberWithBool:YES], @"read_only",
            [NSNumber numberWithBool:YES], @"mount_retained_for_follow_up",
            @"binary_lab_unmount_image", @"detach_with",
            [NSNumber numberWithBool:[[mountResult objectForKey:@"licence_prompt_detected"] boolValue]], @"licence_prompt_detected",
            [NSNumber numberWithBool:[[mountResult objectForKey:@"licence_accepted"] boolValue]], @"licence_accepted",
            @"RECOGNISED_HDIUTIL_LICENCE_GATE_ONLY", @"interactive_policy_scope",
            (wantsExactMember ? exactMember : @""), @"exactMember",
            exactAbsolutePath, @"exactMemberAbsolutePath",
            [NSNumber numberWithBool:NO], @"materializedExactMember",
            materializationGuidance, @"materializationGuidance",
            materializationStatus, @"materializationStatus",
            [NSNumber numberWithUnsignedLong:maximumMemberBytes], @"maximumMemberBytes",
            [NSNumber numberWithBool:(!wantsExactMember && !truncated && !incomplete)], @"complete",
            (wantsExactMember ? @"EXACT_MEMBER_ONLY" : @"FULL_INVENTORY"), @"inspectionScope",
            (wantsExactMember ? @"Only the requested path was checked; full inventory was not performed." : @"Bounded recursive inventory."), @"inspectionScopeDescription",
            matchingRoots, @"exactMemberMatchingRoots",
            lookupResults, @"exactMemberLookupResults",
            [NSNumber numberWithBool:([matchingRoots count]>1U)], @"exactMemberAmbiguous",
            [NSNumber numberWithBool:truncated], @"truncated",
            unreadablePaths, @"unreadablePaths",
            [NSNumber numberWithUnsignedInt:64U], @"unreadablePathsLimit",
            [NSNumber numberWithBool:incomplete], @"inventoryIncomplete",
            (truncated ? @"ENTRY_LIMIT" : @""), @"resourceLimitHit",
            nil]);
}

/* PERF-5: presentation only, for discovery results (list, find). When a path is on /Volumes/<name> that is not a Pantheon-managed
 * attachment while a managed mount with the same base volume name exists, say so and name the managed mount. */
- (NSDictionary *)resultWithManagedMountNote:(NSDictionary *)result forAbsolutePath:(NSString *)absolutePath
{
    NSDictionary *payload=[result objectForKey:@"result"];
    if (![[result objectForKey:@"ok"] boolValue] || ![payload isKindOfClass:[NSDictionary class]] || ![absolutePath isKindOfClass:[NSString class]] || [_managedMounts count]==0U) return result;
    NSArray *components=[[absolutePath stringByStandardizingPath] pathComponents];
    if ([components count]<3U || ![[components objectAtIndex:0] isEqualToString:@"/"] || ![[components objectAtIndex:1] isEqualToString:@"Volumes"]) return result;
    NSString *volume=[@"/Volumes" stringByAppendingPathComponent:[components objectAtIndex:2]];
    if ([_managedMounts objectForKey:volume]!=nil) return result;
    NSMutableArray *siblings=[NSMutableArray array];
    for (NSString *point in [[_managedMounts allKeys] sortedArrayUsingSelector:@selector(compare:)])
        if ([PCBLEXVolumeBaseName([point lastPathComponent]) isEqualToString:PCBLEXVolumeBaseName([volume lastPathComponent])])
            [siblings addObject:[NSString stringWithFormat:@"%@ (image %@)",point,[_managedMounts objectForKey:point]]];
    if ([siblings count]==0U) return result;
    NSMutableDictionary *annotated=[NSMutableDictionary dictionaryWithDictionary:payload];
    [annotated setObject:[NSString stringWithFormat:@"%@ is not a Pantheon-managed image mount. Pantheon's managed mount of the same volume name: %@. Imports carry verified image attribution only from below a managed mount.",
        volume,[siblings componentsJoinedByString:@"; "]] forKey:@"managed_mount_note"];
    NSMutableDictionary *wrapped=[NSMutableDictionary dictionaryWithDictionary:result]; [wrapped setObject:annotated forKey:@"result"];
    return wrapped;
}

- (NSString *)ownerMutationFingerprintForScope:(NSString *)scope
{
    if ([scope isEqual:@"EXTERNAL_STORE"]) {
        return PCBLEXExternalStoreReadOnlyFingerprint(_workspaceRoot);
    }
    if ([scope isEqual:@"EXTERNAL_MOUNTS"]) {
        NSArray *keys=[[_managedMounts allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSMutableArray *parts=[NSMutableArray array];
        NSEnumerator *e=[keys objectEnumerator]; NSString *key;
        while ((key=[e nextObject])!=nil) [parts addObject:[NSString stringWithFormat:@"%@=%@",key,[_managedMounts objectForKey:key]]];
        return [parts componentsJoinedByString:@"\n"];
    }
    return nil;
}

- (NSArray *)managedMountPoints
{
    return [_managedMounts allKeys];
}

- (NSDictionary *)unmountManagedPath:(NSString *)mountPath
{
    if (![mountPath isKindOfClass:[NSString class]] || [_managedMounts objectForKey:mountPath] == nil)
        return PCBLEXModelRefusal(@"EXTERNAL_UNMOUNT_NOT_MANAGED", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"Pantheon Code may detach only a mount point created by binary_lab_mount_image in this process.");

    if (![self managedMountBindingHolds:mountPath])
        return PCBLEXHostFault(@"EXTERNAL_MANAGED_MOUNT_CHANGED", @"MANAGED_MOUNT_IDENTITY_CURRENT", PCBLEXStage(@"unmountManagedPath"), @"The retained image, device and mount point could not be rebound; no detach was attempted.");
    NSString *rawDevice=[[[_managedRawMountDevices objectForKey:mountPath] retain] autorelease];
    NSString *detachTarget=([rawDevice isKindOfClass:[NSString class]] && [rawDevice length]>0U ? rawDevice : mountPath);
    NSDictionary *taskResult = [self runTaskAtPath:@"/usr/bin/hdiutil"
        arguments:[NSArray arrayWithObjects:@"detach", detachTarget, nil]
        operation:@"unmount_image"
        subject:mountPath
        timeout:60.0];
    if ([taskResult objectForKey:@"ok"] != nil && ![[taskResult objectForKey:@"ok"] boolValue]) return taskResult;
    int detachExit;
    if (!PCBLEXTaskExitStatus([taskResult objectForKey:@"exit_status"], &detachExit))
        return PCBLEXHostFaultUnknown(@"BINARY_LAB_HOST_OPERATION_FAILED", @"IMAGE_DETACH_STATUS_VALID", PCBLEXStage(@"unmountManagedPath"), @"The detach returned a malformed exit status; its effect is unknown and the mount remains tracked.");
    if (detachExit != 0)
        return PCBLEXEnvironmentRefusal(@"EXTERNAL_IMAGE_DETACH_FAILED", PC_DISP_SCIENTIFIC, [taskResult objectForKey:@"stderr"], nil);

    [self closeMountWitness:[_managedMountWitnesses objectForKey:mountPath]]; [_managedMountWitnesses removeObjectForKey:mountPath];
    NSString *image = [[_managedMounts objectForKey:mountPath] retain];
    [_managedMounts removeObjectForKey:mountPath];
    [_managedMountDevices removeObjectForKey:mountPath];
    [_managedMountImageIdentities removeObjectForKey:mountPath];
    [_managedRawMountDevices removeObjectForKey:mountPath];
    NSDictionary *result = PCBLEXOK(@"binary_lab_unmount_image",
        [NSDictionary dictionaryWithObjectsAndKeys:
            mountPath, @"mount_path", (image != nil ? image : @""), @"image_path",
            ([rawDevice length]>0U ? @"CRAWDISKIMAGE_APPLE_HFS_FALLBACK" : @"STANDARD_HDIUTIL_READ_ONLY"),@"attachment_mode",nil]);
    [image release];
    return result;
}

- (NSString *)safeExternalEvidenceRoot:(NSString **)errorMessage
{
    NSDictionary *workspaceAttributes=[[NSFileManager defaultManager] fileAttributesAtPath:_workspaceRoot traverseLink:NO];
    if (![[workspaceAttributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) {
        if (errorMessage != NULL) *errorMessage = @"The active workspace root is no longer an owned directory.";
        return nil;
    }
    NSString *workingRoot=PCBLEXOwnedDirectoryChild(_workspaceRoot,@"99-Working",YES);
    if (workingRoot==nil) {
        if (errorMessage != NULL) *errorMessage = @"99-Working is not an owned workspace directory.";
        return nil;
    }
    NSString *evidenceRoot=PCBLEXOwnedDirectoryChild(workingRoot,@"PantheonExternalEvidence",YES);
    if (evidenceRoot==nil && errorMessage != NULL)
        *errorMessage = @"PantheonExternalEvidence is not an owned workspace directory.";
    return evidenceRoot;
}

- (NSDictionary *)importAbsolutePath:(NSString *)absolutePath role:(NSString *)role
{ return [self importAbsolutePath:absolutePath role:role sourceIdentity:NULL]; }

- (NSDictionary *)importAbsolutePath:(NSString *)absolutePath role:(NSString *)role sourceIdentity:(NSDictionary **)identity
{
    NSDictionary *result=nil;
    [self beginImageMeter];
    @try { result=[self unmeteredImportAbsolutePath:absolutePath role:role sourceIdentity:identity]; }
    @finally { result=[self endImageMeter:result]; }
    return result;
}

- (NSDictionary *)unmeteredImportAbsolutePath:(NSString *)absolutePath role:(NSString *)role sourceIdentity:(NSDictionary **)identity
{
    NSDictionary *observed=nil;
    if (identity!=NULL) *identity=nil;
    BOOL isDirectory = NO;
    NSString *error = nil;
    NSString *canonical = [self canonicalReadableAbsolutePath:absolutePath isDirectory:&isDirectory error:&error];
    if (canonical == nil) return PCBLEXModelRefusal(@"EXTERNAL_IMPORT_SOURCE_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
    if (![role isKindOfClass:[NSString class]] || [role length] == 0)
        return PCBLEXModelRefusal(@"EXTERNAL_IMPORT_ROLE_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"binary_lab_import_external requires a precise evidence role.");
    NSString *sourceManagedMount=nil; BOOL sourceMountAmbiguous=NO;
    for (NSString *point in _managedMounts) if ([self path:canonical isAtOrBelowMountPoint:point]) {
        if (sourceManagedMount!=nil) sourceMountAmbiguous=YES;
        else sourceManagedMount=point;
    }
    if (sourceManagedMount!=nil && !sourceMountAmbiguous) [self meterImage:[_managedMounts objectForKey:sourceManagedMount]];
    BOOL sourceMountInitiallyOwned=(sourceManagedMount!=nil && !sourceMountAmbiguous && [self managedMountStillOwned:sourceManagedMount]);

    PCBLEXImportCleanupWitness cleanup;
    NSDictionary *importResult = nil;
    PCBLEXImportBeginCleanupWitness(&cleanup,_workspaceRoot);
    @try {
    NSString *evidenceRoot = [self safeExternalEvidenceRoot:&error];
    if (evidenceRoot == nil) return PCBLEXHostFaultUnknown(@"EXTERNAL_IMPORT_DESTINATION_INVALID", @"EXTERNAL_IMPORT_DESTINATION_VALID", PCBLEXStage(@"importAbsolutePath"), error);

    NSString *container = PCBLEXMintOwnedOutputContainer(evidenceRoot,@"IMPORT");
    if (container==nil)
        return PCBLEXOutputMintFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"EXTERNAL_IMPORT_CREATABLE", PCBLEXStage(@"importAbsolutePath"), @"Could not create an owned external-evidence import container.");
    if (!PCBLEXImportBindCleanupContainer(&cleanup,evidenceRoot,container))
        return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"IMPORT_CONTAINER_WRITABLE", PCBLEXStage(@"importAbsolutePath"), @"Could not bind the import container to its original owned directory."), &cleanup);

    NSString *baseName = [canonical lastPathComponent];
    if ([baseName length] == 0 || [baseName isEqualToString:@"/"]) baseName = @"artifact";
    NSString *payloadDirectory = PCBLEXOwnedDirectoryChild(container,@"payload",YES);
    if (payloadDirectory == nil) {
        return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"IMPORT_CONTAINER_WRITABLE", PCBLEXStage(@"importAbsolutePath"), @"Could not create the import payload directory."), &cleanup);
    }
    NSString *destination = [payloadDirectory stringByAppendingPathComponent:baseName];
    {   /* G5C16 rule IC: the side of a failed copy decides the class. */
        PCBLEXCopySide copySide=PCBLEXCopySideNone; int copyErrno=0;
        if (!PCBLEXCopyItem(canonical, destination, &copySide, &copyErrno, &observed)) {
            if (copySide==PCBLEXCopySideDestination && copyErrno==PCBLEX_COPY_MISMATCH) {   /* D-05: the copy differs from its source */
                /* A source changed after a correct copy is an ordinary failed
                 * import. Distinguish it only with a positive comparison against
                 * the existing identity observed while copying. An unavailable or
                 * unchanged source leaves the original unexplained-copy failure. */
                NSString *copiedHash=[observed objectForKey:@"sha256"], *currentHash=nil;
                if ([[observed objectForKey:@"kind"] isEqual:@"TREE_MANIFEST_V1"])
                    currentHash=[[PCEpistemicLedger treeManifestIdentityForDirectoryAtPath:canonical error:NULL] objectForKey:@"sha256"];
                else if ([[observed objectForKey:@"kind"] isEqual:@"REGULAR_FILE_SHA256_V1"])
                    currentHash=[self sha256ForRegularFileAtPath:canonical failure:NULL];
                if ([copiedHash length]==64U && [currentHash length]==64U && ![copiedHash isEqualToString:currentHash])
                    return PCBLEXImportRefusalAfterCleanup(PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC,
                        @"The external source changed after its bytes were copied; the import could not be verified.",
                        [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"path",@"COPY_VERIFY_SOURCE_CHANGED",@"stage",copiedHash,@"copied_source_sha256",currentHash,@"current_source_sha256",nil]), &cleanup);
                return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"IMPORT_COPY_IDENTICAL",
                    [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"source_path",destination,@"path",@"COPY_VERIFY",@"stage",nil],
                    @"The copy could not be verified against its source, which may have changed during import."), &cleanup);
            }
            if (copySide==PCBLEXCopySideDestination)
                return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"IMPORT_CONTAINER_WRITABLE",
                    [NSDictionary dictionaryWithObjectsAndKeys:destination,@"path",[NSNumber numberWithInt:copyErrno],@"errno",@"COPY_DESTINATION",@"stage",nil],
                    @"Pantheon Code could not write the import into its owned external-evidence container."), &cleanup);
            return PCBLEXImportRefusalAfterCleanup(PCBLEXEnvironmentRefusal(@"EXTERNAL_IMPORT_COPY_FAILED", PC_DISP_SCIENTIFIC,
                [NSString stringWithFormat:@"The external source could not be read completely during import (%s).", strerror(copyErrno)],
                [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"path",[NSNumber numberWithInt:copyErrno],@"errno",nil]), &cleanup);
        }
    }

    NSDictionary *sourceAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:NULL];
    PCBLEXHashFailure sourceHashFailure=PCBLEXHashFailureNone, destinationHashFailure=PCBLEXHashFailureNone;
    NSString *sourceHash = (!isDirectory ? [self sha256ForRegularFileAtPath:canonical failure:&sourceHashFailure] : nil);
    NSString *destinationHash = (!isDirectory ? [self sha256ForRegularFileAtPath:destination failure:&destinationHashFailure] : nil);
    if (!isDirectory && ([sourceHash length] == 0 || ![sourceHash isEqualToString:destinationHash])) {
        /* G5C16 rule IH (amend-provenance §4.3; EXTERNAL_IMPORT_HASH_MISMATCH retired): the source's own hash failure
         * first; on a mismatch a second source hash separates an unstable source from a wrong copy. */
        NSString *sourceHashAgain = ([sourceHash length] > 0 ? [self sha256ForRegularFileAtPath:canonical failure:NULL] : nil);
        if ([sourceHash length] == 0)
            return PCBLEXImportRefusalAfterCleanup(PCBLEXHashFailureRefusal(@"EXTERNAL_PATH_INVALID", PC_DISP_MODEL_OBLIGATION, sourceHashFailure, canonical, @"The external source is not a readable regular file."), &cleanup);
        if (![sourceHash isEqualToString:sourceHashAgain])
            return PCBLEXImportRefusalAfterCleanup(PCBLEXEnvironmentRefusal(@"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC, @"The external source changed during import; nothing was retained. Repeat against a stable source.",
                [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"path",nil]), &cleanup);
        return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_CREATE_FAILED", @"IMPORT_COPY_IDENTICAL",
            [NSDictionary dictionaryWithObjectsAndKeys:canonical,@"source_path",destination,@"path",sourceHash,@"source_sha256",
                (destinationHash != nil ? destinationHash : @""),@"destination_sha256",[NSString stringWithUTF8String:pc_bfr_failure_name(destinationHashFailure)],@"destination_hash_failure",@"COPY_VERIFY",@"stage",nil],
            @"The imported copy did not hash-identically to its stable source."), &cleanup);
    }

    BOOL sourceMountConfirmed=(sourceMountInitiallyOwned && [self managedMountStillOwned:sourceManagedMount]);
    NSString *relativeDestination = [destination substringFromIndex:[_workspaceRoot length]];
    while ([relativeDestination hasPrefix:@"/"]) relativeDestination = [relativeDestination substringFromIndex:1];
    NSMutableDictionary *provenance = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        absolutePath, @"requestedSourcePath",
        canonical, @"canonicalSourcePath",
        role, @"role",
        @"LOCAL_EXTERNAL_UNVERIFIED", @"trustClassification",
        relativeDestination, @"workspaceRelativePath",
        destination, @"workspaceAbsolutePath",
        [NSNumber numberWithBool:isDirectory], @"sourceIsDirectory",
        [NSDate date], @"acquiredAt",
        nil];
    if ([sourceAttrs objectForKey:NSFileSize] != nil) [provenance setObject:[sourceAttrs objectForKey:NSFileSize] forKey:@"sourceSize"];
    if (sourceHash != nil) [provenance setObject:sourceHash forKey:@"sourceSHA256"];
    if (destinationHash != nil) [provenance setObject:destinationHash forKey:@"destinationSHA256"];
    if (isDirectory) {
        NSString *contents=PCBLEXOwnedDirectoryChild(destination,@"Contents",NO);
        NSString *plist=(contents!=nil ? PCBLEXOwnedRegularChild(contents,@"Info.plist",NO) : nil);
        NSDictionary *bundleInfo=(plist!=nil ? PCBLEXReadBoundDictionaryPropertyList(plist) : nil);
        NSString *bundleExecutable = [bundleInfo objectForKey:@"CFBundleExecutable"];
        if ([bundleInfo isKindOfClass:[NSDictionary class]] && PCBundleExecutableNameIsPlain(bundleExecutable)) {
            NSString *sourceExecutable = [[canonical stringByAppendingPathComponent:@"Contents/MacOS"] stringByAppendingPathComponent:bundleExecutable];
            NSString *destinationExecutable = [[destination stringByAppendingPathComponent:@"Contents/MacOS"] stringByAppendingPathComponent:bundleExecutable];
            NSString *sourceExecutableHash = [self sha256ForRegularFileAtPath:sourceExecutable failure:NULL];
            NSString *destinationExecutableHash = [self sha256ForRegularFileAtPath:destinationExecutable failure:NULL];
            NSString *sourcePlistHash = [self sha256ForRegularFileAtPath:[canonical stringByAppendingPathComponent:@"Contents/Info.plist"] failure:NULL];
            NSString *destinationPlistHash = [self sha256ForRegularFileAtPath:[destination stringByAppendingPathComponent:@"Contents/Info.plist"] failure:NULL];
            id packageType=[bundleInfo objectForKey:@"CFBundlePackageType"];
            if ([packageType isKindOfClass:[NSString class]] && [packageType isEqualToString:@"KEXT"])
                [provenance setObject:@"KEXT_BUNDLE" forKey:@"artifactClass"];
            if ([bundleInfo objectForKey:@"CFBundleIdentifier"] != nil) [provenance setObject:[bundleInfo objectForKey:@"CFBundleIdentifier"] forKey:@"bundleIdentifier"];
            if ([bundleInfo objectForKey:@"CFBundleVersion"] != nil) [provenance setObject:[bundleInfo objectForKey:@"CFBundleVersion"] forKey:@"bundleVersion"];
            if (sourceExecutableHash != nil) [provenance setObject:sourceExecutableHash forKey:@"sourceExecutableSHA256"];
            if (destinationExecutableHash != nil) [provenance setObject:destinationExecutableHash forKey:@"destinationExecutableSHA256"];
            if (sourcePlistHash != nil) [provenance setObject:sourcePlistHash forKey:@"sourceInfoPlistSHA256"];
            if (destinationPlistHash != nil) [provenance setObject:destinationPlistHash forKey:@"destinationInfoPlistSHA256"];
            [provenance setObject:@"ORIGIN_PATH_AND_COMPONENT_HASHES_RETAINED_RELEASE_LINEAGE_REQUIRES_SEPARATE_EVIDENCE" forKey:@"releaseLineageStatus"];
        }
    }
    if (sourceManagedMount!=nil) {
        if (!sourceMountConfirmed)
            [provenance setObject:@"UNAVAILABLE_MANAGED_MOUNT_NOT_REBOUND" forKey:@"sourceContainerAttributionStatus"];
        else {
            NSString *sourceImage=[_managedMounts objectForKey:sourceManagedMount];
            NSString *rawDevice=[_managedRawMountDevices objectForKey:sourceManagedMount];
            [provenance setObject:@"VERIFIED_MANAGED_IMAGE" forKey:@"sourceContainerAttributionStatus"];
            [provenance setObject:sourceManagedMount forKey:@"sourceContainerMountPath"];
            if (sourceImage!=nil) {
                [provenance setObject:sourceImage forKey:@"sourceContainerImagePath"];
                /* Preserve the exact identity checked for the managed mount. */
                NSString *imageIdentity=[_managedMountImageIdentities objectForKey:sourceManagedMount];
                if (imageIdentity!=nil) [provenance setObject:imageIdentity forKey:@"sourceContainerImageIdentity"];
            }
            if ([rawDevice length]>0U) { [provenance setObject:@"CRAWDISKIMAGE_APPLE_HFS_FALLBACK" forKey:@"sourceContainerAttachmentMode"]; [provenance setObject:rawDevice forKey:@"sourceContainerRawDevice"]; }
            else [provenance setObject:@"STANDARD_HDIUTIL_READ_ONLY" forKey:@"sourceContainerAttachmentMode"];
        }
    }

    NSString *provenancePath = [container stringByAppendingPathComponent:@"provenance.plist"];
    NSString *relativeProvenance = [provenancePath substringFromIndex:[_workspaceRoot length]];
    while ([relativeProvenance hasPrefix:@"/"]) relativeProvenance = [relativeProvenance substringFromIndex:1];
    [provenance setObject:relativeProvenance forKey:@"provenanceWorkspaceRelativePath"];
    if (!PCDurableWriteObject(provenance, provenancePath)) {
        return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_PROVENANCE_FAILED", @"EXTERNAL_IMPORT_PROVENANCE_DURABLE", PCBLEXStage(@"importAbsolutePath"), @"The copied artifact was removed because provenance could not be persisted."), &cleanup);
    }

    NSString *boundSidecar = PCBLEXOwnedRegularChild(container,@"provenance.plist",NO);
    NSDictionary *readback = (boundSidecar != nil ? PCBLEXReadBoundDictionaryPropertyList(boundSidecar) : nil);
    NSData *expectedBytes = [NSPropertyListSerialization dataFromPropertyList:provenance format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    id expected = (expectedBytes != nil ? [NSPropertyListSerialization propertyListFromData:expectedBytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    NSString *boundPayload = nil;
    if (isDirectory) {
        NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:destination traverseLink:NO];
        NSString *resolved = [[destination stringByStandardizingPath] stringByResolvingSymlinksInPath];
        if ([[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory] && [resolved isEqual:destination]) boundPayload = resolved;
    } else boundPayload = PCWorkspaceIdentityExistingRegularDescendant(payloadDirectory,destination);
    NSString *finalHash = (!isDirectory && boundPayload != nil ? [self sha256ForRegularFileAtPath:boundPayload failure:NULL] : nil);
    if (expected == nil || ![readback isEqual:expected] || boundPayload == nil || ![boundPayload isEqual:destination] ||
        (!isDirectory && ![sourceHash isEqual:finalHash])) {
        return PCBLEXImportRefusalAfterCleanup(PCBLEXHostFault(@"EXTERNAL_IMPORT_PROVENANCE_FAILED", @"EXTERNAL_IMPORT_PROVENANCE_DURABLE", PCBLEXStage(@"importAbsolutePath"), @"The imported payload or provenance could not be rebound to its published content."), &cleanup);
    }

    if (identity!=NULL) *identity=observed;
    importResult = PCBLEXOK(@"binary_lab_import_external", provenance);
    } @finally {
        (void)PCBLEXImportCloseCleanupWitness(&cleanup);
    }
    return importResult;
}

- (void)cleanupManagedMountsForDealloc
{
    if (_managedMounts == nil || [_managedMounts count] == 0)
        return;

    /*
     * Destruction can itself be triggered while an outer autorelease pool is
     * draining.  Give best-effort hdiutil cleanup an independent temporary
     * lifetime and do not manufacture public tool-result dictionaries here.
     */
    NSAutoreleasePool *cleanupPool = [[NSAutoreleasePool alloc] init];
    NSArray *mountPoints = [[_managedMounts allKeys] copy];
    NSEnumerator *enumerator = [mountPoints objectEnumerator];
    NSString *mountPoint = nil;
    while ((mountPoint = [enumerator nextObject]) != nil) {
        if (![self managedMountBindingHolds:mountPoint]) continue;
        NSString *rawDevice=[_managedRawMountDevices objectForKey:mountPoint];
        NSString *detachTarget=([rawDevice isKindOfClass:[NSString class]] && [rawDevice length]>0U ? rawDevice : mountPoint);
        (void)[self runTaskAtPath:@"/usr/bin/hdiutil"
            arguments:[NSArray arrayWithObjects:@"detach", detachTarget, nil]
            operation:@"unmount_image_cleanup"
            subject:mountPoint
            timeout:60.0];
    }
    for (NSDictionary *witness in [_managedMountWitnesses allValues]) [self closeMountWitness:witness]; [_managedMountWitnesses removeAllObjects];
    [_managedMounts removeAllObjects];
    [_managedMountDevices removeAllObjects];
    [_managedMountImageIdentities removeAllObjects];
    [_managedRawMountDevices removeAllObjects];
    [mountPoints release];
    [cleanupPool drain];
}

- (void)dealloc
{
    /* _progressDelegate is non-owning; never message it during teardown. */
    _progressDelegate = nil;
    [self cleanupManagedMountsForDealloc];
    [_managedMounts release];
    [_managedMountWitnesses release];
    [_managedMountDevices release];
    [_managedMountImageIdentities release];
    [_managedRawMountDevices release];
    [_findHistory release];
    [_licenceLogMemory release];
    [_workspaceRoot release];
    [super dealloc];
}

@end
