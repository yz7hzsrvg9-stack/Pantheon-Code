#import "PCToolExecutor.h"
#import "PCRefusalDeclaration.h"
#import "../Stage16/PCActionIdentity.h"      /* G5C16 R11: PCActionArgumentFingerprint (one canonicalization, one hash); re-homed from the retired liveness controller */
#include "../Stage16/PCMutationJournal.h"
#include "../Stage16/PCFaultPoint.h"   /* IR1 R-05: Debug-only named fault points; ((void)0) in Release.  Also PC_FAULT_THROW (G5C16 S2-b / M3.6), moved here from the retired PCRunBoundaryFault.h */
#import "../Stage16/PCTransactionAdapter.h"
#include "../Stage16/PCTransactionCore.h"   /* G5C14b D-06: pc_tx_register_direct_currency */
#include "../BinaryLab/PCBinaryLabMutationSemantics.h"
#include "../Stage16/PCResourceLedgerCore.h"   /* G5C14b R-G1: pc_ra_call_request_admissible */
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/stat.h>
#include <errno.h>
#import "../Stage16/PCLineageOwner.h"
#include "../Stage16/PCLineageCore.h"
#import "../JSON/PCJSON.h"
#import "PCCapabilityAuthority.h"
#import "../Workspace/PCWorkspace.h"
#import "../Changes/PCChangeLedger.h"
#import "../Changes/PCFileTransaction.h"
#include "../Changes/PCDurableFile.h"
#import "../Build/PCBuildManager.h"
@interface NSObject (PCReceiptSettledOrigin)
- (BOOL)receiptSettledOriginTransaction:(NSString *)transaction capability:(NSString *)capability origin:(NSDictionary *)receipt;
- (int)verifyPendingImportTransaction:(NSString *)transaction capability:(NSString *)capability receipt:(NSDictionary *)receipt;
@end

@interface PCBuildManager (PCToolBuildCustody)
- (BOOL)hasUnsettledBuildOperation;
@end
#import "../Build/PCBuildHistoryStore.h"
#import "../Build/PCBuildDiagnosticParser.h"
#import "../Runtime/PCRuntimeManager.h"
@interface PCRuntimeManager (PCToolTaskCustody)
- (BOOL)hasUnsettledRuntimeOperationForTaskIdentifier:(NSString *)taskIdentifier;
@end
#import "../Debugger/PCDebuggerManager.h"
@interface PCDebuggerManager (PCToolTaskCustody)
- (BOOL)hasUnsettledOperationForTaskIdentifier:(NSString *)taskIdentifier;
@end
#import "../BinaryLab/PCBinaryLabManager.h"
#include "../BinaryLab/PCConclusionConditions.h"
#import "../Epistemic/PCEpistemicLedger.h"
#import "../BinaryLab/PCBinaryLabExternalEvidenceManager.h"
#import "../BinaryLab/PCBinaryLabStaticEvidenceManager.h"
#import "../BinaryLab/PCBinaryLabObservationManager.h"
#import "../BinaryLab/PCBinaryLabConcurrencyManager.h"
#import "../BinaryLab/PCBinaryLabAutonomyManager.h"
#import "../BinaryLab/PCBinaryLabReconstructionManager.h"
#import "../BinaryLab/PCReferenceResolver.h"
#import "../BinaryLab/PCInvestigationIntentLayer.h"
#include "../Conductor/PCConductorCore.h"
@interface PCBinaryLabReconstructionManager (PCReceiptRead)
- (NSDictionary *)recordNamed:(NSString *)identifier inDirectory:(NSString *)directory availability:(int *)availability;
@end
@interface PCBinaryLabManager (PCToolPrebindVerification)
- (BOOL)prebindScientificTransactionsForInvestigation:(NSString *)investigation adapter:(PCTransactionAdapter *)adapter stateRoot:(NSString *)stateRoot record:(const pc_cond_record *)record conductor:(id)conductor detail:(NSString **)detail;
- (BOOL)finishFailedInvalidationRecoveries:(PCTransactionAdapter *)adapter;
- (BOOL)finishVerifiedScientificRecoveriesForInvestigation:(NSString *)investigation adapter:(PCTransactionAdapter *)adapter stateRoot:(NSString *)stateRoot record:(const pc_cond_record *)record conductor:(id)conductor detail:(NSString **)detail;
- (BOOL)hasIncompleteScientificMutation;
- (BOOL)prebindCompletedCommandEvidence:(NSDictionary *)result arguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn hash:(NSString *)hash investigation:(NSString *)investigation;
@end
#import "../Epistemic/PCEvidenceIntegrityCore.h"   /* PCEINegativeClaimFrontierCurrent */
#import "../Networking/PCWebResearchManager.h"
#import "../Networking/PCHTTPClient.h"

@interface PCBinaryLabExternalEvidenceManager (PCWebStopCheck)
- (BOOL)externalEvidenceCancellationRequested;
@end
#import "PCPolicyEngine.h"
#import "PCCommandPolicy.h"
#import "PCEnvironmentInspector.h"
#import "../Terminal/PCCommandRunner.h"
@interface PCCommandRunner (PCCommandReplayCustody)
- (BOOL)ownerCustodySettled;
@end
#import "../Project/PCBuildSystemDiscovery.h"

static NSDictionary *PCToolResultWithScientificCommit(NSDictionary *result, NSDictionary *commit);

/* Retrieval preserves the qualifications already established by the Build
 * owner. Missing legacy facts stay unknown; no success is recalculated here. */
static void PCToolCopyBuildQualifications(NSMutableDictionary *payload, NSDictionary *owner)
{
    NSArray *keys=[NSArray arrayWithObjects:@"build_identifier",@"workspace_root",@"action",
        @"build_truth_state",@"build_truth_conflict",@"diagnostic_capture_complete",@"diagnostics_truncated",@"diagnostic_capture_source",
        @"build_history_persisted",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",
        @"build_truth_conflict_reason",@"build_history_persistence_error",@"launch_error",@"invocation_error",nil];
    for (NSString *key in keys) {
        id value=[owner objectForKey:key];
        if (value!=nil) [payload setObject:value forKey:key];
    }
}

static BOOL PCToolRetainedOriginTurnEquals(id value, unsigned int turn)
{
    const char *type;
    if (turn==0U || ![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    type=[value objCType];
    if (type==NULL || type[0]=='\0' || type[1]!='\0' || strchr("csilqCSILQ",type[0])==NULL) return NO;
    if (strchr("csilq",type[0])!=NULL && [value longLongValue]<=0LL) return NO;
    return [value unsignedLongLongValue]==(unsigned long long)turn;
}

@interface PCBuildSystemDiscovery (PCToolExecutorOwnedTestOrigin)
+ (NSString *)ownedRegularFileAtWorkspaceRoot:(NSString *)workspaceRoot
                                 relativePath:(NSString *)relativePath;
@end

/* RC583 P1 (field defect AGENTTASK-A44CAC78DCACF072 seq 4184-4314): these string fields were listed as always required, so
 * the strict schema pass gave them no "" sentinel and C02 static validation refused "" as MISSING, although each one's own
 * description asks for "" in some mode (no admissible value then existed: DYLD_DIAGNOSTIC required source_path "" and C02
 * refused it).  They are now optional with the declared "" sentinel, which the gateway resolves to "absent".  Their
 * executors were written for a string that may be empty, so the absent key is restored to "" here, at the one dispatch
 * boundary: every call admitted before RC583 carried a non-empty string and reaches its executor unchanged.
 * QUALIFICATION/static/rc583_sentinel_audit.py proves no other required field asks for an empty value. */
static const char *const PCToolEmptyStringFields[][2] = {
    {"binary_lab_check_pathway", "reconsideration_rationale"},
    {"binary_lab_create_repair_candidate", "library_identifier"},
    {"binary_lab_create_repair_candidate", "library_version"},
    {"binary_lab_create_repair_candidate", "expected_hex"},
    {"binary_lab_create_repair_candidate", "replacement_hex"},
    {"binary_lab_capture_web_evidence", "research_scope_identifier"},
    {"binary_lab_capture_runtime_observation", "executable_path"},
    {"binary_lab_capture_runtime_observation", "source_path"},
    {"binary_lab_classify_ppc_failure_observation", "expected_value"},
    {"binary_lab_classify_ppc_failure_observation", "observed_value"},
    {"binary_lab_classify_ppc_failure_observation", "effective_address"},
    /* RC584 WO-01 (FAM-1): fields whose own descriptions offer an empty value but that were still listed as always required (so C02
     * refused "" as MISSING).  They now take the declared "" sentinel exactly as the eleven above did; their executors were written
     * for a string that may be empty. */
    {"binary_lab_classify_ppc_failure_observation", "crash_evidence_identifier"},
    {"binary_lab_capture_network_evidence", "interface"},
    {"binary_lab_capture_network_evidence", "target_host"},
    {NULL, NULL}
};

static NSDictionary *PCToolArgumentsRestoringEmptyStrings(NSString *toolName, NSDictionary *arguments)
{
    NSMutableDictionary *restored = nil;
    const char *name = [toolName UTF8String];
    unsigned int i;
    if (name == NULL || ![arguments isKindOfClass:[NSDictionary class]]) return arguments;
    for (i = 0U; PCToolEmptyStringFields[i][0] != NULL; i++) {
        NSString *key;
        if (strcmp(PCToolEmptyStringFields[i][0], name) != 0) continue;
        key = [NSString stringWithUTF8String:PCToolEmptyStringFields[i][1]];
        if ([arguments objectForKey:key] != nil) continue;
        if (restored == nil) restored = [NSMutableDictionary dictionaryWithDictionary:arguments];
        [restored setObject:@"" forKey:key];
    }
    return (restored != nil ? (NSDictionary *)restored : arguments);
}

static id PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(id object)
{
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *sanitized=[NSMutableDictionary dictionary];
        NSEnumerator *keyEnumerator=[(NSDictionary *)object keyEnumerator];
        id key=nil;
        while((key=[keyEnumerator nextObject])!=nil) {
            if ([key isKindOfClass:[NSString class]] && [(NSString *)key hasPrefix:@"__pantheon_"]) continue;
            id value=[(NSDictionary *)object objectForKey:key];
            id sanitizedValue=PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(value);
            if (sanitizedValue!=nil) [sanitized setObject:sanitizedValue forKey:key];
        }
        return sanitized;
    }
    if ([object isKindOfClass:[NSArray class]]) {
        NSMutableArray *sanitized=[NSMutableArray arrayWithCapacity:[(NSArray *)object count]];
        NSEnumerator *objectEnumerator=[(NSArray *)object objectEnumerator];
        id value=nil;
        while((value=[objectEnumerator nextObject])!=nil) {
            id sanitizedValue=PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(value);
            if (sanitizedValue!=nil) [sanitized addObject:sanitizedValue];
        }
        return sanitized;
    }
    return object;
}

/* C14 R-02: Binary Lab family, investigation authority, evidence production, mechanistic eligibility and exposure are
 * columns of the canonical capability authority row; nothing here derives them from a tool name. */
static BOOL PCToolCapabilityIsBinaryLab(NSString *toolName)
{
    return ([toolName isKindOfClass:[NSString class]] &&
            PCCanonicalCapabilityRequiresIntent([toolName UTF8String], "binary_lab")) ? YES : NO;
}

static BOOL PCExecutorExactPositiveTurn(id value)
{
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    const char *type=[(NSNumber *)value objCType];
    if (type==NULL || type[0]=='\0' || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL) return NO;
    unsigned long long number=[(NSNumber *)value unsignedLongLongValue];
    return ([(NSNumber *)value longLongValue]>0 && number<=(unsigned long long)UINT_MAX);
}

static NSArray *PCExecutorNegativeSnapshot(PCBinaryLabManager *manager)
{
    PCEpistemicLedger *ledger=[manager beginManagerAuthorityReadScope]; NSArray *snapshot;
    @try { snapshot=[NSArray arrayWithObjects:(ledger!=nil ? (id)ledger : (id)[NSNull null]),
        (ledger!=nil ? [ledger declaredScientificCommitsSnapshot] : [NSArray array]),
        (ledger!=nil ? [ledger declaredDerivedPathsSnapshot] : [NSArray array]),nil]; }
    @finally { [manager endManagerAuthorityReadScope:ledger]; }
    return snapshot;
}

/* Snapshots count writes, not distinct paths: the same mark may be written
 * again in this call and must still be present in its declared delta. */
static NSArray *PCExecutorNegativeEffectsSince(PCBinaryLabManager *manager, NSArray *before)
{
    NSArray *after=PCExecutorNegativeSnapshot(manager); NSMutableArray *delta=[NSMutableArray array]; NSUInteger i;
    if (![before isKindOfClass:[NSArray class]] || [before count]!=3U || [after count]!=3U || [before objectAtIndex:0]!=[after objectAtIndex:0]) return nil;
    for (i=1U;i<3U;i++) {
        NSArray *old=[before objectAtIndex:i], *now=[after objectAtIndex:i];
        if ([now count]>[old count]) for (id value in [now subarrayWithRange:NSMakeRange([old count],[now count]-[old count])])
            if (![delta containsObject:value]) [delta addObject:value];
    }
    return delta;
}

@interface PCToolExecutor (AuthorityTiers)
- (NSDictionary *)containedRunCommandWithArguments:(NSDictionary *)arguments;
- (NSString *)containmentProblem;
- (NSDictionary *)runContainedArguments:(NSArray *)argv inDirectory:(NSString *)cwd writableRoots:(NSArray *)roots displayText:(NSString *)display
                   forAcquisitionPacket:(BOOL)forPacket;
@end

@interface PCToolExecutor (Private)
- (void)noteFreshCapabilityRequest:(NSDictionary *)result transaction:(NSString *)transaction;
- (int)directOwnerCurrencyForRefusalCode:(NSString *)code;   /* G5C14b D-06 */
/* G5C7 (D7), narrowed (SO-04 / C11): revalidate the bounded-negative corpora of exactly the evidence ids given (and of the premises
   the ledger's derived-authority closure says each of them rests on); withdraw each stale claim.  Nothing the caller did not cite is
   added to the set.  Returns the withdrawn ids. */
- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)references;
- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)references applyWithdrawals:(BOOL)applyWithdrawals;
- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)references applyWithdrawals:(BOOL)applyWithdrawals failure:(NSDictionary **)failure;
- (NSDictionary *)negativeClaimCorpusChangedResultForWithdrawals:(NSArray *)withdrawals effects:(NSArray *)effects;
- (NSDictionary *)dispatchAgentToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;
- (NSDictionary *)dispatchAgentToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments sourceIdentity:(NSDictionary **)identity;
- (NSDictionary *)argumentsByResolvingReferences:(NSDictionary *)arguments forToolName:(NSString *)toolName refusal:(NSDictionary **)refusal;
- (NSDictionary *)scopeUnbalancedResult:(NSDictionary *)left capability:(NSString *)capability token:(PCScopeToken)token;
- (NSDictionary *)buildModelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)buildEnvironmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)buildHostFault:(NSString *)code invariant:(NSString *)invariant message:(NSString *)message;
- (NSDictionary *)dispatchReadOnlyToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;
- (NSDictionary *)changeFailureResultForCapability:(NSString *)capability error:(NSError *)error;
- (NSDictionary *)changeFailureResultForCapability:(NSString *)capability error:(NSError *)error
                        taskCreationMutationRecords:(NSArray *)records;
- (unsigned int)unsignedArgument:(id)value
                    defaultValue:(unsigned int)defaultValue;
- (unsigned long long)unsignedLongLongArgument:(id)value
                                  defaultValue:(unsigned long long)defaultValue;
- (NSString *)canonicalExistingWorkspacePathForRelativePath:(NSString *)relativePath
                                                       error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;
- (BOOL)ensureChangeTask:(NSError **)error newlyCreatedRecords:(NSArray **)records;
- (NSDictionary *)validateBuildAction:(NSString *)action arguments:(NSDictionary *)arguments;
- (NSDictionary *)executeBuildAction:(NSString *)action arguments:(NSDictionary *)arguments;
- (NSDictionary *)executeTestAction:(NSDictionary *)arguments;
- (NSDictionary *)pcOwnedExecuteReadOnlyToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;   /* Rev6 CE (A5) */
- (NSDictionary *)pcOwnedExecuteAgentToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments;      /* Rev6 CE (A5) */
- (NSString *)canonicalWorkspaceDirectoryForRelativePath:(NSString *)relativePath error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;
- (NSString *)resolvedToolchainExecutable:(NSString *)executable;
- (NSDictionary *)latestRetainedSuccessfulBuildResult;
- (NSDictionary *)buildResultForProductLaunch;
- (NSDictionary *)resultByStampingChangeLedgerSourceState:(NSDictionary *)result;   /* G5C12 N-4 */
@end

/* 12 Dec (owner): Development-only tools (implemented at the end of this file). */
@interface PCToolExecutor (PCDevelopmentTools)
- (NSDictionary *)developmentFindSymbol:(NSDictionary *)arguments;
- (NSDictionary *)developmentCheckFile:(NSDictionary *)arguments;
- (NSDictionary *)developmentProjectPatchForArguments:(NSDictionary *)arguments refusal:(NSDictionary **)refusal;
- (NSDictionary *)developmentReportProblems:(NSDictionary *)arguments;
@end

#import <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/sysctl.h>   /* Authority tiers: hw.model for the this-Mac packet check */
#import "../BinaryLab/PCBinaryLabProcessRunner.h"   /* Rev6 CE (A5): Stop reaches Binary Lab helper runs */

/* TEST_WORKSPACE_MUTATION_AUTHORITY.
 *
 * Project-native tests execute arbitrary project code outside the Change
 * Ledger.  A passing test is therefore a factual observation about that test
 * process, not proof that the previously built product still represents the
 * workspace after the test has finished.
 *
 * Snapshotting has two jobs:
 *   (1) report ordinary workspace mutation truth; and
 *   (2) identify mutation of conservative, build-relevant inputs so the Agent
 *       can stale pre-test build/test authority without declaring the test
 *       itself to have failed.
 *
 * Build-relevant inputs are content hashed.  Metadata alone is insufficient
 * on HFS+ because a same-size rewrite can preserve the observable timestamp
 * granularity.  Known generated-output directories are excluded from the
 * build-input rule so normal make/xcodebuild output does not stale source
 * authority merely by existing.
 */
static const NSUInteger PCTestWorkspaceSnapshotMaximumEntries = 50000U;
static NSString * const PCTestWorkspaceSourceRule = @"TRACKED_BUILD_INPUTS_V1";

static BOOL PCTestPathHasGeneratedComponent(NSString *relative)
{
    NSArray *components = [relative pathComponents];
    NSUInteger index = 0U;
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        NSString *lower = [component lowercaseString];
        /* VCS metadata is never a build input.  Generated-output names are
         * excluded only at workspace root; a nested source directory that
         * happens to be named "build" must not silently lose authority. */
        if ([lower isEqualToString:@".git"] ||
            [lower isEqualToString:@".svn"] ||
            [lower isEqualToString:@".hg"])
            return YES;
        if (index == 0U &&
            ([lower isEqualToString:@"build"] ||
             [lower isEqualToString:@".build"] ||
             [lower isEqualToString:@"deriveddata"] ||
             [lower isEqualToString:@"dist"] ||
             [lower isEqualToString:@"out"]))
            return YES;
        index++;
    }
    return NO;
}

BOOL PCTestPathLooksLikeTrackedBuildInput(NSString *relative)
{
    if (![relative isKindOfClass:[NSString class]] || [relative length] == 0U ||
        PCTestPathHasGeneratedComponent(relative)) return NO;

    NSString *name = [[relative lastPathComponent] lowercaseString];
    NSString *ext = [[relative pathExtension] lowercaseString];
    if ([name isEqualToString:@"makefile"] ||
        [name isEqualToString:@"gnumakefile"] ||
        [name isEqualToString:@"cmakelists.txt"] ||
        [name isEqualToString:@"configure"] ||
        [name isEqualToString:@"project.pbxproj"] ||
        [name isEqualToString:@"jamfile"] ||
        [name isEqualToString:@"sconstruct"] ||
        [name isEqualToString:@"rakefile"] ||
        [name isEqualToString:@"gemfile"])
        return YES;

    NSArray *extensions = [NSArray arrayWithObjects:
        @"h", @"hh", @"hpp", @"hxx", @"pch", @"inc",
        @"m", @"mm", @"c", @"cc", @"cpp", @"cxx",
        @"swift", @"java", @"s", @"asm", @"y", @"l",
        @"sh", @"bash", @"zsh", @"command", @"py", @"rb", @"pl",
        @"mk", @"xcconfig", @"plist", @"xib", @"strings", @"entitlements",
        @"r", @"rez", @"defs", @"exp", nil];
    return [extensions containsObject:ext];
}

static NSString *PCTestSHA256ForRegularFile(NSString *path, const struct stat *expected, NSData **captured)
{
    int descriptor;
    struct stat opened, after, named;
    unsigned char buffer[64U * 1024U];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX context;
    unsigned long long total = 0ULL;
    char hex[(CC_SHA256_DIGEST_LENGTH * 2U) + 1U];
    unsigned int i;
    NSMutableData *bytes=(captured!=NULL ? [NSMutableData data] : nil);

    if (captured!=NULL) *captured=nil;
    if (expected == NULL || !S_ISREG(expected->st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        opened.st_dev != expected->st_dev || opened.st_ino != expected->st_ino ||
        opened.st_size != expected->st_size) {
        (void)close(descriptor);
        return nil;
    }

    if (opened.st_size<0) { (void)close(descriptor); return nil; }
    CC_SHA256_Init(&context);
    while (total<(unsigned long long)opened.st_size) {
        unsigned long long remaining=(unsigned long long)opened.st_size-total;
        size_t wanted=(remaining<sizeof(buffer) ? (size_t)remaining : sizeof(buffer));
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            CC_SHA256_Update(&context, buffer, (CC_LONG)count);
            if (bytes!=nil) [bytes appendBytes:buffer length:(NSUInteger)count];
            total += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }
    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) ||
        named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino || named.st_size!=opened.st_size ||
        total != (unsigned long long)opened.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    CC_SHA256_Final(digest, &context);
    if (captured!=NULL) *captured=bytes;
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2U), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2U] = '\0';
    return [NSString stringWithUTF8String:hex];
}

/* ------------------------------------------------------------------ */
/* D18-02: run_tests executes only canonically admitted test artefacts. */
/* ------------------------------------------------------------------ */
/*
 * The canonical test/qualification inventory is the workspace file
 * PantheonTestInventory.sha256 ("<sha256>  <workspace-relative path>" per
 * line, the shasum -a 256 format). For investigation, run_tests admits a
 * mechanism only when its harness artefact
 * (test script, Makefile, or the Xcode project file) is listed and EVERY
 * listed artefact currently matches its admitted hash, so a harness that
 * delegates to another listed file is bound too.  Anything unlisted, changed
 * since admission, unreadable, symlinked or outside the workspace fails
 * closed with TEST_ARTEFACT_NOT_ADMITTED. Coding instead binds and rechecks
 * the discovered workspace-owned harness identity before execution.
 */
NSString * const PCTestInventoryRelativePath = @"PantheonTestInventory.sha256";

static NSString *PCTestArtefactAdmissionProblem(NSString *root, NSString *artefactRelative, BOOL coding, NSDictionary *prior, NSDictionary **captured)
{
    NSString *inventoryPath;
    NSString *inventoryText, *inventoryHash;
    NSData *inventoryData;
    NSDictionary *artefactIdentity=nil, *result;
    NSArray *lines;
    NSEnumerator *enumerator;
    NSString *line;
    BOOL artefactListed = NO;
    struct stat inventoryStat;

    if ([root length] == 0U || [artefactRelative length] == 0U)
        return @"The test harness artefact could not be identified, so it cannot be admitted.";
    if (coding) {
        NSString *path=[PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:artefactRelative];
        struct stat st;
        if (path==nil || lstat([path fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode)) return @"The discovered test harness is missing or is not a workspace-owned regular file.";
        NSString *hash=PCTestSHA256ForRegularFile(path,&st,NULL);
        if (hash==nil || ![[PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:artefactRelative] isEqual:path]) return @"The discovered test harness could not be safely bound.";
        NSDictionary *identity=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_ino],@"ino",hash,@"sha256",nil];
        if (prior!=nil && ![[prior objectForKey:@"artefact_identity"] isEqual:identity]) return @"The test harness identity changed before launch.";
        if (captured!=NULL) *captured=[NSDictionary dictionaryWithObject:identity forKey:@"artefact_identity"];
        return nil;
    }
    inventoryPath = [PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:PCTestInventoryRelativePath];
    if (inventoryPath==nil || lstat([inventoryPath fileSystemRepresentation], &inventoryStat) != 0 || !S_ISREG(inventoryStat.st_mode))
        return [NSString stringWithFormat:@"No canonical test inventory (%@) exists in this workspace; no test artefact is admitted.", PCTestInventoryRelativePath];
    inventoryHash=PCTestSHA256ForRegularFile(inventoryPath,&inventoryStat,&inventoryData);
    inventoryText=(inventoryData!=nil ? [[[NSString alloc] initWithData:inventoryData encoding:NSUTF8StringEncoding] autorelease] : nil);
    if (inventoryText == nil || inventoryHash==nil || ![[PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:PCTestInventoryRelativePath] isEqual:inventoryPath])
        return @"The canonical test inventory could not be read and bound as UTF-8 text.";
    if (prior!=nil && (![[prior objectForKey:@"inventory_data"] isEqual:inventoryData] || ![[prior objectForKey:@"inventory_hash"] isEqual:inventoryHash] ||
        [[prior objectForKey:@"inventory_dev"] unsignedLongLongValue]!=(unsigned long long)inventoryStat.st_dev || [[prior objectForKey:@"inventory_ino"] unsignedLongLongValue]!=(unsigned long long)inventoryStat.st_ino))
        return @"The canonical test inventory changed before the test was launched.";

    lines = [inventoryText componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    enumerator = [lines objectEnumerator];
    while ((line = [enumerator nextObject]) != nil) {
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        NSString *admittedHash;
        NSString *relative;
        NSString *path;
        NSString *current;
        struct stat entryStat;
        if ([trimmed length] == 0U || [trimmed hasPrefix:@"#"])
            continue;
        if ([trimmed length] < 67U)
            return [NSString stringWithFormat:@"Malformed test inventory line: %@", trimmed];
        admittedHash = [[trimmed substringToIndex:64U] lowercaseString];
        relative = [[trimmed substringFromIndex:64U] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([relative hasPrefix:@"*"]) relative = [relative substringFromIndex:1U];
        if ([relative hasPrefix:@"./"]) relative = [relative substringFromIndex:2U];
        if ([admittedHash rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location != NSNotFound ||
            [relative length] == 0U || [relative hasPrefix:@"/"] || [[relative pathComponents] containsObject:@".."])
            return [NSString stringWithFormat:@"Malformed test inventory line: %@", trimmed];
        path = [PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:relative];
        if (path==nil || lstat([path fileSystemRepresentation], &entryStat) != 0 || !S_ISREG(entryStat.st_mode))
            return [NSString stringWithFormat:@"Admitted test artefact %@ is missing or is not a regular file (symlinks are not admitted).", relative];
        current = PCTestSHA256ForRegularFile(path, &entryStat, NULL);
        if (current == nil || ![current isEqualToString:admittedHash])
            return [NSString stringWithFormat:@"Test artefact %@ has changed since it was admitted (or could not be hashed); it is not executed.", relative];
        if (![[PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root relativePath:relative] isEqual:path])
            return [NSString stringWithFormat:@"Admitted test artefact %@ could not be rebound.",relative];
        if ([relative isEqualToString:artefactRelative]) {
            artefactListed = YES;
            artefactIdentity=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedLongLong:(unsigned long long)entryStat.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)entryStat.st_ino],@"ino",current,@"sha256",nil];
        }
    }
    if (!artefactListed)
        return [NSString stringWithFormat:@"The discovered test harness %@ is not in the canonical test inventory.", artefactRelative];
    result=[NSDictionary dictionaryWithObjectsAndKeys:inventoryData,@"inventory_data",inventoryHash,@"inventory_hash",
        [NSNumber numberWithUnsignedLongLong:(unsigned long long)inventoryStat.st_dev],@"inventory_dev",
        [NSNumber numberWithUnsignedLongLong:(unsigned long long)inventoryStat.st_ino],@"inventory_ino",artefactIdentity,@"artefact_identity",nil];
    if (prior!=nil && ![[prior objectForKey:@"artefact_identity"] isEqual:artefactIdentity]) return @"The test harness identity changed before launch.";
    if (captured!=NULL) *captured=result;
    return nil;
}

static NSDictionary *PCTestWorkspaceSnapshot(NSString *root)
{
    if (![root isKindOfClass:[NSString class]] || [root length] == 0U) return nil;
    struct stat rootStat;
    if (lstat([root fileSystemRepresentation],&rootStat)!=0 || !S_ISDIR(rootStat.st_mode)) return nil;
    NSFileManager *fm=[NSFileManager defaultManager];
    NSMutableArray *directories=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"",@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)rootStat.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)rootStat.st_ino],@"ino",nil]];
    NSMutableDictionary *snapshot=[NSMutableDictionary dictionary];
    NSUInteger cursor=0;
    while (cursor<[directories count]) {
        NSDictionary *entry=[directories objectAtIndex:cursor++];
        NSString *directory=[entry objectForKey:@"path"];
        NSString *fullDirectory=([directory length]>0 ? [root stringByAppendingPathComponent:directory] : root);
        struct stat before, after;
        if (lstat([fullDirectory fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode) ||
            (unsigned long long)before.st_dev!=[[entry objectForKey:@"dev"] unsignedLongLongValue] ||
            (unsigned long long)before.st_ino!=[[entry objectForKey:@"ino"] unsignedLongLongValue]) return nil;
        NSError *error=nil;
        NSArray *names=[fm contentsOfDirectoryAtPath:fullDirectory error:&error];
        if (names==nil || error!=nil) return nil;
        for (NSString *name in names) {
            if ([snapshot count]>=PCTestWorkspaceSnapshotMaximumEntries) return nil;
            NSString *relative=([directory length]>0 ? [directory stringByAppendingPathComponent:name] : name);
            NSString *full=[root stringByAppendingPathComponent:relative];
            struct stat st;
            if (lstat([full fileSystemRepresentation],&st)!=0) return nil;
            if (S_ISDIR(st.st_mode)) {
                [directories addObject:[NSDictionary dictionaryWithObjectsAndKeys:relative,@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_ino],@"ino",nil]];
                continue;
            }
            NSString *contentHash=nil;
            if (PCTestPathLooksLikeTrackedBuildInput(relative)) {
                if (!S_ISREG(st.st_mode)) return nil;
                contentHash=PCTestSHA256ForRegularFile(full,&st,NULL);
                if (contentHash==nil) return nil;
            }
            NSString *fingerprint=[NSString stringWithFormat:@"%lo:%lld:%ld.%09ld:%llu:%llu%@%@",
                (unsigned long)st.st_mode,(long long)st.st_size,
                (long)st.st_mtimespec.tv_sec,(long)st.st_mtimespec.tv_nsec,
                (unsigned long long)st.st_dev,(unsigned long long)st.st_ino,
                (contentHash!=nil ? @":" : @""),(contentHash!=nil ? contentHash : @"")];
            [snapshot setObject:fingerprint forKey:relative];
        }
        if (lstat([fullDirectory fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) ||
            before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
            before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
            before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) return nil;
    }
    return snapshot;
}

static void PCTestWorkspaceReportChanges(NSMutableDictionary *payload, NSDictionary *before, NSDictionary *after)
{
    [payload setObject:PCTestWorkspaceSourceRule forKey:@"workspace_source_change_rule"];
    if (before == nil || after == nil) {
        [payload setObject:@"NOT_ASSESSED" forKey:@"workspace_change_assessment"];
        [payload setObject:@"NOT_ASSESSED" forKey:@"workspace_source_change_assessment"];
        return;
    }
    NSMutableSet *paths = [NSMutableSet setWithArray:[before allKeys]];
    [paths addObjectsFromArray:[after allKeys]];
    NSMutableArray *changed = [NSMutableArray array];
    NSMutableArray *sourceChanged = [NSMutableArray array];
    NSEnumerator *enumerator = [paths objectEnumerator];
    NSString *path = nil;
    while ((path = [enumerator nextObject]) != nil) {
        id oldPrint = [before objectForKey:path];
        id newPrint = [after objectForKey:path];
        if (oldPrint == nil || newPrint == nil || ![oldPrint isEqual:newPrint]) {
            [changed addObject:path];
            if (PCTestPathLooksLikeTrackedBuildInput(path)) [sourceChanged addObject:path];
        }
    }
    [changed sortUsingSelector:@selector(compare:)];
    [sourceChanged sortUsingSelector:@selector(compare:)];
    [payload setObject:@"ASSESSED" forKey:@"workspace_change_assessment"];
    [payload setObject:[NSNumber numberWithBool:([changed count] > 0U)] forKey:@"workspace_changes_observed"];
    [payload setObject:[NSNumber numberWithUnsignedInteger:[changed count]] forKey:@"workspace_changed_path_count"];
    [payload setObject:@"ASSESSED" forKey:@"workspace_source_change_assessment"];
    [payload setObject:[NSNumber numberWithBool:([sourceChanged count] > 0U)] forKey:@"workspace_source_changes_observed"];
    [payload setObject:[NSNumber numberWithUnsignedInteger:[sourceChanged count]] forKey:@"workspace_source_changed_path_count"];
    if ([changed count] > 100U)
        [changed removeObjectsInRange:NSMakeRange(100U, [changed count] - 100U)];
    if ([sourceChanged count] > 100U)
        [sourceChanged removeObjectsInRange:NSMakeRange(100U, [sourceChanged count] - 100U)];
    [payload setObject:changed forKey:@"workspace_changed_paths"];
    [payload setObject:sourceChanged forKey:@"workspace_source_changed_paths"];
}

static BOOL PCTestProcessTreeIsClean(NSDictionary *executionResult)
{
    if (![executionResult isKindOfClass:[NSDictionary class]]) return NO;
    if ([[executionResult objectForKey:@"process_group_residual"] boolValue]) return NO;
    id tree = [executionResult objectForKey:@"process_tree_terminated"];
    if ([tree isKindOfClass:[NSNumber class]] && ![(NSNumber *)tree boolValue]) return NO;
    return YES;
}

/* RC585 Rev5 (Haiku B6-004): a test result is authoritative only when its evidence was captured whole.  Both the shell runner's record
 * and the build manager's result carry the per-stream log completeness; a missing fact is not completeness. */
static BOOL PCTestCaptureIsComplete(NSDictionary *executionResult)
{
    id out, err, whole;
    if (![executionResult isKindOfClass:[NSDictionary class]]) return NO;
    out = [executionResult objectForKey:@"stdout_log_complete"];
    err = [executionResult objectForKey:@"stderr_log_complete"];
    if (![out isKindOfClass:[NSNumber class]] || ![err isKindOfClass:[NSNumber class]] || ![out boolValue] || ![err boolValue]) return NO;
    whole = [executionResult objectForKey:@"evidence_capture_complete"];
    if ([whole isKindOfClass:[NSNumber class]] && ![whole boolValue]) return NO;
    if ([[executionResult objectForKey:@"pipes_abandoned_after_leader_exit"] boolValue]) return NO;
    /* Rev5 closure (Haiku B1-007): evidence that could not be retained is not whole: a final command-history (or build-history) record
     * that failed to persist leaves the durable record RUNNING (read back as INTERRUPTED), so the run cannot back an authoritative
     * result.  The build path already fails such a build; the shell path now agrees. */
    {
        id commandPersisted = [executionResult objectForKey:@"command_history_persisted"];
        id buildPersisted = [executionResult objectForKey:@"build_history_persisted"];
        if ([commandPersisted isKindOfClass:[NSNumber class]] && ![commandPersisted boolValue]) return NO;
        if ([buildPersisted isKindOfClass:[NSNumber class]] && ![buildPersisted boolValue]) return NO;
    }
    return YES;
}

static BOOL PCTestApplyAuthority(NSMutableDictionary *payload,
                                 BOOL testsSucceeded,
                                 NSDictionary *executionResult)
{
    NSString *assessment = [payload objectForKey:@"workspace_source_change_assessment"];
    BOOL assessed = [assessment isEqualToString:@"ASSESSED"];
    BOOL sourceChanged = [[payload objectForKey:@"workspace_source_changes_observed"] boolValue];
    BOOL processClean = PCTestProcessTreeIsClean(executionResult);
    BOOL captureComplete = PCTestCaptureIsComplete(executionResult);
    BOOL authoritative = NO;
    NSString *state = nil;
    if (!testsSucceeded) state = @"TESTS_NOT_SUCCEEDED";
    else if (!assessed) state = @"SOURCE_CHANGE_NOT_ASSESSED";
    else if (sourceChanged) state = @"SOURCE_CHANGED_DURING_TEST";
    else if (!processClean) state = @"RESIDUAL_PROCESS";
    else if (!captureComplete) state = @"EVIDENCE_CAPTURE_INCOMPLETE";
    else state = @"DEPENDENCY_COVERAGE_NOT_ESTABLISHED";
    [payload setObject:[NSNumber numberWithBool:authoritative]
                forKey:@"tests_authoritative_for_current_source"];
    [payload setObject:state forKey:@"test_authority_state"];
    /* RC585 Rev5 R3 (REV5-PROC-02): `tests_succeeded` keeps its legacy meaning (the test command's leader passed).  These say
     * unambiguously whether the run is a clean result the model may rely on for the current source. */
    [payload setObject:(authoritative ? @"PASSED_CLEAN_AUTHORITATIVE"
                          : (!testsSucceeded ? @"NOT_PASSED"
                             : (!processClean ? @"LEADER_PASSED_WITH_RESIDUAL_PROCESSES_NOT_AUTHORITATIVE"
                                : (!captureComplete ? @"LEADER_PASSED_CAPTURE_INCOMPLETE_NOT_AUTHORITATIVE"
                                   : @"LEADER_PASSED_NOT_AUTHORITATIVE"))))
                forKey:@"test_effective_status"];
    [payload setObject:@"tests_succeeded=true means the test command's leader process passed; rely on test_effective_status and tests_authoritative_for_current_source, which also require a finished process tree, whole logs and proven dependency coverage. The selected harness identity was checked immediately before launch; actual interpreter-consumed identity and complete dependency coverage remain unestablished. The executor's own ok is true only for a clean pass; a crossed completed-negative operation retains owner_clean_pass=false and tests_succeeded=false."
                forKey:@"tests_succeeded_meaning"];
    [payload setObject:[NSNumber numberWithBool:captureComplete] forKey:@"test_evidence_capture_complete"];
    [payload setObject:[NSNumber numberWithBool:processClean]
                forKey:@"test_process_tree_clean"];
    return authoritative;
}

static void PCTestApplySourceEpochFlags(NSMutableDictionary *toolResult,
                                        NSDictionary *payload)
{
    NSString *assessment = [payload objectForKey:@"workspace_source_change_assessment"];
    BOOL assessed = [assessment isEqualToString:@"ASSESSED"];
    BOOL sourceChanged = [[payload objectForKey:@"workspace_source_changes_observed"] boolValue];
    if (!assessed || sourceChanged)
        [toolResult setObject:[NSNumber numberWithBool:YES] forKey:@"rebuild_required"];
    if (sourceChanged)
        [toolResult setObject:[NSNumber numberWithBool:YES] forKey:@"workspace_mutated"];
}

static NSDictionary *PCExecutorDeliverableBindingRefusal(NSString *message)
{
    /* G5C16 R3: the model named no open validated-patch deliverable (MODEL_INPUT, 1) */
    return PCRefusalModel(@"TOOL_EXECUTOR", @"BINARY_LAB_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, message);
}

/* ------------------------------------------------------------------ G5C16 RD-14 / R6 shared helpers */

static NSString *PCToolJournalKindName(int kind)
{
    switch (kind) {
    case PC_MJ_WRITE: return @"WRITE";
    case PC_MJ_SYNC: return @"SYNC";
    case PC_MJ_STORE_WRITE: return @"STORE_WRITE";
    case PC_MJ_STORE_REMOVE: return @"STORE_REMOVE";
    default: return @"UNKNOWN";
    }
}

NSDictionary *PCMutationJournalDictionary(const pc_mj_journal *journal)
{
    NSMutableArray *ownerEntries = [NSMutableArray array];
    NSMutableArray *hostEntries = [NSMutableArray array];
    unsigned int i;
    if (journal != NULL) {
        for (i = 0U; i < journal->n && i < (unsigned int)PC_MJ_MAX_ENTRIES; i++) {
            const pc_mj_entry *entry = &journal->e[i];
            NSString *path = [NSString stringWithUTF8String:entry->path];
            NSDictionary *item = [NSDictionary dictionaryWithObjectsAndKeys:
                PCToolJournalKindName(entry->kind), @"kind", (path != nil ? path : @""), @"path", nil];
            if (entry->section == PC_MJ_HOST_CACHE) [hostEntries addObject:item];
            else [ownerEntries addObject:item];
        }
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithUnsignedLong:(journal != NULL ? journal->seq : 0UL)], @"seq",
        [NSNumber numberWithInt:(journal != NULL ? journal->closed : 0)], @"closed",
        [NSNumber numberWithInt:(journal != NULL ? journal->aborted : 0)], @"aborted",
        [NSNumber numberWithUnsignedInt:(journal != NULL ? journal->levels_unwound : 0U)], @"levels_unwound",
        ownerEntries, @"owner_entries",
        [NSNumber numberWithUnsignedLong:(journal != NULL ? journal->owner_count : 0UL)], @"owner_count",
        hostEntries, @"host_entries",
        [NSNumber numberWithUnsignedLong:(journal != NULL ? journal->host_count : 0UL)], @"host_count",
        [NSNumber numberWithUnsignedLong:(journal != NULL ? journal->syncs_unlabelled_owner : 0UL)], @"syncs_unlabelled_owner",
        [NSNumber numberWithUnsignedLong:(journal != NULL ? journal->syncs_unlabelled_host : 0UL)], @"syncs_unlabelled_host",
        [NSNumber numberWithInt:(journal != NULL ? journal->overflow : 0)], @"overflow",
        nil];
}

/* <= 512 UTF-16 units, never splitting a composed character (the PCAgentBoundedYieldText method). */
static NSString *PCToolBoundedExceptionText(NSString *text)
{
    NSRange range;
    if (![text isKindOfClass:[NSString class]]) return @"";
    if ([text length] <= 512U) return text;
    range = [text rangeOfComposedCharacterSequenceAtIndex:512U];
    return [text substringToIndex:(range.location > 0U ? range.location : 0U)];
}

NSDictionary *PCCapabilityExecutionExceptionFacts(id exception, NSString *capability, NSDictionary *arguments,
                                                  NSString *containment)
{
    NSString *name, *reason = @"";
    NSString *target = @"";
    const PCCanonicalCapabilityAuthorityRow *row = NULL;
    if ([exception isKindOfClass:[NSException class]]) {
        name = [(NSException *)exception name];
        reason = [(NSException *)exception reason];
    } else {
        name = (exception != nil ? NSStringFromClass([exception class]) : @"nil");
    }
    if ([capability isKindOfClass:[NSString class]]) row = PCCanonicalCapabilityAuthorityLookup([capability UTF8String]);
    if (row != NULL && row->canonical_target_argument != NULL && row->canonical_target_argument[0] != '\0' &&
        [arguments isKindOfClass:[NSDictionary class]]) {
        id value = [arguments objectForKey:[NSString stringWithUTF8String:row->canonical_target_argument]];
        if ([value isKindOfClass:[NSString class]]) target = value;
        else if (value != nil) target = [PCTransactionAdapter canonicalStringForValue:value];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        (name != nil ? name : @""), @"exception_name",
        PCToolBoundedExceptionText(reason), @"exception_reason",
        ([capability isKindOfClass:[NSString class]] ? capability : @""), @"capability",
        target, @"canonical_target",
        PCActionArgumentFingerprint([arguments isKindOfClass:[NSDictionary class]] ? arguments : nil),
            @"argument_fingerprint",
        @"ADMITTED", @"admission",
        ([containment isKindOfClass:[NSString class]] ? containment : @""), @"containment",
        nil];
}

/* R6 local fix (mechanisms §2.6): the executor's canonical checked unsigned parser, exported as one function so retained
 * (stored) arguments are typed at read (PCBinaryLabReconstructionManager left_offset/right_offset). */
BOOL PCCheckedUnsignedLongLong(id value, unsigned long long *out)
{
    if ([value isKindOfClass:[NSNumber class]]) {
        const char *type = [(NSNumber *)value objCType];
        if (strcmp(type, @encode(BOOL)) == 0) return NO;   /* a JSON boolean is not a count */
        /* Rev5 closure (Haiku W1-28-003): a negative, fractional, non-finite or out-of-range number is not a count.  Before, -1 became
         * 2^64-1 (and, through unsignedArgument:, 2^32-1: a 4 GiB read bound) and 2.9 became 2. */
        if (type[0] == 'd' || type[0] == 'f') {
            double d = [(NSNumber *)value doubleValue];
            if (!(d >= 0.0) || d >= 18446744073709551616.0 || d != (double)(unsigned long long)d) return NO;
            if (out != NULL) *out = (unsigned long long)d;
            return YES;
        }
        if ((type[0] == 'c' || type[0] == 's' || type[0] == 'i' || type[0] == 'l' || type[0] == 'q') &&
            [(NSNumber *)value longLongValue] < 0LL) return NO;
        if (out != NULL) *out = [(NSNumber *)value unsignedLongLongValue];
        return YES;
    }
    if ([value isKindOfClass:[NSString class]]) {
        const char *text = [(NSString *)value UTF8String];
        char *end = NULL;
        unsigned long long parsed;
        /* Rev5 (W2P1-04): strtoull skips leading whitespace and accepts a sign ("-1" wraps to 2^64-1, " -1" passed the '-' test),
         * and base 0 reads 0x../0.. as hex/octal.  A count is decimal digits only. */
        if (text == NULL || *text < '0' || *text > '9') return NO;
        errno = 0;
        parsed = strtoull(text, &end, 10);
        if (errno != 0 || end == text || end == NULL || *end != '\0') return NO;
        if (out != NULL) *out = parsed;
        return YES;
    }
    return NO;
}

@interface PCToolExecutor (AdapterChangeCleanup)
- (void)finishCancelledAdapterChange:(BOOL)uncertain;
- (NSString *)guardedBodyRecoveredOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments
                                              callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash adapter:(PCTransactionAdapter *)adapter;
- (BOOL)guardedBodyRecoveredRevisionArgumentsConflict:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash adapter:(PCTransactionAdapter *)adapter;
- (BOOL)guardedBodyRecoveredUserTestTransaction:(NSString *)transaction matchesResult:(NSDictionary *)result adapter:(PCTransactionAdapter *)adapter;
- (BOOL)retainedRevisionTransaction:(const void *)transaction matchesArguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash;
@end
typedef struct { PCToolExecutor *executor; PCTransactionAdapter *old, *scoped; pc_ln_operation_token *token; int *mutated, *reserved; int cleaned; } PCToolAdapterChangeCleanup;
static void PCToolFinishCancelledAdapterChange(void *opaque)
{
    PCToolAdapterChangeCleanup *cleanup=(PCToolAdapterChangeCleanup *)opaque;
    BOOL uncertain;
    if (cleanup==NULL || cleanup->cleaned) return;
    cleanup->cleaned=1;
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL);
    if (!*cleanup->mutated && *cleanup->reserved && cleanup->token->guard!=NULL &&
        [cleanup->scoped clearExecutorBindingOwner:cleanup->executor operation:cleanup->token]) *cleanup->reserved=0;
    if (!*cleanup->mutated && !*cleanup->reserved && cleanup->token->guard!=NULL)
        (void)[cleanup->scoped endLeaseOperation:cleanup->token reason:NULL];
    else if (cleanup->token->guard!=NULL) (void)[cleanup->scoped abandonLeaseOperation:cleanup->token reason:NULL];
    uncertain=(cleanup->token->guard!=NULL || *cleanup->mutated || *cleanup->reserved);
    [cleanup->executor finishCancelledAdapterChange:uncertain];
    [cleanup->scoped release]; [cleanup->old release];
    if (!uncertain) [cleanup->executor release];
}

@interface PCRuntimeManager (PCTaskQualifiedStop)
- (NSDictionary *)terminateProductForTaskIdentifier:(NSString *)taskIdentifier;
@end

static NSDictionary *PCExecutorNumberedReadPayload(NSDictionary *payload)
{
    NSString *content=[payload objectForKey:@"content"];
    NSArray *lines=[PCWorkspace linesOfText:content];   /* numbered as read_file_range numbers them */
    NSMutableString *numbered=[NSMutableString stringWithCapacity:[content length]+[lines count]*6U];
    NSUInteger i, count=[lines count];
    for (i=0U;i<count;i++) {
        NSString *line=[lines objectAtIndex:i];
        if ([line hasSuffix:@"\r"]) line=[line substringToIndex:[line length]-1U];
        [numbered appendFormat:@"%lu: %@\n",(unsigned long)(i+1U),line];
    }
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:payload];
    [result setObject:numbered forKey:@"content"];
    [result setObject:([[payload objectForKey:@"truncated"] boolValue]
        ? @"Each line starts with its line number and \": \"; the number is not part of the file.  This read stopped before the end of the file, so the last numbered line may be incomplete; use read_file_range for the rest."
        : @"Each line starts with its line number and \": \"; the number is not part of the file.") forKey:@"line_numbers"];
    return result;
}

static NSDictionary *PCDevRefusal(NSString *message);   /* defined with the Development tools; used earlier by create_file */
@implementation PCToolExecutor

- (void)setCodingTask:(BOOL)coding { _codingTask=coding; }

- (void)noteRecoveredDevelopmentReport:(NSDictionary *)result
{
    NSDictionary *payload=([result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"result"] : nil);
    id ids=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"reported_ids"] : nil);
    if (!_codingTask || _developmentKnownFindingIDs==nil || ![[result objectForKey:@"ok"] isEqual:[NSNumber numberWithBool:YES]] ||
        ![[result objectForKey:@"action"] isEqual:@"report_problems"] || ![[payload objectForKey:@"lineage"] isEqual:_developmentFindingLineage] ||
        ![ids isKindOfClass:[NSArray class]]) return;
    for (id ident in ids) if ([ident isKindOfClass:[NSString class]]) [_developmentKnownFindingIDs addObject:ident];
}

- (void)setDevelopmentFindingLineage:(NSString *)lineage knownIDs:(NSArray *)known fixTargetIDs:(NSArray *)targets
{
    [_developmentFindingLineage release]; _developmentFindingLineage=[lineage copy];
    [_developmentKnownFindingIDs release]; _developmentKnownFindingIDs=[[NSMutableSet alloc] initWithArray:([known isKindOfClass:[NSArray class]] ? known : [NSArray array])];
    [_developmentFixTargetIDs release]; _developmentFixTargetIDs=[[NSSet alloc] initWithArray:([targets isKindOfClass:[NSArray class]] ? targets : [NSArray array])];
}

- (void)finishCancelledAdapterChange:(BOOL)uncertain
{ if (!uncertain) @synchronized(self) { _adapterChanging=NO; } }

- (id)initWithWorkspace:(PCWorkspace *)workspace
{
    return [self initWithWorkspace:workspace
                       userRequest:nil
                      changeLedger:nil];
}


- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger
{
    return [self initWithWorkspace:workspace
                       userRequest:userRequest
                      changeLedger:changeLedger
                    taskIdentifier:nil];
}

- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger
         taskIdentifier:(NSString *)taskIdentifier
{
    return [self initWithWorkspace:workspace userRequest:userRequest changeLedger:changeLedger taskIdentifier:taskIdentifier
               changeLedgerBinding:(changeLedger != nil ? PCChangeLedgerBindingBound : PCChangeLedgerBindingNotAdmitted)];
}

- (id)initWithWorkspace:(PCWorkspace *)workspace
            userRequest:(NSString *)userRequest
           changeLedger:(PCChangeLedger *)changeLedger
         taskIdentifier:(NSString *)taskIdentifier
    changeLedgerBinding:(PCChangeLedgerBinding)binding
{
    self = [super init];
    if (self) {
        _changeLedgerBinding = binding;
        _workspace = [workspace retain];
        _userRequest = [userRequest copy];
        _changeLedger = [changeLedger retain];
        _buildManager = [[PCBuildManager alloc] init];
        _policyEngine =
            [[PCPolicyEngine alloc]
                initWithWorkspaceRoot:[_workspace rootPath]];
        _commandRunner = [[PCCommandRunner alloc]
            initWithWorkspaceRoot:[_workspace rootPath]
                   taskIdentifier:taskIdentifier];
        _runtimeManager =
            [[PCRuntimeManager
                sharedManagerForWorkspaceRoot:[_workspace rootPath]]
                retain];
        _debuggerManager =
            [[PCDebuggerManager
                sharedManagerForWorkspaceRoot:[_workspace rootPath]]
                retain];
        _taskIdentifier = [taskIdentifier copy];
        _binaryLabManager = [[PCBinaryLabManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath]
                 taskIdentifier:taskIdentifier];
        _binaryLabExternalEvidenceManager = [[PCBinaryLabExternalEvidenceManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath]
                 taskIdentifier:taskIdentifier];
        _binaryLabStaticEvidenceManager = [[PCBinaryLabStaticEvidenceManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath]];
        _binaryLabObservationManager = [[PCBinaryLabObservationManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath]];
        _binaryLabConcurrencyManager = [[PCBinaryLabConcurrencyManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath]];
        _binaryLabAutonomyManager = [[PCBinaryLabAutonomyManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath] binaryLabManager:_binaryLabManager];
        _binaryLabReconstructionManager = [[PCBinaryLabReconstructionManager alloc]
            initWithWorkspaceRoot:[_workspace rootPath] taskIdentifier:taskIdentifier binaryLabManager:_binaryLabManager];
        _binaryLabReferenceResolver = [[PCReferenceResolver alloc] initWithBinaryLabManager:_binaryLabManager];
        _binaryLabInvestigationIntentLayer = [[PCInvestigationIntentLayer alloc] initWithBinaryLabManager:_binaryLabManager referenceResolver:_binaryLabReferenceResolver];
        /* C03 §4.2: the transaction's host inspection runs through this executor's ordinary tool pipeline. */
        [_binaryLabInvestigationIntentLayer setInspectionRunner:self];
        [_binaryLabInvestigationIntentLayer setExternalEvidenceOwner:_binaryLabExternalEvidenceManager];
        _binaryLabEngagedForTask = NO;
    }
    return self;
}

- (BOOL)receiptSettledOriginTransaction:(NSString *)transaction capability:(NSString *)capability origin:(NSDictionary *)receipt
{
    id delegate=[_binaryLabExternalEvidenceManager performSelector:@selector(receiptCallEvidenceDelegate)];
    if (delegate==nil || ![delegate respondsToSelector:@selector(receiptSettledOriginTransaction:capability:origin:)]) return NO;
    return (BOOL)[delegate receiptSettledOriginTransaction:transaction capability:capability origin:receipt];
}

- (int)verifyPendingImportTransaction:(NSString *)transaction capability:(NSString *)capability receipt:(NSDictionary *)receipt
{
    id delegate=[_binaryLabExternalEvidenceManager performSelector:@selector(receiptCallEvidenceDelegate)];
    if (delegate==nil || ![delegate respondsToSelector:@selector(verifyPendingImportTransaction:capability:receipt:)]) return -1;
    return [delegate verifyPendingImportTransaction:transaction capability:capability receipt:receipt];
}

- (void)setBinaryLabExternalEvidenceProgressDelegate:(id)delegate
{
    [_binaryLabExternalEvidenceManager setProgressDelegate:delegate];
}

- (void)setBinaryLabTaskWebResearchAuthorized:(BOOL)authorized toolsAvailable:(BOOL)available searchProviderAvailable:(BOOL)searchAvailable
{
    [_binaryLabManager setTaskWebResearchAuthorized:authorized toolsAvailable:available searchProviderAvailable:searchAvailable];
}

/* G5C14b R-E1: NOT_APPLICABLE travels with its typed reason and material kind (validated by the owner). */
/* G5C14b R-G1 (strict contract, fail closed): capabilities whose definitions declare timeout_s or max_output_bytes.
 * Only these receive a per-call limit; for every other capability the fields are not part of its contract and are never
 * applied (no limit can be raised through a capability that does not declare them). */
BOOL PCToolDeclaresCallLimits(NSString *toolName)
{
    static const char *names[] = {
        "binary_lab_analyze_kext_link_closure", "binary_lab_analyze_kext_symbol_usage",
        "binary_lab_classify_kext_unsatisfied_symbols", "binary_lab_compare_symbol_sets", "binary_lab_compare_kexts",
        "binary_lab_capture_runtime_observation", NULL };
    unsigned int i;
    const char *name = ([toolName isKindOfClass:[NSString class]] ? [toolName UTF8String] : NULL);
    if (name == NULL) return NO;
    for (i = 0U; names[i] != NULL; i++) if (strcmp(names[i], name) == 0) return YES;
    return NO;
}

/* The capability's own canonical argument-refusal code (each is a $SELF MODEL_OBLIGATION row refused by that capability). */
static NSString *PCToolCallLimitRefusalCode(NSString *toolName)
{
    if ([toolName isEqualToString:@"binary_lab_capture_runtime_observation"]) return @"OBSERVATION_ARGUMENT_INVALID";
    return @"BINARY_LAB_ARGUMENT_INVALID";
}

/* JSON shape of one model-supplied limit: absent, an integer (PCJSON builds integers with +numberWithLongLong:), or anything
 * else -- a boolean (objCType "c", the PCJSON convention), a floating-point number, a string, null, an array or an object. */
static pc_ra_call_arg_kind PCToolCallLimitArgumentKind(id value, long long *integer)
{
    const char *type;
    *integer = 0LL;
    if (value == nil) return PC_RA_CALL_ARG_ABSENT;
    if (![value isKindOfClass:[NSNumber class]]) return PC_RA_CALL_ARG_OTHER;
    type = [(NSNumber *)value objCType];
    if (type == NULL || type[0] == '\0' || type[1] != '\0') return PC_RA_CALL_ARG_OTHER;
    if (type[0] == 'c' || type[0] == 'C' || type[0] == 'B' || type[0] == 'd' || type[0] == 'f') return PC_RA_CALL_ARG_OTHER;
    if ((type[0] == 'Q' || type[0] == 'L' || type[0] == 'I') && [(NSNumber *)value unsignedLongLongValue] > (unsigned long long)LLONG_MAX)
        *integer = LLONG_MAX;   /* above every maximum: refused, never wrapped */
    else
        *integer = [(NSNumber *)value longLongValue];
    return PC_RA_CALL_ARG_INTEGER;
}

/* Validates requested fields; nil when admissible (absent = 0 = default), else the refusal message naming the field. */
static NSString *PCToolCallLimitArguments(NSDictionary *arguments, unsigned long long *timeoutSeconds, unsigned long long *outputBytes)
{
    long long integer = 0LL;
    unsigned long long timeoutValue = 0ULL, outputValue = 0ULL;
    pc_ra_call_arg_kind kind;
    NSDictionary *args = ([arguments isKindOfClass:[NSDictionary class]] ? arguments : nil);
    if (timeoutSeconds != NULL) {
        kind = PCToolCallLimitArgumentKind([args objectForKey:@"timeout_s"], &integer);
        if (!pc_ra_call_request_admissible(kind, integer, PC_RA_CALL_TIMEOUT_MAX_SECONDS, &timeoutValue))
            return @"timeout_s must be a whole number of seconds from 0 (the default limit) to 7200; it was malformed, negative or too large. Correct it and call again.";
    }
    if (outputBytes != NULL) {
        kind = PCToolCallLimitArgumentKind([args objectForKey:@"max_output_bytes"], &integer);
        if (!pc_ra_call_request_admissible(kind, integer, PC_RA_CALL_OUTPUT_MAX_BYTES, &outputValue))
            return @"max_output_bytes must be a whole number of bytes from 0 (the default limit) to 268435456; it was malformed, negative or too large. Correct it and call again.";
    }
    if (timeoutSeconds != NULL) *timeoutSeconds = timeoutValue;
    if (outputBytes != NULL) *outputBytes = outputValue;
    return nil;
}

/* G5C14b D-06 (owner currency for direct obligations): the executor owns the runtime and debugger whose state a direct
 * refusal named.  For the state-bound conditions it can read it answers HOLDS while the refused condition still holds and
 * CEASED once it no longer does; every other condition is UNKNOWN (the G5C14a DEFERRED path stands for it). */
static pc_tx_direct_currency PCToolDirectOwnerCurrency(void *user, const pc_tx_obligation *o)
{
    PCToolExecutor *executor = (PCToolExecutor *)user;
    NSString *code = nil;
    if (executor == nil || o == NULL || o->predicate[0] == '\0') return PC_TX_DIRECT_CURRENCY_UNKNOWN;
    code = [NSString stringWithUTF8String:o->predicate];
    return (pc_tx_direct_currency)[executor directOwnerCurrencyForRefusalCode:code];
}

- (BOOL)hasUnsettledRuntimeOperation
{
    return (_runtimeManager!=nil && [_runtimeManager hasUnsettledRuntimeOperation]);
}

- (BOOL)hasUnsettledCommandOperation
{
    return (_commandRunner!=nil && ![_commandRunner ownerCustodySettled]);
}

- (BOOL)hasUnsettledBuildOperation
{
    return (_buildManager!=nil && [_buildManager hasUnsettledBuildOperation]);
}

- (BOOL)hasUnsettledOwnedProcessOperation
{
    return ((_runtimeManager!=nil && [_runtimeManager hasUnsettledRuntimeOperationForTaskIdentifier:_taskIdentifier]) ||
            (_debuggerManager!=nil && [_debuggerManager hasUnsettledOperationForTaskIdentifier:_taskIdentifier]) ||
            [self hasUnsettledBuildOperation] || (_commandRunner!=nil && [_commandRunner isRunning]));
}

- (BOOL)commandOwnerCustodySettled
{
    return (_commandRunner!=nil && [_commandRunner ownerCustodySettled]);
}

- (int)directOwnerCurrencyForRefusalCode:(NSString *)code
{
    BOOL debuggerActive = (_debuggerManager != nil && [_debuggerManager isSessionActive]);
    BOOL runtimeRunning = (_runtimeManager != nil && [_runtimeManager isRunning]);
    if ([code isEqualToString:@"DEBUGGER_NOT_CONNECTED"])
        return debuggerActive ? PC_TX_DIRECT_CURRENCY_CEASED : PC_TX_DIRECT_CURRENCY_HOLDS;
    if ([code isEqualToString:@"DEBUGGER_ALREADY_ACTIVE"])
        return debuggerActive ? PC_TX_DIRECT_CURRENCY_HOLDS : PC_TX_DIRECT_CURRENCY_CEASED;
    if ([code isEqualToString:@"DEBUGGER_NOT_STOPPED"]) {
        if (!debuggerActive) return PC_TX_DIRECT_CURRENCY_UNKNOWN;
        return [[_debuggerManager state] isEqualToString:@"STOPPED"] ? PC_TX_DIRECT_CURRENCY_CEASED : PC_TX_DIRECT_CURRENCY_HOLDS;
    }
    /* G5C16 O-28 / PD-2: the retired debugger-state code is no longer emitted (DEBUGGER_SESSION_LOST is ENVIRONMENT and opens no
     * obligation), so it has no currency row. */
    if ([code isEqualToString:@"RUNTIME_ALREADY_RUNNING"] || [code isEqualToString:@"DEBUGGER_RUNTIME_ACTIVE"])
        return runtimeRunning ? PC_TX_DIRECT_CURRENCY_HOLDS : PC_TX_DIRECT_CURRENCY_CEASED;
    return PC_TX_DIRECT_CURRENCY_UNKNOWN;
}


- (BOOL)recoveredRevisionArgumentsConflict:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason
{
    PCTransactionAdapter *adapter; pc_ln_operation_token token; BOOL result=YES;
    @synchronized(self) { adapter=[_directCurrencyAdapter retain]; }
    memset(&token,0,sizeof(token));
    if (adapter==nil || ![adapter beginLeaseOperation:&token reason:reason]) { if (reason!=NULL && *reason==nil) *reason=@"Transaction recovery authority is unavailable."; [adapter release]; return YES; }
    @try { result=[self guardedBodyRecoveredRevisionArgumentsConflict:arguments callID:callID turn:turn journalHash:journalHash adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:reason]) result=YES; [adapter release]; }
    return result;
}

- (BOOL)guardedBodyRecoveredRevisionArgumentsConflict:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    NSString *canonical; int i;
    if (engine==NULL || ![arguments isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] ||
        turn==0U || ![journalHash isKindOfClass:[NSString class]]) return NO;
    canonical=[PCTransactionAdapter canonicalStringForValue:arguments]; if (canonical==nil) return NO;
    for (i=0;i<pc_tx_transaction_count(engine);i++) {
        const pc_tx_txn *t=pc_tx_transaction_at(engine,i); NSDictionary *prepared,*origin; id digest,json;
        if (t==NULL || !t->rev5_recovered || strcmp(t->capability_name,"binary_lab_revise_hypothesis")!=0 ||
            (t->state!=PC_TX_TXN_OPEN && t->state!=PC_TX_TXN_APPLIED) || t->steps[0].state!=PC_TX_STEP_APPLIED) continue;
        prepared=[PCTransactionAdapter resultOfTransaction:t step:0]; origin=([prepared isKindOfClass:[NSDictionary class]] ? [prepared objectForKey:@"originCallContext"] : nil);
        if (![origin isKindOfClass:[NSDictionary class]] || ![[origin objectForKey:@"call_id"] isEqual:callID] ||
            ![[origin objectForKey:@"turn"] isKindOfClass:[NSNumber class]] || [[origin objectForKey:@"turn"] unsignedIntValue]!=turn ||
            ![[origin objectForKey:@"origin_arguments_sha256"] isEqual:journalHash]) continue;
        digest=[origin objectForKey:@"origin_arguments_canonical_sha256"]; json=[origin objectForKey:@"origin_arguments_json"];
        if (([digest isKindOfClass:[NSString class]] || [json isKindOfClass:[NSString class]]) &&
            ![PCTransactionAdapter revisionOrigin:origin matchesCanonicalArguments:canonical]) return YES;
    }
    return NO;
}


- (BOOL)recoveredReconciliationIdentifierAbsent:(NSString *)identifier transaction:(NSString *)transaction
{
    return _binaryLabManager!=nil && [_binaryLabManager reconciliationIdentifierAbsent:identifier transaction:transaction];
}

- (BOOL)recoveredRevisionReconciliationIsWitnessed:(const void *)transaction
{
    const pc_tx_txn *t=(const pc_tx_txn *)transaction;
    if (t==NULL || _binaryLabManager==nil) return NO;
    NSDictionary *args=[PCTransactionAdapter argumentsOfTransaction:t];
    if (![args isKindOfClass:[NSDictionary class]]) return NO;
    if ([args objectForKey:@"reconciliation"]==nil) return t->steps[3].record_id[0]=='\0';
    if (![[args objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]] || t->steps[3].record_id[0]=='\0') return NO;
    NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:2];
    NSDictionary *resolved=([step isKindOfClass:[NSDictionary class]] ? [step objectForKey:@"resolvedCall"] : nil);
    NSDictionary *receipt=[_binaryLabManager currentReconciliationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
    NSDictionary *stored=[PCTransactionAdapter resultOfTransaction:t step:3];
    NSString *receiptJSON=([receipt isKindOfClass:[NSDictionary class]] ? [PCTransactionAdapter canonicalStringForValue:receipt] : nil);
    id receiptRepresentation=(receiptJSON!=nil ? [PCJSON parseJSONString:receiptJSON error:NULL] : nil);
    if (![stored isKindOfClass:[NSDictionary class]] || ![receiptRepresentation isKindOfClass:[NSDictionary class]] || ![stored isEqual:receiptRepresentation]) return NO;
    NSString *revision=[NSString stringWithUTF8String:t->steps[1].record_id];
    if (![resolved isKindOfClass:[NSDictionary class]] || ![receipt isKindOfClass:[NSDictionary class]] ||
        ![[step objectForKey:@"revisionIdentifier"] isEqual:revision] ||
        ![[receipt objectForKey:@"reconciliationIdentifier"] isEqual:[NSString stringWithUTF8String:t->steps[3].record_id]] ||
        ![[receipt objectForKey:@"triggerIdentifiers"] isEqual:[resolved objectForKey:@"trigger_ids"]] ||
        ![[resolved objectForKey:@"trigger_ids"] isEqual:[NSArray arrayWithObject:revision]] ||
        ![[receipt objectForKey:@"impact"] isEqual:[resolved objectForKey:@"impact"]] ||
        ![[resolved objectForKey:@"framework_adequacy"] isKindOfClass:[NSString class]] ||
        ![[receipt objectForKey:@"frameworkAdequacy"] isEqual:[[resolved objectForKey:@"framework_adequacy"] uppercaseString]] ||
        ![[receipt objectForKey:@"reason"] isEqual:[resolved objectForKey:@"reason"]]) return NO;
    return YES;
}

- (NSString *)recoveredOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments
                                              callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason
{
    PCTransactionAdapter *adapter; pc_ln_operation_token token; NSString * result=nil;
    @synchronized(self) { adapter=[_directCurrencyAdapter retain]; }
    memset(&token,0,sizeof(token));
    if (adapter==nil || ![adapter beginLeaseOperation:&token reason:reason]) { if (reason!=NULL && *reason==nil) *reason=@"Transaction recovery authority is unavailable."; [adapter release]; return nil; }
    @try { result=[self guardedBodyRecoveredOwnerTransactionForCapability:capability arguments:arguments callID:callID turn:turn journalHash:journalHash adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:reason]) result=nil; [adapter release]; }
    return result;
}

- (NSString *)recoveredFailedOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments
                                                    callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash reason:(NSString **)reason
{
    PCTransactionAdapter *adapter=nil; pc_ln_operation_token token;
    NSString *match=nil; unsigned int count=0U; BOOL uncertain=NO;
    if (reason!=NULL) *reason=nil;
    const PCBinaryLabMutationSemanticsRow *row=([capability isKindOfClass:[NSString class]] ? PCBinaryLabMutationSemanticsLookup([capability UTF8String]) : NULL);
    if (row==NULL) return nil;
    if (![arguments isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] || [callID length]==0U ||
        turn==0U || ![journalHash isKindOfClass:[NSString class]] || [journalHash length]!=64U) {
        if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_CALL_IDENTITY_UNAVAILABLE"; return nil;
    }
    @synchronized(self) { adapter=[_directCurrencyAdapter retain]; }
    memset(&token,0,sizeof(token));
    if (adapter==nil || ![adapter beginLeaseOperation:&token reason:reason]) {
        if (reason!=NULL && *reason==nil) *reason=@"Transaction recovery authority is unavailable.";
        [adapter release]; return nil;
    }
    @try {
        NSString *canonical=[PCTransactionAdapter canonicalStringForValue:arguments];
        NSArray *transactions=[_binaryLabManager ownerMutationTransactionsForCall:callID turn:turn uncertain:&uncertain];
        if (canonical==nil || transactions==nil || uncertain) {
            if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_RECEIPT_LOOKUP_UNAVAILABLE";
        } else {
            NSDictionary *expected=[NSDictionary dictionaryWithObjectsAndKeys:callID,@"call_id",[NSNumber numberWithUnsignedInt:turn],@"turn",
                canonical,@"origin_arguments_json",journalHash,@"origin_arguments_sha256",nil];
            for (NSString *transaction in transactions) {
                NSDictionary *receipt=[_binaryLabManager ownerMutationReceiptForTransaction:transaction uncertain:&uncertain];
                id raw=[receipt objectForKey:@"owner_result_json"];
                id owner=([raw isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:raw error:NULL] : nil);
                if (uncertain || ![owner isKindOfClass:[NSDictionary class]]) {
                    if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_RECEIPT_UNAVAILABLE"; match=nil; break;
                }
                if ([[owner objectForKey:@"ok"] boolValue] || [receipt objectForKey:@"operation_scope"]==nil) continue;
                pc_tx_txn *snapshot=NULL;
                int copied=pc_tx_copy_retained_transaction((pc_tx_engine *)[adapter engine],[transaction UTF8String],&snapshot);
                if (copied!=1 || snapshot==NULL || strcmp(snapshot->capability_name,[capability UTF8String])!=0) {
                    if (snapshot!=NULL) pc_tx_free_retained_transaction(snapshot);
                    if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_TRANSACTION_UNAVAILABLE"; match=nil; break;
                }
                NSString *why=nil; NSDictionary *failed=nil;
                @try { failed=[_binaryLabInvestigationIntentLayer completedOwnerRefusalForTransaction:snapshot expectedCall:expected reason:&why]; }
                @finally { pc_tx_free_retained_transaction(snapshot); }
                if (why!=nil) { if (reason!=NULL) *reason=why; match=nil; break; }
                if (failed!=nil) { count++; match=transaction; }
            }
            if (count>1U) { if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_CALL_AMBIGUOUS"; match=nil; }
        }
    }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:reason]) match=nil; [adapter release]; }
    return match;
}

- (BOOL)retainedRevisionTransaction:(const void *)transaction matchesArguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash
{
    const pc_tx_txn *t=(const pc_tx_txn *)transaction;
    if (t==NULL || _binaryLabManager==nil || ![arguments isKindOfClass:[NSDictionary class]] ||
        ![callID isKindOfClass:[NSString class]] || [callID length]==0U || turn==0U ||
        ![journalHash isKindOfClass:[NSString class]] || [journalHash length]!=64U ||
        strcmp(t->capability_name,"binary_lab_revise_hypothesis")!=0 ||
        (t->state!=PC_TX_TXN_OPEN && t->state!=PC_TX_TXN_APPLIED) ||
        t->steps[0].state!=PC_TX_STEP_APPLIED || t->steps[1].state!=PC_TX_STEP_APPLIED) return NO;
    NSString *canonical=[PCTransactionAdapter canonicalStringForValue:arguments];
    id hypothesisID=[arguments objectForKey:@"hypothesis_id"];
    if (canonical==nil || ![hypothesisID isKindOfClass:[NSString class]] || [hypothesisID length]==0U) return NO;
    NSDictionary *snapshot=[_binaryLabManager referenceResolutionSnapshot];
    id hypotheses=([snapshot isKindOfClass:[NSDictionary class]] ? [snapshot objectForKey:@"latestHypothesisRecordsByIdentifier"] : nil);
    if (![hypotheses isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *prepared=[PCTransactionAdapter resultOfTransaction:t step:0], *record=[PCTransactionAdapter resultOfTransaction:t step:1];
    NSDictionary *origin=([prepared isKindOfClass:[NSDictionary class]] ? [prepared objectForKey:@"originCallContext"] : nil);
    NSDictionary *resolvedArguments=[PCTransactionAdapter argumentsOfTransaction:t];
    NSDictionary *live=[hypotheses objectForKey:hypothesisID];
    if (![origin isKindOfClass:[NSDictionary class]] || ![record isKindOfClass:[NSDictionary class]] ||
        ![live isKindOfClass:[NSDictionary class]] || ![resolvedArguments isKindOfClass:[NSDictionary class]] ||
        ![[origin objectForKey:@"call_id"] isEqual:callID] || !PCToolRetainedOriginTurnEquals([origin objectForKey:@"turn"],turn) ||
        ![PCTransactionAdapter revisionOrigin:origin matchesCanonicalArguments:canonical] ||
        ![[origin objectForKey:@"origin_arguments_sha256"] isEqual:journalHash] ||
        ![[record objectForKey:@"ownerTransactionIdentifier"] isEqual:[NSString stringWithUTF8String:t->transaction_id]] ||
        ![[record objectForKey:@"revisionIdentifier"] isEqual:[NSString stringWithUTF8String:t->steps[1].record_id]]) return NO;
    if ([resolvedArguments objectForKey:@"reconciliation"]!=nil) {
        if (![[resolvedArguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]] ||
            !(((t->steps[2].state==PC_TX_STEP_PENDING || t->steps[2].state==PC_TX_STEP_APPLIED) && t->steps[3].state==PC_TX_STEP_PENDING) ||
              (t->steps[2].state==PC_TX_STEP_APPLIED && t->steps[3].state==PC_TX_STEP_APPLIED)) ||
            ![PCTransactionAdapter revisionPreparation:prepared matchesResolvedArguments:resolvedArguments originalArguments:arguments]) return NO;
    }
    /* This read-only owner proof is shared by live readiness and recovered
     * selection. Only the recovered selector grants recovery, under its
     * separate rev5_recovered gate. JSON dates keep their established rule. */
    NSMutableDictionary *recordFacts=[NSMutableDictionary dictionaryWithDictionary:record], *liveFacts=[NSMutableDictionary dictionaryWithDictionary:live];
    [recordFacts removeObjectForKey:@"createdAt"]; [liveFacts removeObjectForKey:@"createdAt"];
    return [recordFacts isEqual:liveFacts];
}

- (NSString *)guardedBodyRecoveredOwnerTransactionForCapability:(NSString *)capability arguments:(NSDictionary *)arguments
                                              callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    const PCBinaryLabMutationSemanticsRow *row;
    const PCCanonicalCapabilityAuthorityRow *authority;
    NSString *canonical, *match=nil;
    int i, count=0;
    if (engine==NULL || _binaryLabManager==nil || ![capability isKindOfClass:[NSString class]] ||
        ![arguments isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] || turn==0U ||
        ![journalHash isKindOfClass:[NSString class]] || [journalHash length]!=64U) return nil;
    if ([capability isEqualToString:@"binary_lab_revise_hypothesis"]) {
        for (i=0;i<pc_tx_transaction_count(engine);i++) {
            const pc_tx_txn *t=pc_tx_transaction_at(engine,i);
            if (t==NULL || !t->rev5_recovered || ![self retainedRevisionTransaction:t matchesArguments:arguments callID:callID turn:turn journalHash:journalHash]) continue;
            count++; match=[NSString stringWithUTF8String:t->transaction_id];
        }
        return (count==1 ? match : nil);
    }
    row=PCBinaryLabMutationSemanticsLookup([capability UTF8String]);
    authority=PCCanonicalCapabilityAuthorityLookup([capability UTF8String]);
    BOOL userTest=[capability isEqualToString:@"binary_lab_request_user_test"];
    BOOL capabilityReuse=[capability isEqualToString:@"binary_lab_request_capability"];
    BOOL imported=([capability isEqualToString:@"binary_lab_import"] || [capability isEqualToString:@"binary_lab_import_external"]);
    /* Other routes may still need a gateway evidence write or different progress facts after the owner returns.
     * Do not turn their interrupted calls into successes until those remaining effects can also be reconciled. */
    if (row==NULL || !row->durable || (row->owner==PCBLM_OWNER_EXTERNAL_EVIDENCE && !imported) || authority==NULL ||
        (authority->progress_class!=PCCAP_PROGRESS_INFORMATIONAL && !userTest && !capabilityReuse && !imported) || authority->produces_evidence) return nil;
    canonical=[PCTransactionAdapter canonicalStringForValue:arguments];
    if (canonical==nil) return nil;
    for (i=0; i<pc_tx_transaction_count(engine); i++) {
        const pc_tx_txn *t=pc_tx_transaction_at(engine,i);
        NSDictionary *receipt, *owner, *step, *commit;
        id records; BOOL capabilityReuseProof=NO;
        if (t==NULL || !t->rev5_recovered || strcmp(t->capability_name,[capability UTF8String])!=0 ||
            (t->state!=PC_TX_TXN_OPEN && t->state!=PC_TX_TXN_APPLIED) ||
            t->steps[PCBLM_STEP_OWNER_PRESTATE].state!=PC_TX_STEP_APPLIED || t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_APPLIED) continue;
        if (capabilityReuse) {
            capabilityReuseProof=[_binaryLabManager hasCapabilityReuseRecoveryProof:[NSString stringWithUTF8String:t->transaction_id] callID:callID turn:turn journalHash:journalHash];
            if (!capabilityReuseProof) continue;
        }
        receipt=[_binaryLabManager ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
        if (![receipt isKindOfClass:[NSDictionary class]] || ![[receipt objectForKey:@"capability"] isEqual:capability] ||
            ![[receipt objectForKey:@"origin_call_id"] isEqual:callID] || ![[receipt objectForKey:@"origin_turn"] isKindOfClass:[NSNumber class]] ||
            [[receipt objectForKey:@"origin_turn"] unsignedIntValue]!=turn || ![PCTransactionAdapter revisionOrigin:receipt matchesCanonicalArguments:canonical] ||
            (![[receipt objectForKey:@"origin_arguments_sha256"] isEqual:journalHash] &&
             !(([capability isEqual:@"binary_lab_create_framework"] || [capability isEqual:@"binary_lab_record_hypothesis_contract"] || [capability isEqual:@"binary_lab_record_state"] || [capability isEqual:@"binary_lab_record_experiment"] || imported) &&
               [[PCTransactionAdapter sha256ForString:[receipt objectForKey:@"origin_arguments_json"]] isEqual:journalHash]) &&
             !capabilityReuseProof) ||
            ![[receipt objectForKey:@"committed"] isKindOfClass:[NSNumber class]] || ![[receipt objectForKey:@"post_fingerprint"] isKindOfClass:[NSString class]] ||
            [[receipt objectForKey:@"post_fingerprint"] length]==0U) continue;
        records=[receipt objectForKey:@"record_ids"];
        if (![records isKindOfClass:[NSArray class]] || ([[receipt objectForKey:@"committed"] boolValue] && [records count]==0U)) continue;
        owner=([[receipt objectForKey:@"owner_result_json"] isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:[receipt objectForKey:@"owner_result_json"] error:NULL] : nil);
        if ([PCBinaryLabManager toolRequiresEvidenceRetention:capability result:owner]) continue;
        if (userTest) {
            if (![PCBinaryLabManager userTestReceiptHasValidScientificCommit:receipt]) continue;
            NSDictionary *ownerResult=([owner isKindOfClass:[NSDictionary class]] ? [owner objectForKey:@"result"] : nil);
            if (![ownerResult isKindOfClass:[NSDictionary class]]) continue;
            NSString *identifier=[ownerResult objectForKey:@"requestIdentifier"];
            NSArray *deps=[owner objectForKey:@"dependencies"];
            if (![_binaryLabManager userTestPublicationMatchesTransaction:[NSString stringWithUTF8String:t->transaction_id] arguments:[PCTransactionAdapter argumentsOfTransaction:t] result:ownerResult] ||
                ![deps isKindOfClass:[NSArray class]] || [deps count]!=1U || ![[deps objectAtIndex:0U] isKindOfClass:[NSDictionary class]] ||
                ![[[deps objectAtIndex:0U] objectForKey:@"kind"] isEqual:@"USER_TEST"] ||
                ![[[deps objectAtIndex:0U] objectForKey:@"owner_ref"] isEqual:identifier] ||
                ![[[deps objectAtIndex:0U] objectForKey:@"dependent_scope"] isEqual:identifier] ||
                ![[[deps objectAtIndex:0U] objectForKey:@"owner"] isEqual:@"BINARY_LAB"]) continue;
        }
        step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
        commit=[step objectForKey:@"scientific_commit"];
        if (![owner isKindOfClass:[NSDictionary class]] || ![[owner objectForKey:@"ok"] boolValue] ||
            ![[owner objectForKey:@"result"] isKindOfClass:[NSDictionary class]] || ![[step objectForKey:@"result"] isEqual:[owner objectForKey:@"result"]] ||
            ![commit isKindOfClass:[NSDictionary class]] || ![[commit objectForKey:@"committed"] isEqual:[receipt objectForKey:@"committed"]] ||
            ![[commit objectForKey:@"record_ids"] isEqual:records]) continue;
        if ([capability isEqualToString:@"binary_lab_record_hypothesis_contract"]) {
            NSDictionary *created=[owner objectForKey:@"result"];
            NSDictionary *latest=[_binaryLabManager latestHypothesisRecord:[created objectForKey:@"hypothesisIdentifier"]];
            /* A recovered current-state result must still name the exact
             * current HREV and STATE. Historical creations remain UNKNOWN. */
            if (![[latest objectForKey:@"revisionIdentifier"] isEqual:[created objectForKey:@"revisionIdentifier"]] ||
                ![[latest objectForKey:@"ledgerStateItemIdentifier"] isEqual:[created objectForKey:@"ledgerStateItemIdentifier"]]) continue;
        }
        count++; match=[NSString stringWithUTF8String:t->transaction_id];
    }
    return (count==1 ? match : nil);
}


- (BOOL)recoveredUserTestTransaction:(NSString *)transaction matchesResult:(NSDictionary *)result reason:(NSString **)reason
{
    PCTransactionAdapter *adapter; pc_ln_operation_token token; BOOL matched=NO;
    @synchronized(self) { adapter=[_directCurrencyAdapter retain]; }
    memset(&token,0,sizeof(token));
    if (adapter==nil || ![adapter beginLeaseOperation:&token reason:reason]) { if (reason!=NULL && *reason==nil) *reason=@"Transaction recovery authority is unavailable."; [adapter release]; return NO; }
    @try { matched=[self guardedBodyRecoveredUserTestTransaction:transaction matchesResult:result adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:reason]) matched=NO; [adapter release]; }
    return matched;
}

- (BOOL)guardedBodyRecoveredUserTestTransaction:(NSString *)transaction matchesResult:(NSDictionary *)result adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    if (engine==NULL || _binaryLabManager==nil || ![transaction isKindOfClass:[NSString class]] || ![result isKindOfClass:[NSDictionary class]]) return NO;
    const pc_tx_txn *t=pc_tx_find_transaction(engine,[transaction UTF8String]);
    if (t==NULL || strcmp(t->capability_name,"binary_lab_request_user_test")!=0) return NO;
    return [_binaryLabManager userTestPublicationMatchesTransaction:transaction arguments:[PCTransactionAdapter argumentsOfTransaction:t] result:result];
}

- (void)setTransactionAdapter:(PCTransactionAdapter *)adapter
{ (void)[self setTransactionAdapter:adapter reason:NULL]; }

- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter reason:(NSString **)reason
{ return [self setTransactionAdapter:adapter operation:NULL reason:reason]; }

- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)operation reason:(NSString **)reason
{
    PCTransactionAdapter *old=nil, *scoped=nil;
    pc_ln_operation_token token;
    PCToolAdapterChangeCleanup cleanup;
    BOOL changing=NO, unchanged=NO, ownToken=NO, ok=NO;
    int oldCancel, finishCancel, mutated=0, reserved=0;
    memset(&token,0,sizeof(token)); memset(&cleanup,0,sizeof(cleanup));
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) {
        if (_directCurrencyAdapter==adapter && !_adapterChanging) unchanged=YES;
        else if (!_adapterChanging && !(_directCurrencyAdapter!=nil && adapter!=nil)) {
            _adapterChanging=YES; changing=YES; [self retain]; old=[_directCurrencyAdapter retain]; scoped=[(old!=nil ? old : adapter) retain];
        }
    }
    if (unchanged) { (void)pthread_setcancelstate(oldCancel,NULL); return YES; }
    if (!changing) { (void)pthread_setcancelstate(oldCancel,NULL); if (reason!=NULL) *reason=@"Transaction adapter rebinding is busy or requires a checked detach first."; return NO; }
    cleanup.executor=self; cleanup.old=old; cleanup.scoped=scoped; cleanup.token=&token; cleanup.mutated=&mutated; cleanup.reserved=&reserved;
    pthread_cleanup_push(PCToolFinishCancelledAdapterChange,&cleanup);
    @try {
        BOOL admitted, registered=YES, mutationProtected=NO;
        int mutationCancel;
        (void)pthread_setcancelstate(oldCancel,NULL);
        pthread_testcancel();
        admitted=(scoped==nil || (old!=nil && adapter==nil && operation!=NULL && [scoped validateLeaseOperation:operation allowTeardown:YES] && [scoped isCurrentLeaseTeardown]));
        if (!admitted) { admitted=[scoped beginLeaseOperation:&token reason:reason]; ownToken=admitted; }
        if (admitted && pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&mutationCancel)!=0) {
            admitted=NO;
            if (reason!=NULL) *reason=@"The transaction binding transition could not be protected.";
        } else if (admitted) mutationProtected=YES;
        if (admitted) {
            if (adapter!=nil) {
                reserved=[adapter reserveExecutorBindingOwner:self operation:&token];
                if (!reserved) { admitted=NO; if (reason!=NULL) *reason=@"The transaction engine already has an executor owner."; }
            }
        }
        if (admitted) {
            if (old!=nil && [old engine]!=NULL) {
                registered=pc_tx_unbind_owner_checked((pc_tx_engine *)[old engine],self);
                if (registered) mutated=1;
            }
            if (registered && adapter!=nil) {
                registered=([adapter engine]!=NULL && pc_tx_register_direct_currency((pc_tx_engine *)[adapter engine],PCToolDirectOwnerCurrency,self));
                if (registered) mutated=1;
            }
        }
        if (mutationProtected) (void)pthread_setcancelstate(mutationCancel,NULL);
        if (admitted) {
            if (!registered) {
                if (reason!=NULL) *reason=@"The transaction owner registration could not be installed.";
            } else {
                if (_binaryLabInvestigationIntentLayer==nil || [_binaryLabInvestigationIntentLayer setTransactionAdapter:adapter operation:(ownToken ? (const void *)&token : operation) reason:reason]) {
                    if (old!=nil && adapter==nil && ![old clearExecutorBindingOwner:self operation:(ownToken ? (const void *)&token : operation)]) {
                        if (reason!=NULL) *reason=@"The old transaction owner could not be detached.";
                    } else {
                        @synchronized(self) { [_directCurrencyAdapter release]; _directCurrencyAdapter=[adapter retain]; }
                        if (adapter!=nil && [adapter respondsToSelector:@selector(lineageOwner)]) [self setLineageOwner:[adapter performSelector:@selector(lineageOwner)]];
                        ok=YES;
                    }
                }
            }
        }
        if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&finishCancel)!=0) finishCancel=oldCancel;
        if (!ok && !mutated && reserved && token.guard!=NULL && [adapter clearExecutorBindingOwner:self operation:&token]) reserved=0;
        if (ownToken && token.guard!=NULL) {
            if (ok) { if (![scoped endLeaseOperation:&token reason:reason]) ok=NO; }
            else if (mutated || reserved) (void)[scoped abandonLeaseOperation:&token reason:NULL];
            else (void)[scoped endLeaseOperation:&token reason:NULL];
        }
        if (ok || (!mutated && !reserved)) @synchronized(self) { _adapterChanging=NO; }
        cleanup.cleaned=1;
        [scoped release]; [old release];
        if (ok || (!mutated && !reserved)) [self release];
    } @catch (id exception) {
        (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL);
        if (ownToken && token.guard!=NULL) (void)[scoped abandonLeaseOperation:&token reason:NULL];
        PCToolFinishCancelledAdapterChange(&cleanup);
        (void)pthread_setcancelstate(oldCancel,NULL);
        @throw;
    }
    pthread_cleanup_pop(0);
    (void)pthread_setcancelstate(finishCancel,NULL);
    return ok;
}

/* Contract 03 §4.6 / A2: every local-material store write is fenced by the held lineage lease's epoch. The check
 * returns 0 (refuse) unless the owner still holds the lineage lease and its epoch is the one recorded in the lock. */
static int PCToolLineageFenceCheck(void *user)
{
    PCLineageOwner *owner = (PCLineageOwner *)user;
    const void *lease = (owner != nil ? [owner lineageLeaseHandle] : NULL);
    if (lease == NULL) return 0;
    return (pc_ln_fence_check((const pc_ln_lease *)lease) == PC_LN_OK) ? 1 : 0;
}

- (void)setLineageOwner:(PCLineageOwner *)owner
{
    @synchronized(_binaryLabManager) {
    /* Clear the manager's reference before the owner it points at can go away. */
    [_binaryLabManager setLocalMaterialFenceCheck:NULL user:NULL];
    [owner retain];
    [_lineageOwner release];
    _lineageOwner = owner;
    if (_lineageOwner != nil) {
        [_binaryLabManager setLocalMaterialFenceCheck:PCToolLineageFenceCheck user:_lineageOwner monitor:_lineageOwner];
        /* C13 D-11: Binary Lab S4 is bound to the executing lineage; there is no other storage location */
        /* G5C16 F37-13 (amend-provenance §10): CHECKED.  On NO the executor latches the failure and every Binary Lab call
         * refuses as a host fault before dispatch (dispatchAgentToolNamed:). */
        _binaryLabStorageBindingFailed = NO;
        if (_binaryLabManager != nil && [_lineageOwner lineageIdentifier] != nil &&
            ![_binaryLabManager bindLineageStorageForHistoryRoot:[_lineageOwner historyRoot]
                                               lineageIdentifier:[_lineageOwner lineageIdentifier]])
            _binaryLabStorageBindingFailed = YES;
    }
    }
}

/* RC579.1: establish-only first observation of the public-web channel under the lineage lease (new-lineage first run); idempotent. */
- (BOOL)binaryLabEnsureFreshnessEstablished
{
    const void *lease = (_lineageOwner != nil ? [_lineageOwner lineageLeaseHandle] : NULL);
    if (lease == NULL || _binaryLabManager == nil) return YES;
    return [_binaryLabManager establishPublicWebFreshnessUnderLease:lease];
}

/* C13 D-01 / C04 §4 step 4: owner-controlled freshness refresh of the public-web channel under the lineage lease. */
- (BOOL)binaryLabObserveFreshness
{
    const void *lease = (_lineageOwner != nil ? [_lineageOwner lineageLeaseHandle] : NULL);
    if (lease == NULL) return NO;
    return [_binaryLabManager observePublicWebFreshnessUnderLease:lease];
}

- (BOOL)setBinaryLabRequiredInvestigationIdentifier:(NSString *)investigationIdentifier
{
    BOOL bound=[_binaryLabManager setRequiredInvestigationIdentifier:investigationIdentifier];
    _binaryLabHostOpenMutation=(bound ? PC_MUT_NONE : [_binaryLabManager hostOpenMutation]);   /* SP3 item 4 */
    /* RESUME_LIVENESS_EXACT_BINDING_ENGAGEMENT.  A successful exact
     * host binding (continuation predecessor, or the investigation the host opened for the lineage) IS
     * durable investigation authority.  Engagement must follow it rather than
     * the first observed binary_lab_* call in this process; otherwise a resumed
     * task's completion gate sees the unbound-task default (completionReady /
     * blockedReady YES) and its first turn receives no working state. */
    if (bound && [investigationIdentifier isKindOfClass:[NSString class]] && [investigationIdentifier length] > 0U &&
        [[_binaryLabManager activeInvestigationIdentifier] isEqualToString:investigationIdentifier]) {
        _binaryLabEngagedForTask=YES;
        [_binaryLabExternalEvidenceManager configureSearchMemoryForScopeIdentifier:investigationIdentifier];
    }
    return bound;
}

- (BOOL)hasIncompleteScientificMutation
{
    return [_binaryLabManager hasIncompleteScientificMutation];
}

- (BOOL)prebindScientificTransactionsForInvestigation:(NSString *)investigation adapter:(PCTransactionAdapter *)adapter stateRoot:(NSString *)stateRoot record:(const pc_cond_record *)record conductor:(id)conductor detail:(NSString **)detail
{
    if (![adapter retireCompletedRefusalsBeforeOwnerBinding:detail]) return NO;
    return [_binaryLabManager prebindScientificTransactionsForInvestigation:investigation adapter:adapter stateRoot:stateRoot record:record conductor:conductor detail:detail];
}

- (BOOL)finishVerifiedScientificRecoveriesForInvestigation:(NSString *)investigation adapter:(PCTransactionAdapter *)adapter stateRoot:(NSString *)stateRoot record:(const pc_cond_record *)record conductor:(id)conductor detail:(NSString **)detail
{
    return [_binaryLabManager finishVerifiedScientificRecoveriesForInvestigation:investigation adapter:adapter stateRoot:stateRoot record:record conductor:conductor detail:detail];
}

- (BOOL)finishFailedInvalidationRecoveries:(PCTransactionAdapter *)adapter
{
    return [_binaryLabManager finishFailedInvalidationRecoveries:adapter];
}
- (BOOL)prebindCompletedCommandEvidence:(NSDictionary *)result arguments:(NSDictionary *)arguments callID:(NSString *)callID turn:(unsigned int)turn hash:(NSString *)hash investigation:(NSString *)investigation
{
    return [_binaryLabManager prebindCompletedCommandEvidence:result arguments:arguments callID:callID turn:turn hash:hash investigation:investigation];
}

- (void)setBinaryLabLineageSegmentKind:(PCLineageSegmentKind)kind
                     lineageIdentifier:(NSString *)lineageIdentifier
          predecessorSegmentIdentifier:(NSString *)predecessorSegmentIdentifier
                    segmentIdentifier:(NSString *)segmentIdentifier
{
    /* Only the investigation owner retains this run's segment authority.
       Reconstruction and runtime promotion read the same context from it. */
    [_binaryLabManager setLineageSegmentKind:kind
                         lineageIdentifier:lineageIdentifier
              predecessorSegmentIdentifier:predecessorSegmentIdentifier
                        segmentIdentifier:segmentIdentifier];
}

/* G5C12 N-4: the identity of the source state a build/test ran on, from canonical Change Ledger truth (C04): the current
 * bytes of every path this task's ledger has edited, sorted.  Undoing and redoing an edit returns to the same token, so a
 * GENERAL task cannot earn liveness progress by rebuilding sources it already built.  nil (no progress claim) whenever any
 * edit metadata or touched file cannot be read: a token is never guessed. */
- (NSString *)changeLedgerSourceStateToken
{
    return [self changeLedgerSourceStateTokenCanonical:NO];
}

/* F-14: the same token over the CANONICAL content hash of each file (cosmetic differences removed).  Used only for the liveness
 * engineering-progress key, so a cosmetic edit followed by a rebuild earns no progress.  The exact token above stays the one the
 * S11 verified-build provider compares: verification is bound to the real bytes. */
- (NSString *)changeLedgerSourceStateTokenCanonical:(BOOL)canonical
{
    NSMutableDictionary *paths = [NSMutableDictionary dictionary];
    NSMutableString *material = [NSMutableString stringWithString:@"PC_CHANGE_LEDGER_SOURCE_STATE_V1\n"];
    NSEnumerator *e;
    NSDictionary *edit;
    NSString *relative;
    NSArray *sorted;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2U) + 1U];
    NSData *bytes;
    unsigned int i;

    if (_changeLedger != nil && [_changeLedger currentTaskPath] != nil) {
        e = [[_changeLedger currentTaskEditSummaries] objectEnumerator];
        while ((edit = [e nextObject]) != nil) {
            if ([[edit objectForKey:@"metadataUnreadable"] boolValue]) return nil;
            relative = [edit objectForKey:@"relativePath"];
            if (![relative isKindOfClass:[NSString class]] || [relative length] == 0U) return nil;
            [paths setObject:relative forKey:relative];
        }
    }
    sorted = [[paths allKeys] sortedArrayUsingSelector:@selector(compare:)];
    e = [sorted objectEnumerator];
    while ((relative = [e nextObject]) != nil) {
        NSString *absolute = [[_workspace rootPath] stringByAppendingPathComponent:relative];
        struct stat st;
        NSString *sha;
        if (lstat([absolute fileSystemRepresentation], &st) != 0) {
            if (errno != ENOENT) return nil;
            sha = @"ABSENT";
        } else {
            sha = PCTestSHA256ForRegularFile(absolute, &st,NULL);
            if (sha == nil) return nil;
            if (canonical) {
                NSData *content = [NSData dataWithContentsOfFile:absolute];
                sha = (content != nil ? [PCFileTransaction canonicalSha256ForData:content] : nil);
                if (sha == nil) return nil;
            }
        }
        [material appendFormat:@"%@\t%@\n", relative, sha];
    }
    bytes = [material dataUsingEncoding:NSUTF8StringEncoding];
    if (bytes == nil) return nil;
    CC_SHA256([bytes bytes], (CC_LONG)[bytes length], digest);
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) sprintf(hex + (i * 2U), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2U] = '\0';
    return [NSString stringWithUTF8String:hex];
}

- (NSDictionary *)resultByStampingChangeLedgerSourceState:(NSDictionary *)result
{
    NSMutableDictionary *stamped, *payload;
    NSString *token;
    if (![result isKindOfClass:[NSDictionary class]] || ![[result objectForKey:@"ok"] boolValue] ||
        ![[result objectForKey:@"result"] isKindOfClass:[NSDictionary class]]) return result;
    token = [self changeLedgerSourceStateToken];
    if (token == nil) return result;
    payload = [NSMutableDictionary dictionaryWithDictionary:[result objectForKey:@"result"]];
    [payload setObject:token forKey:@"change_ledger_source_state"];
    {   NSString *canonicalToken = [self changeLedgerSourceStateTokenCanonical:YES];
        if (canonicalToken != nil) [payload setObject:canonicalToken forKey:@"change_ledger_canonical_source_state"]; }
    stamped = [NSMutableDictionary dictionaryWithDictionary:result];
    [stamped setObject:payload forKey:@"result"];
    return stamped;
}

- (NSDictionary *)latestRetainedSuccessfulBuildResult
{
    PCBuildHistoryStore *store = [[[PCBuildHistoryStore alloc]
        initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    return [store latestAuthoritativeSuccessfulBuildRecordWithError:NULL];
}

- (NSDictionary *)buildResultForProductLaunch
{
    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    NSString *currentID=nil;
    @synchronized(self) { currentID=[[_lastQualifiedBuildIdentifier retain] autorelease]; }
    if (currentID!=nil) {
        NSDictionary *bound=[store authoritativeSuccessfulBuildRecordWithIdentifier:currentID error:NULL];
        return (bound!=nil && [PCBuildHistoryStore revalidatedLaunchArtifactForBuildRecord:bound workspaceRoot:[_workspace rootPath] error:NULL]!=nil ? bound : [NSDictionary dictionaryWithObject:currentID forKey:@"build_identifier"]);
    }
    return [store latestAuthoritativeSuccessfulBuildRecordWithError:NULL];
}


/* G5C16 R3 / RD-6 (amend-provenance §3.2): the executor's declared-refusal family (emitter TOOL_EXECUTOR).  The old
 * single-signature guard-error helper is deleted (G6).  Sites whose guards.tsv authority is BUILD, TASK_AUTHORITY or
 * WORKSPACE call the PCRefusalDeclaration constructors directly with that emitter (CLASSIFY §2). */
- (NSDictionary *)modelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message
{
    return PCRefusalModel(@"TOOL_EXECUTOR", code, provenance, disposition, message);
}

- (NSDictionary *)environmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message facts:(NSDictionary *)facts
{
    return PCRefusalEnvironment(@"TOOL_EXECUTOR", code, disposition, message, facts);
}

- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts message:(NSString *)message
{
    return PCRefusalHost(@"TOOL_EXECUTOR", code, invariant, facts, message);
}

/* G5C16 SP3 item 4: the same host fault with the mutation the failed host operation had.  NONE only when no durable effect occurred; UNKNOWN
 * where effects may remain; a ROLLED_BACK refusal is built by its owner (the Binary Lab manager) with its proof, never here. */
- (NSDictionary *)hostFault:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts mutation:(int)mutation message:(NSString *)message
{
    return PCRefusalHostWithMutation(@"TOOL_EXECUTOR", code, invariant, facts, (mutation==PC_MUT_UNKNOWN ? PC_MUT_UNKNOWN : PC_MUT_NONE), nil, message);
}

- (int)binaryLabHostOpenMutation
{
    return (_binaryLabHostOpenMutation == PC_MUT_UNKNOWN || _binaryLabHostOpenMutation == PC_MUT_ROLLED_BACK ? _binaryLabHostOpenMutation : PC_MUT_NONE);
}

/* emitter BUILD (guards.tsv authority of the build/test codes; CLASSIFY §2) */
- (NSDictionary *)buildModelRefusal:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message
{
    return PCRefusalModel(@"BUILD", code, provenance, disposition, message);
}

- (NSDictionary *)buildEnvironmentRefusal:(NSString *)code disposition:(int)disposition message:(NSString *)message
{
    return PCRefusalEnvironment(@"BUILD", code, disposition, message, nil);
}

- (NSDictionary *)buildHostFault:(NSString *)code invariant:(NSString *)invariant message:(NSString *)message
{
    return PCRefusalHost(@"BUILD", code, invariant, nil, message);
}

/* G5C16 PD-11 / provenance A.3 (INTEGRATOR): a build or test refusal emitted AFTER the call wrote its durable audit record
 * (the build history record, or the command history record of a test executable) declares that write: DECLARED with the
 * record identifier (the record file is named after it, so amend-provenance §7.4's consistency check lists it), or UNKNOWN
 * when the write did not complete (no proof of either state).  Never NONE: the call's mutation journal holds the write. */
static NSDictionary *PCExecutorRefusalAfterAuditRecord(NSString *emitter, NSString *code, int disposition, NSString *message,
                                                       id recordIdentifier, BOOL recordPersisted)
{
    if (recordPersisted && [recordIdentifier isKindOfClass:[NSString class]] && [(NSString *)recordIdentifier length] > 0U)
        return PCRefusalDeclared(emitter, code, PC_PROV_ENVIRONMENT, disposition,
                                 [NSArray arrayWithObject:recordIdentifier], message);
    return PCRefusalRolledBack(emitter, code, PC_PROV_ENVIRONMENT, disposition, nil, [NSArray array], nil, nil, message);
}

/* A test whose launch, process settlement, capture, or final audit is not
 * established is not a completed negative result. Preserve the owner's facts. */
static NSDictionary *PCExecutorUnsettledTestResult(NSDictionary *payload, NSString *invariant, NSString *message, id identifier, id persisted, id launched)
{
    NSMutableDictionary *summary=[NSMutableDictionary dictionary], *out, *epoch;
    if ([identifier isKindOfClass:[NSString class]] && [identifier length]>0U && [identifier length]<=64U &&
        [identifier rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"] invertedSet]].location==NSNotFound)
        [summary setObject:identifier forKey:@"owner_identifier"];
    if ([persisted isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID())
        [summary setObject:persisted forKey:@"audit_persisted"];
    id command=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"command_result"] : nil);
    id record=([command isKindOfClass:[NSDictionary class]] && [[command objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [command objectForKey:@"result"] : payload);
    NSArray *keys=[NSArray arrayWithObjects:@"state",@"execution_effective_status",@"build_truth_state",@"status",@"exit_status",@"wait_status_lost",
        @"process_tree_complete",@"process_tree_terminated",@"process_group_residual",@"pipes_abandoned_after_leader_exit",@"stdout_log_complete",
        @"stderr_log_complete",@"combined_log_complete",@"cancelled",@"signal",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",nil];
    if ([record isKindOfClass:[NSDictionary class]]) for (NSString *key in keys) {
        id value=[record objectForKey:key];
        if ([value isKindOfClass:[NSNumber class]] || ([value isKindOfClass:[NSString class]] && [value length]<=80U)) [summary setObject:value forKey:key];
    }
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:@"TEST_EXECUTION",@"stage",summary,@"owner_facts",nil];
    /* A retained audit identifies a record; it does not establish all effects
     * when a process or its capture remains unsettled. */
    NSDictionary *refusal=PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",invariant,
        facts,PC_MUT_UNKNOWN,nil,message);
    out=[NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:@"run_tests",@"action",
        ([launched isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)launched)==CFBooleanGetTypeID() ? launched : [NSNull null]),@"launched",
        summary,@"test_owner_facts",nil])];
    epoch=[NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"workspace_change_assessment",@"workspace_changes_observed",@"workspace_changed_path_count",@"workspace_changed_paths",@"workspace_source_change_assessment",@"workspace_source_changes_observed",@"workspace_source_changed_path_count",@"workspace_source_changed_paths",@"workspace_source_change_rule",nil]) {
        id value=[payload objectForKey:key];
        if (value!=nil) [epoch setObject:value forKey:key];
    }
    [out setObject:epoch forKey:@"result"];
    PCTestApplySourceEpochFlags(out,payload);
    return out;
}
static BOOL PCExecutorTestBool(id value, BOOL expected)
{ return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() && [value boolValue]==expected); }
static BOOL PCExecutorTestSignal(id value, int *signalOut)
{
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    const char *type=[value objCType];
    if (type==NULL || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL || [value intValue]<0 || [value intValue]>127 ||
        [value compare:[NSNumber numberWithInt:[value intValue]]]!=NSOrderedSame) return NO;
    if (signalOut!=NULL) *signalOut=[value intValue];
    return YES;
}

/* F02/F03: a source-edit failure carries the classification its owner (the Changes module) assigns from structured facts
 * in ONE table: the {code, provenance, disposition, mutation} quadruple (+ invariant, emitter) of
 * +[PCFileTransaction refusalCodeForChangeError:capability:], rendered as the complete declared refusal by
 * +changeRefusalForError:capability: (truth keys, error_domain/error_code carried).  The message is never read. */
- (NSDictionary *)changeFailureResultForCapability:(NSString *)capability error:(NSError *)error
{
    return [PCFileTransaction changeRefusalForError:error capability:capability];
}

/* Task creation is an actual, journalled mutation even when the subsequent
 * source edit is refused. A model/environment refusal with no source effect
 * therefore declares only the exact records attested by the ledger owner.
 * Any additional write is NOT declared and remains a control-plane defect.
 * Unknown/partial/rolled-back and host-owned effects are never reclassified. */
- (NSDictionary *)changeFailureResultForCapability:(NSString *)capability error:(NSError *)error
                        taskCreationMutationRecords:(NSArray *)records
{
    NSDictionary *failure = [self changeFailureResultForCapability:capability error:error];
    int provenance;
    if (![records isKindOfClass:[NSArray class]] || [records count] == 0U ||   /* Exact owner-attested creation or first-publication effects. */
        PCRefusalMutationOf(failure) != PC_MUT_NONE) return failure;
    provenance = PCRefusalProvenanceOf(failure);
    if (provenance != PC_PROV_MODEL_INPUT && provenance != PC_PROV_MODEL_CHOICE &&
        provenance != PC_PROV_ENVIRONMENT) return failure;
    return PCRefusalWithExtras(
        PCRefusalDeclared([failure objectForKey:@"emitter"], [failure objectForKey:@"code"],
            provenance, PCRefusalDispositionOf(failure), records,
            [error localizedDescription]), failure);
}

- (unsigned int)unsignedArgument:(id)value
                    defaultValue:(unsigned int)defaultValue
{
    /* Rev5 closure (Haiku W1-28-003): the same checked parser as unsignedLongLongArgument:, then the 32-bit range.  Before,
     * -[NSNumber unsignedIntValue] wrapped -1 to 4294967295 and truncated 2^32+5 to 5. */
    unsigned long long parsed = 0ULL;
    if (PCCheckedUnsignedLongLong(value, &parsed) && parsed <= 0xFFFFFFFFULL)
        return (unsigned int)parsed;
    return defaultValue;
}

- (unsigned long long)unsignedLongLongArgument:(id)value
                                  defaultValue:(unsigned long long)defaultValue
{
    unsigned long long parsed = 0ULL;
    /* G5C16 R6: the one checked parser (exported as PCCheckedUnsignedLongLong) */
    return PCCheckedUnsignedLongLong(value, &parsed) ? parsed : defaultValue;
}

- (NSString *)canonicalExistingWorkspacePathForRelativePath:
    (NSString *)relativePath
                                                       error:
    (NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    if(cause)*cause=PCWorkspaceReadInput; if(errorMessage)*errorMessage=nil;
    if (![relativePath isKindOfClass:[NSString class]] || [relativePath length] == 0) {
        if (errorMessage != NULL)
            *errorMessage = @"A workspace-relative path is required.";
        return nil;
    }

    if ([relativePath hasPrefix:@"/"]) {
        if (errorMessage != NULL)
            *errorMessage = @"Absolute paths are not permitted.";
        return nil;
    }

    NSString *joined =
        [[_workspace rootPath] stringByAppendingPathComponent:relativePath];

    NSString *canonical =
        [[[joined stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    if (![_workspace containsCanonicalPath:canonical]) {
        if (errorMessage != NULL)
            *errorMessage =
                @"The requested path escapes the opened workspace.";
        return nil;
    }

    struct stat st;
    if (lstat([canonical fileSystemRepresentation],&st)!=0) { int e=errno; if(cause)*cause=((e==ENOENT || e==ENOTDIR)?PCWorkspaceReadInput:((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost)); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Cannot examine %@ at lstat (errno=%d: %s)",canonical,e,strerror(e)]; return nil; }
    if (S_ISLNK(st.st_mode)) { if(cause)*cause=PCWorkspaceReadUnknown; if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Path changed during resolution: %@",canonical]; return nil; }
    if (!S_ISREG(st.st_mode)) { if(errorMessage)*errorMessage=@"The requested edit path is not an existing regular file."; return nil; }

    return canonical;
}

- (NSString *)canonicalWorkspaceDirectoryForRelativePath:(NSString *)relativePath
                                                              error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    BOOL defaultPath;
    NSString *joined=nil, *canonical=nil;
    struct stat st;
    if(cause)*cause=PCWorkspaceReadInput; if(errorMessage)*errorMessage=nil;
    if(relativePath!=nil && ![relativePath isKindOfClass:[NSString class]]) { if(errorMessage)*errorMessage=@"Working directory must be a string."; return nil; }
    defaultPath=([relativePath length]==0U || [relativePath isEqualToString:@"."]);
    if (defaultPath)
        joined = [_workspace rootPath];
    else if ([relativePath hasPrefix:@"/"]) {
        if (errorMessage != NULL) *errorMessage = @"Working directory must be workspace-relative.";
        return nil;
    }
    else
        joined = [[_workspace rootPath] stringByAppendingPathComponent:relativePath];

    canonical = [[[joined stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![_workspace containsCanonicalPath:canonical]) {
        if (errorMessage != NULL) *errorMessage = @"Working directory escapes the opened workspace.";
        return nil;
    }
    if(lstat([canonical fileSystemRepresentation],&st)!=0) { int e=errno; if(cause)*cause=((e==ENOENT || e==ENOTDIR)?(defaultPath?PCWorkspaceReadEnvironment:PCWorkspaceReadInput):((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost)); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Cannot examine %@ at lstat (errno=%d: %s)",canonical,e,strerror(e)]; return nil; }
    if(S_ISLNK(st.st_mode)) { if(cause)*cause=PCWorkspaceReadUnknown; if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Path changed during resolution: %@",canonical]; return nil; }
    if(!S_ISDIR(st.st_mode)) { if(cause && defaultPath)*cause=PCWorkspaceReadEnvironment; if(errorMessage)*errorMessage=@"Working directory does not exist."; return nil; }
    return canonical;
}

static NSArray *PCToolchainRoots(void)
{
    return [NSArray arrayWithObjects:@"/usr/bin",@"/bin",@"/usr/sbin",@"/sbin",@"/Developer/usr/bin",nil];
}

/* ------------------------------------------------------------------------------------------------------------------------------
 * Authority tiers (owner decision, 19 December 2026): contained commands.
 *
 * At Medium and High authority run_command is no longer limited to the read-only allowlist.  Every such command runs under
 * /usr/bin/sandbox-exec with a profile generated here:
 *   - writes only inside the authorised locations: the workspace, the temporary directories and (High, or a Medium call the user
 *     approved) the call's target_paths; never inside Pantheon's own identity claims or application;
 *   - no outbound network, so a command cannot change another computer;
 *   - no sudo, su, login, launchctl, shutdown, reboot, halt, diskutil, kill, killall or osascript.
 * A target path is never one of the protected system or personal locations (PCContainedTargetProblem).  The profile's behaviour is
 * probed once per executor before any contained run (PCContainedProbe); if the probe does not establish it, the command is refused
 * (COMMAND_CONTAINMENT_UNAVAILABLE) and never run uncontained.
 * ------------------------------------------------------------------------------------------------------------------------------ */

static NSString *PCContainedRealPath(NSString *path)
{
    /* The canonical form of an absolute path whose tail may not exist yet: realpath() of the longest existing prefix (so /tmp becomes
     * /private/tmp, as the sandbox sees it) followed by the missing components. */
    NSMutableArray *tail=[NSMutableArray array];
    NSString *head;
    char resolved[PATH_MAX];
    if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"]) return nil;
    head=[path stringByStandardizingPath];
    while ([head length]>0U) {
        if (realpath([head fileSystemRepresentation],resolved)!=NULL) {
            NSString *real=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
            NSEnumerator *e=[tail reverseObjectEnumerator]; NSString *component;
            while ((component=[e nextObject])!=nil) real=[real stringByAppendingPathComponent:component];
            return real;
        }
        if ([head isEqualToString:@"/"]) break;
        [tail addObject:[head lastPathComponent]];
        head=[head stringByDeletingLastPathComponent];
    }
    return nil;
}

static BOOL PCContainedPathIsOrIsUnder(NSString *path, NSString *root)
{
    if (path==nil || root==nil) return NO;
    if ([path isEqualToString:root]) return YES;
    return [path hasPrefix:([root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"])];
}

/* nil when the canonical absolute path may be granted as a target; otherwise why not.  Protects the system, other users, whole volumes,
 * the user's Library and top-level personal folders, and Pantheon itself.  A specific folder below them (for example
 * /Applications/Unreal Tournament or ~/Desktop/UT Restoration) can be granted. */
static NSString *PCContainedTargetProblem(NSString *real)
{
    NSString *home=PCContainedRealPath(NSHomeDirectory());
    NSArray *components=[real pathComponents];
    NSArray *subtrees, *exact, *personal;
    NSEnumerator *e; NSString *item;
    if (real==nil || [components count]<3U) return @"is too broad: a target must be a specific folder or file, not the disk or a top-level folder";
    subtrees=[NSArray arrayWithObjects:@"/System",@"/Library",@"/usr",@"/bin",@"/sbin",@"/private",@"/dev",@"/cores",@"/etc",@"/var",@"/tmp",@"/Network",nil];
    e=[subtrees objectEnumerator];
    while ((item=[e nextObject])!=nil) if (PCContainedPathIsOrIsUnder(real,item)) return [NSString stringWithFormat:@"is inside %@, which is protected system storage",item];
    if ([[components objectAtIndex:1U] isEqualToString:@"Volumes"] && [components count]<4U) return @"is a whole volume; name a folder on it instead";
    if ([[components objectAtIndex:1U] isEqualToString:@"Users"] && [components count]<4U) return @"is a whole user folder";
    if (home!=nil) {
        if (PCContainedPathIsOrIsUnder(real,[home stringByAppendingPathComponent:@"Library"])) return @"is inside your Library folder, which holds Pantheon's records and your applications' data";
        if ([[real stringByDeletingLastPathComponent] isEqualToString:[home stringByDeletingLastPathComponent]] && ![real isEqualToString:home])
            return @"is another user's folder";
        personal=[NSArray arrayWithObjects:@"Desktop",@"Documents",@"Downloads",@"Movies",@"Music",@"Pictures",@"Public",@"Sites",nil];
        e=[personal objectEnumerator];
        while ((item=[e nextObject])!=nil) if ([real isEqualToString:[home stringByAppendingPathComponent:item]]) return [NSString stringWithFormat:@"is your whole %@ folder; name the specific folder inside it",item];
    }
    exact=[NSArray arrayWithObjects:@"/Applications",@"/Developer",@"/Users",@"/Volumes",@"/opt",nil];
    e=[exact objectEnumerator];
    while ((item=[e nextObject])!=nil) if ([real isEqualToString:item]) return [NSString stringWithFormat:@"is the whole %@ folder",item];
    e=[components objectEnumerator];
    while ((item=[e nextObject])!=nil) if ([item isEqualToString:@"Pantheon Code.app"] || [item isEqualToString:@".PantheonIdentityClaims"]) return @"is part of Pantheon Code itself";
    return nil;
}

/* nil when the workspace may be wholly writable by contained commands: the same rules as a target, except that a workspace in the
 * shared temporary folders is allowed, and a workspace may not CONTAIN the home folder, ~/Library or Pantheon's own storage. */
static NSString *PCContainedWorkspaceProblem(NSString *workspace)
{
    NSString *home = PCContainedRealPath(NSHomeDirectory()), *problem;
    NSArray *temporary = [NSArray arrayWithObjects:@"/private/tmp", @"/private/var/tmp", @"/private/var/folders", nil];
    NSEnumerator *e = [temporary objectEnumerator]; NSString *root;
    /* Every workspace, whatever else applies: it may not contain the home folder (Astra round 5). */
    if (home != nil && PCContainedPathIsOrIsUnder(home, workspace)) return @"contains your home folder";
    while ((root = [e nextObject]) != nil)
        if (PCContainedPathIsOrIsUnder(workspace, root) && ![workspace isEqualToString:root] && [[workspace pathComponents] count] > [[root pathComponents] count]) return nil;
    /* A dedicated project folder directly below the disk root (/UT-Restoration) is a specific folder, not the disk (Astra round 3, N3);
     * the system and shared top-level folders are not. */
    if ([[workspace pathComponents] count] == 2U) {
        NSString *name = [workspace lastPathComponent];
        NSArray *topLevel = [NSArray arrayWithObjects:@"System", @"Library", @"usr", @"bin", @"sbin", @"private", @"dev", @"cores", @"etc", @"var",
                             @"tmp", @"Network", @"Applications", @"Users", @"Volumes", @"Developer", @"opt", @"home", @"net", @"automount", nil];
        /* Hidden root-level folders (/.vol, /.fseventsd, /.Spotlight-V100, /.Trashes, ...) belong to the system (Astra round 4). */
        if ([name hasPrefix:@"."] || [topLevel containsObject:name]) return @"is a system or shared top-level folder";
        problem = nil;   /* a dedicated project folder: not "too broad" (the home check above applies) */
    } else problem = PCContainedTargetProblem(workspace);
    return problem;
}

static NSString *PCContainedRegexLiteral(NSString *root)
{
    NSMutableString *literal=[NSMutableString stringWithString:@"#\"^"];
    NSUInteger i;
    for (i=0U;i<[root length];i++) {
        unichar c=[root characterAtIndex:i];
        if (c=='"' || (c<128U && strchr(".[]()*+?{}|^$\\",(int)c)!=NULL)) [literal appendString:@"\\"];
        [literal appendFormat:@"%C",c];
    }
    [literal appendString:@"(/|$)\""];
    return literal;
}

/* forPacket (20 Dec, owner): an acquisition packet must observe and stop its own processes.  /bin/ps is setuid root, which the sandbox
 * never starts, so a packet run alone may start /bin/ps -- and only it -- outside the sandbox (it reads the process table and writes
 * nothing), and may start /bin/kill (signals are not restricted by this profile in any case; only the program was).  Every other rule
 * is the same; the packet probe establishes this profile on the machine before a host-run packet uses it. */
static NSString *PCContainedProfileFor(NSArray *writableRoots, BOOL forPacket)
{
    NSMutableString *profile=[NSMutableString stringWithFormat:
        @"(version 1)\n"
         "(allow default)\n"
         "(deny network-outbound)\n"
         "(deny process-exec (regex #\"^/(usr/)?s?bin/(sudo|su|login|osascript|launchctl|shutdown|reboot|halt|diskutil%@|killall)$\"))\n"
         "(deny file-write*)\n"
         "(allow file-write* (regex #\"^/dev/(null|zero|random|urandom|tty|ptmx|dtracehelper|stdout|stderr|fd/[0-9]+|ttyp[0-9a-f]+|ttys[0-9]+)$\")",
         (forPacket ? @"" : @"|kill")];
    NSEnumerator *e=[writableRoots objectEnumerator]; NSString *root;
    while ((root=[e nextObject])!=nil) [profile appendFormat:@"\n    (regex %@)",PCContainedRegexLiteral(root)];
    /* Pantheon's own safeguards inside any writable location: its identity claims, the application, and the user-maintained canonical
     * test inventory that admits run_tests harnesses (PCPolicyEngine isProtectedTestInventoryRelativePath:, matched without case as it
     * is there).  A later deny overrides the earlier allow; the probe establishes that on the machine before any contained run. */
    [profile appendString:@")\n(deny file-write* (regex #\"/\\.PantheonIdentityClaims(/|$)\") (regex #\"/Pantheon Code\\.app(/|$)\")\n"
        "    (regex #\"/[Pp][Aa][Nn][Tt][Hh][Ee][Oo][Nn][Tt][Ee][Ss][Tt][Ii][Nn][Vv][Ee][Nn][Tt][Oo][Rr][Yy]\\.[Ss][Hh][Aa]256$\"))\n"];
    if (forPacket) [profile appendString:@"(allow process-exec (literal \"/bin/ps\") (with no-sandbox))\n"];
    return profile;
}

static NSString *PCContainedProfile(NSArray *writableRoots)
{
    return PCContainedProfileFor(writableRoots, NO);
}

/* The temporary directories every contained command may write (compilers, mktemp). */
static NSArray *PCContainedTemporaryRoots(void)
{
    NSMutableArray *roots=[NSMutableArray arrayWithObjects:@"/private/tmp",@"/private/var/tmp",nil];
    NSString *user=PCContainedRealPath(NSTemporaryDirectory());
    if (user!=nil && ![roots containsObject:user]) [roots addObject:user];
    return roots;
}

/* Writes profile text to a private file; nil on failure.  The caller removes it. */
static NSString *PCContainedWriteProfile(NSString *profile)
{
    NSString *path=[NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"pantheon-contained-%@.sb",[[NSProcessInfo processInfo] globallyUniqueString]]];
    NSDictionary *attributes=[NSDictionary dictionaryWithObject:[NSNumber numberWithShort:0600] forKey:NSFilePosixPermissions];
    if (![[NSFileManager defaultManager] createFileAtPath:path contents:[profile dataUsingEncoding:NSUTF8StringEncoding] attributes:attributes]) return nil;
    return path;
}

/* Runs argv with no input or output and a 20-second bound; the exit status, or -1 when it could not be run or did not finish. */
static int PCContainedQuietRun(NSArray *argv, NSString *directory)
{
    NSTask *task=[[[NSTask alloc] init] autorelease];
    NSFileHandle *null=[NSFileHandle fileHandleWithNullDevice];
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:20.0];
    [task setLaunchPath:[argv objectAtIndex:0U]];
    [task setArguments:[argv subarrayWithRange:NSMakeRange(1U,[argv count]-1U)]];
    [task setCurrentDirectoryPath:directory];
    [task setStandardInput:null]; [task setStandardOutput:null]; [task setStandardError:null];
    @try { [task launch]; } @catch (NSException *exception) { return -1; }
    while ([task isRunning] && [deadline timeIntervalSinceNow]>0.0) usleep(20000);
    if ([task isRunning]) {
        unsigned waited=0U;
        [task terminate];
        while ([task isRunning] && waited<100U) { usleep(20000); waited++; }
        if ([task isRunning]) kill([task processIdentifier],SIGKILL);
        [task waitUntilExit];
        return -1;
    }
    return [task terminationStatus];
}

/* Establishes, on this Mac, that the generated profile does what it says: a harmless command runs; a write inside an authorised location
 * succeeds; a write outside it, or into Pantheon's identity claims, is refused; and (when sudo is present and runs unsandboxed) sudo
 * cannot be started.  The probe works in a fresh folder under ~/Library/Caches, which no profile ever authorises.  nil = established;
 * otherwise the reason it was not. */
static NSString *PCContainedProbeFor(BOOL forPacket)
{
    NSFileManager *fm=[NSFileManager defaultManager];
    NSString *sandbox=@"/usr/bin/sandbox-exec", *base, *inside, *outside, *claims, *profilePath, *why=nil;
    NSArray *roots;
    if (![fm isExecutableFileAtPath:sandbox]) return @"/usr/bin/sandbox-exec is not available on this Mac";
    base=[[NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/Pantheon Code"]
        stringByAppendingPathComponent:[NSString stringWithFormat:@"containment-probe-%@",[[NSProcessInfo processInfo] globallyUniqueString]]];
    inside=[base stringByAppendingPathComponent:@"authorised"]; outside=[base stringByAppendingPathComponent:@"outside"];
    claims=[inside stringByAppendingPathComponent:@".PantheonIdentityClaims"];
    if (![fm createDirectoryAtPath:claims withIntermediateDirectories:YES attributes:nil error:NULL] ||
        ![fm createDirectoryAtPath:outside withIntermediateDirectories:YES attributes:nil error:NULL]) {
        [fm removeItemAtPath:base error:NULL];
        return @"the containment probe folder could not be created";
    }
    inside=PCContainedRealPath(inside); outside=PCContainedRealPath(outside); claims=PCContainedRealPath(claims);
    roots=[NSArray arrayWithObject:inside];
    profilePath=PCContainedWriteProfile(PCContainedProfileFor(roots,forPacket));
    if (profilePath==nil) why=@"the containment profile could not be written";
    else {
        NSString *ok=[inside stringByAppendingPathComponent:@"ok"], *denied=[outside stringByAppendingPathComponent:@"denied"], *claim=[claims stringByAppendingPathComponent:@"denied"];
        NSString *inventory=[inside stringByAppendingPathComponent:@"pantheonTestInventory.SHA256"];
        #define PCC_SH(cmd) [NSArray arrayWithObjects:sandbox,@"-f",profilePath,@"/bin/sh",@"-c",(cmd),nil]
        if (PCContainedQuietRun(PCC_SH(@":"),inside)!=0) why=@"sandbox-exec would not run a harmless command under the profile";
        else if (PCContainedQuietRun(PCC_SH(([NSString stringWithFormat:@"echo ok > '%@'",ok])),inside)!=0 || ![fm fileExistsAtPath:ok])
            why=@"the profile did not allow a write inside an authorised location";
        else if (PCContainedQuietRun(PCC_SH(([NSString stringWithFormat:@"echo no > '%@'",denied])),inside)==0 || [fm fileExistsAtPath:denied])
            why=@"the profile did not refuse a write outside the authorised locations";
        else if (PCContainedQuietRun(PCC_SH(([NSString stringWithFormat:@"echo no > '%@'",claim])),inside)==0 || [fm fileExistsAtPath:claim])
            why=@"the profile did not refuse a write into Pantheon's identity claims";
        else if (PCContainedQuietRun(PCC_SH(([NSString stringWithFormat:@"echo no > '%@'",inventory])),inside)==0 || [fm fileExistsAtPath:inventory])
            why=@"the profile did not protect the canonical test inventory";
        else if ([fm isExecutableFileAtPath:@"/usr/bin/sudo"] &&
                 PCContainedQuietRun([NSArray arrayWithObjects:@"/usr/bin/sudo",@"-V",nil],inside)==0 &&
                 PCContainedQuietRun(PCC_SH(@"/usr/bin/sudo -V"),inside)==0)
            why=@"the profile did not prevent sudo from starting";
        else if (forPacket && PCContainedQuietRun(PCC_SH(@"/bin/ps -p $$ -o pid= >/dev/null"),inside)!=0)
            why=@"a packet could not start /bin/ps inside containment to observe its own processes";
        else if (forPacket && PCContainedQuietRun(PCC_SH(@"/bin/sleep 30 & P=$!; /bin/kill -TERM $P || { kill $P; exit 1; }; wait $P; [ $? -ne 0 ]"),inside)!=0)
            why=@"a packet could not stop its own process with /bin/kill inside containment";
        #undef PCC_SH
        [fm removeItemAtPath:profilePath error:NULL];
    }
    [fm removeItemAtPath:base error:NULL];
    return why;
}

static NSString *PCContainedProbe(void)
{
    return PCContainedProbeFor(NO);
}

- (NSString *)resolvedToolchainExecutable:(NSString *)executable
{
    struct stat st;
    if (![executable isKindOfClass:[NSString class]] || [executable length]==0U) return nil;
    if ([executable hasPrefix:@"/"])
        return (stat([executable fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode) && [[NSFileManager defaultManager] isExecutableFileAtPath:executable] ? executable : nil);
    for (NSString *root in PCToolchainRoots()) {
        NSString *candidate=[root stringByAppendingPathComponent:executable];
        if (stat([candidate fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode) && [[NSFileManager defaultManager] isExecutableFileAtPath:candidate]) return candidate;
    }
    return nil;
}

/* This does not admit an executable: it only identifies a missing approved
 * source for the existing environmental refusal, without broadening PATH. */
static NSDictionary *PCToolchainUnavailable(NSString *executable, NSString *workspaceRoot)
{
    PCCommandPolicy *policy;
    NSString *name, *candidate=nil, *kind=nil, *message;
    NSDictionary *decision;
    NSMutableDictionary *facts;
    NSArray *roots=PCToolchainRoots();
    int reason=0;
    BOOL approvedSource=NO;
    struct stat st;
    if (![executable isKindOfClass:[NSString class]] || [executable length]==0U) return nil;
    name=[executable lastPathComponent];
    if ([name length]==0U || (![executable hasPrefix:@"/"] && ![name isEqual:executable])) return nil;
    policy=[[[PCCommandPolicy alloc] initWithWorkspaceRoot:workspaceRoot] autorelease];
    /* A bare name cannot pass the existing absolute-origin check. This probe
     * proves only name eligibility; it never grants execution. */
    decision=[policy decisionForExecutable:name arguments:nil currentDirectory:nil];
    if (![[decision objectForKey:@"code"] isEqual:@"COMMAND_EXECUTABLE_ORIGIN_DENIED"]) return nil;
    if ([executable hasPrefix:@"/"]) {
        NSString *parent=[executable stringByDeletingLastPathComponent];
        NSString *canonicalParent=[[[parent stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (![[executable stringByStandardizingPath] isEqual:executable] || ![roots containsObject:parent] || ![roots containsObject:canonicalParent]) return nil;
        candidate=executable;
        if (lstat([candidate fileSystemRepresentation],&st)!=0) reason=errno;
        else if (S_ISLNK(st.st_mode)) return nil;
        else if (S_ISREG(st.st_mode)) { kind=@"regular"; if (access([candidate fileSystemRepresentation],X_OK)!=0) reason=errno; }
        else kind=(S_ISDIR(st.st_mode) ? @"directory" : @"special");
    } else {
        for (NSString *root in roots) {
            NSString *path=[root stringByAppendingPathComponent:name];
            NSString *canonicalRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
            int status;
            if (![roots containsObject:canonicalRoot]) continue;
            status=lstat([path fileSystemRepresentation],&st);
            if (status==0 && S_ISLNK(st.st_mode)) return nil;
            approvedSource=YES;
            if (status==0) {
                candidate=path; reason=0;
                if (S_ISREG(st.st_mode)) { kind=@"regular"; if (access([path fileSystemRepresentation],X_OK)!=0) reason=errno; }
                else kind=(S_ISDIR(st.st_mode) ? @"directory" : @"special");
                break;
            }
            reason=errno; candidate=path;
            if (reason!=ENOENT && reason!=ENOTDIR) break;
        }
        if (!approvedSource || candidate==nil) return nil;
    }
    facts=[NSMutableDictionary dictionaryWithObject:candidate forKey:@"path"];
    if (reason!=0) [facts setObject:[NSNumber numberWithInt:reason] forKey:@"errno"];
    if (kind!=nil) [facts setObject:kind forKey:@"file_kind"];
    message=(reason!=0 ? [NSString stringWithFormat:@"The requested toolchain executable is unavailable at %@ (errno=%d: %s).",candidate,reason,strerror(reason)] :
        [NSString stringWithFormat:@"The requested toolchain executable is unavailable at %@.",candidate]);
    return PCRefusalWithExtras(PCRefusalEnvironment(@"COMMAND_POLICY",@"COMMAND_LAUNCH_FAILED",PC_DISP_SCIENTIFIC,message,facts),
        [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"launched"]);
}

- (BOOL)ensureChangeTask:(NSError **)error newlyCreatedRecords:(NSArray **)records
{
    if (records != NULL) *records = nil;
    if (_changeLedger == nil) {
        _changeLedger =
            [[PCChangeLedger alloc]
                initWithWorkspaceRoot:[_workspace rootPath]];
    }

    if ([_changeLedger currentTaskPath] == nil) {
        BOOL created = [_changeLedger
            beginTaskWithName:
                (_userRequest != nil ? _userRequest : @"Agent Edit")
                     identifier:_taskIdentifier
                          error:error];
        if (created && records != NULL)
            *records = [_changeLedger taskCreationMutationRecords];
        return created;
    }

    /* Cached task identity is not continuing mutation authority.  Re-check the
     * durable task manifest and active-edit journal before the Tool Executor
     * admits another source-affecting operation. */
    return [_changeLedger revalidateCurrentTaskAuthority:error];
}

/* G5C16 RD-14 (amend-provenance §7.3 item 3): the Session's other dispatch opens the call's scope at entry. */
/* Rev6 CE (A5, V1-NEW-01): every model call dispatched here marks its thread with this executor as the owner of the Binary Lab
 * helper processes it starts, so -cancelActiveBinaryLabProcesses (the user's Stop) reaches them.  The previous owner is restored
 * (nested dispatch) whatever the call does. */
- (NSDictionary *)pcExecuteToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments agent:(BOOL)agent
{
    const void *previous = PCBinaryLabSetProcessOwnerForCurrentThread(self);
    BOOL web=([toolName isEqualToString:@"web_search"] || [toolName isEqualToString:@"web_fetch"] ||
              [toolName isEqualToString:@"binary_lab_capture_web_evidence"]);
    NSString *token=nil, *previousHTTP=nil;
    BOOL threadBound=NO;
    NSDictionary *result=nil;
    @try {
        if (web) @synchronized(self) {
            if (_activeWebRequestToken==nil) {
                token=[[[NSProcessInfo processInfo] globallyUniqueString] copy];
                _activeWebRequestToken=[token retain];
            }
        }
        if (web && token==nil)
            result=[self hostFault:@"CAPABILITY_DISPATCH_MISSING" invariant:@"READ_TOOL_PAYLOAD_PRESENT" facts:nil message:@"Web research is already active for this executor."];
        else {
            BOOL stopped=NO;
            if (web) {
                previousHTTP=[[[[NSThread currentThread] threadDictionary] objectForKey:@"Pantheon.PCHTTPClient.RequestOwner"] retain];
                threadBound=YES;
                [PCHTTPClient setCurrentThreadRequestOwnerToken:token];
                stopped=[_binaryLabExternalEvidenceManager externalEvidenceCancellationRequested];
                if (stopped) [self cancelActiveWebResearch];
            }
            if (stopped)
                result=PCRefusalEnvironment(@"TASK_AUTHORITY",@"USER_PAUSE_REQUESTED",PC_DISP_CAPABILITY_ADMISSIBILITY,
                    @"USER_PAUSE_REQUESTED: no new web operation was started.",nil);
            else result=(agent ? [self pcOwnedExecuteAgentToolNamed:toolName arguments:arguments] :
                                 [self pcOwnedExecuteReadOnlyToolNamed:toolName arguments:arguments]);
        }
    } @finally {
        if (token!=nil) {
            @synchronized(self) {
                if ([_activeWebRequestToken isEqualToString:token]) { [_activeWebRequestToken release]; _activeWebRequestToken=nil; }
                [PCHTTPClient retireCancelledRequestForOwnerToken:token];
            }
            if (threadBound) [PCHTTPClient setCurrentThreadRequestOwnerToken:previousHTTP];
            [previousHTTP release]; [token release];
        }
        PCBinaryLabSetProcessOwnerForCurrentThread(previous);
    }
    return result;
}

- (NSDictionary *)executeReadOnlyToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments
{ return [self pcExecuteToolNamed:toolName arguments:arguments agent:NO]; }

- (NSDictionary *)executeAgentToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments
{ return [self pcExecuteToolNamed:toolName arguments:arguments agent:YES]; }

- (void)cancelActiveWebResearch
{
    @synchronized(self) {
        if (_activeWebRequestToken!=nil) [PCHTTPClient cancelRequestForOwnerToken:_activeWebRequestToken];
    }
}

- (void)resetStopAfterSettlement
{
    [_buildManager resetStopAfterSettlement];
    [_commandRunner resetStopAfterSettlement];
    PCBinaryLabClearStoppedOwner(self);
}

- (void)cancelActiveBinaryLabProcesses
{
    PCBinaryLabCancelProcessesForOwner(self);
}

- (NSDictionary *)pcOwnedExecuteReadOnlyToolNamed:(NSString *)toolName
                                 arguments:(NSDictionary *)arguments
{
    if (_binaryLabEngagedForTask && ([toolName isEqualToString:@"web_fetch"] || [toolName isEqualToString:@"web_search"]) &&
        ![self binaryLabEnsureFreshnessEstablished])
        NSLog(@"Public-web freshness could not be established; retained web evidence remains not-current.");
    PCScopeToken token = [self enterScientificCommitScope];
    NSDictionary *result = [self dispatchReadOnlyToolNamed:toolName arguments:arguments];
    NSDictionary *left = [self leaveScientificCommitScope:token];
    if ([[left objectForKey:@"scope_unbalanced"] boolValue]) return [self scopeUnbalancedResult:left capability:toolName token:token];
    return PCToolResultWithScientificCommit(result, left);
}

- (NSDictionary *)dispatchReadOnlyToolNamed:(NSString *)toolName
                                  arguments:(NSDictionary *)arguments
{
    /* G5C16 PD-4: the gateway admits only offered names in an open workspace, so both are Pantheon's own invariants
     * (host-only sites of these HOST-only codes). */
    if (_workspace == nil)
        return [self hostFault:@"WORKSPACE_NOT_OPEN" invariant:@"WORKSPACE_OPEN" facts:[NSDictionary dictionaryWithObjectsAndKeys:
            ([toolName isKindOfClass:[NSString class]] ? toolName : @""), @"capability", @"READ_ONLY_DISPATCH", @"stage", nil]
                       message:@"No workspace is open."];

    if (toolName == nil)
        return [self hostFault:@"CAPABILITY_NAME_MISSING" invariant:@"CAPABILITY_NAME_PRESENT"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:@"READ_ONLY_DISPATCH", @"stage", nil]
                       message:@"No tool name supplied."];

    if (arguments == nil)
        arguments = [NSDictionary dictionary];
    /* __pantheon_* is host-private on every executor route (C14-12). */
    if ([arguments isKindOfClass:[NSDictionary class]])
        arguments=(NSDictionary *)PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(arguments);

    NSString *error = nil;
    PCWorkspaceReadCause readCause = PCWorkspaceReadUnknown;
    NSDictionary *payload = nil;

    /* CC-7: no owner state is changed; the committed conductor turn may
     * later use this call as an optional handover. */
    if ([toolName isEqualToString:@"record_continuation_handover"]) {
        id text=[arguments objectForKey:@"text"];
        if (![text isKindOfClass:[NSString class]] || [text length]==0U || [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>4096U)
            return PCRefusalEnvironment(@"TOOL_EXECUTOR",@"CONTINUATION_HANDOVER_INVALID",PC_DISP_CAPABILITY_ADMISSIBILITY,
                @"Optional handover was not recorded: text must be nonempty and at most 4096 UTF-8 bytes. Investigation may continue.",nil);
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"record_continuation_handover",@"action",[NSDictionary dictionary],@"result",nil];
    }
    if ([toolName isEqualToString:@"environment_info"]) {
        PCEnvironmentInspector *inspector;
        @synchronized(self) {
            if (_environmentInspector == nil) _environmentInspector = [[PCEnvironmentInspector alloc] init];
            inspector = [[_environmentInspector retain] autorelease];
        }
        @synchronized(inspector) {
            id refresh = [arguments objectForKey:@"refresh"];
            if ([refresh isKindOfClass:[NSNumber class]] && [refresh boolValue]) [inspector invalidateEnvironmentInfo];
            payload = [inspector environmentInfo];
        }
    }
    else if ([toolName isEqualToString:@"discover_build_system"]) {
        payload = [PCBuildSystemDiscovery discoverAtWorkspaceRoot:[_workspace rootPath] error:&error cause:&readCause];
    }
    else if ([toolName isEqualToString:@"workspace_info"]) {
        /* G5C16 amend-contract §3.2 (RD-5, P3-G1, M3.6): PC_FAULT_EMIT_UNREGISTERED_MODEL_CODE, the first statement of the
         * branch.  Debug only: in Release PC_FAULT_INJECTED_CODE is ((const char *)0) and both literals are discarded. */
        const char *inj = PC_FAULT_INJECTED_CODE("G5C16.EMIT_UNREGISTERED_MODEL_CODE", "G5C16_FAULT_UNREGISTERED_MODEL_CODE");
        if (inj != NULL)
            return [self modelRefusal:[NSString stringWithUTF8String:inj] provenance:PC_PROV_MODEL_INPUT
                          disposition:PC_DISP_MODEL_OBLIGATION
                              message:[NSString stringWithFormat:@"Injected qualification refusal %s.", inj]];
        payload = [_workspace workspaceInfoWithError:&error cause:&readCause];
    }
    else if ([toolName isEqualToString:@"list_directory"]) {
        NSString *path = [arguments objectForKey:@"path"];
        unsigned int maxItems =
            [self unsignedArgument:[arguments objectForKey:@"max_items"]
                      defaultValue:200];

        payload = [_workspace listDirectoryAtRelativePath:path
                                                maxItems:maxItems
                                                   error:&error
                                                   cause:&readCause];
    }
    else if ([toolName isEqualToString:@"list_task_changes"]) {
        /* IR1 T-04: read-only projection of the canonical Change Ledger; no authority, no write.
         * G5C16 B-19: the binding is stated by the Session, never inferred from nil. */
        if (_changeLedger != nil)
            payload = [_changeLedger taskChangesProjectionIncludingDiffs:[[arguments objectForKey:@"include_diffs"] boolValue]];
        else if (_changeLedgerBinding == PCChangeLedgerBindingNotAdmitted)
            /* not a refusal: the task does not admit writes, so it has no edits (the no-task projection shape) */
            payload = [NSDictionary dictionaryWithObjectsAndKeys:@"WRITES_NOT_ADMITTED", @"ledger_state",
                [NSArray array], @"edits", [NSNumber numberWithUnsignedInt:0U], @"edit_count", nil];
        else
            return [self hostFault:@"CHANGE_LEDGER_BINDING_INVALID" invariant:@"CHANGE_LEDGER_BOUND_WHEN_WRITES_ADMITTED"
                             facts:[NSDictionary dictionaryWithObjectsAndKeys:@"BOUND", @"change_ledger_binding",
                                       [NSNumber numberWithBool:NO], @"change_ledger_present", nil]
                           message:@"No Change Ledger is bound to this task although it admits source writes."];
    }
    else if ([toolName isEqualToString:@"file_info"]) {
        payload =
            [_workspace fileInfoAtRelativePath:
                [arguments objectForKey:@"path"]
                                       error:&error cause:&readCause];
    }
    else if ([toolName isEqualToString:@"search_text"]) {
        NSString *query = [arguments objectForKey:@"query"];
        NSString *path = [arguments objectForKey:@"path"];
        unsigned int maxResults =
            [self unsignedArgument:[arguments objectForKey:@"max_results"]
                      defaultValue:30];
        NSAutoreleasePool *searchPool = [[NSAutoreleasePool alloc] init];
        NSDictionary *searchPayload;
        NSString *searchError;

        /*
         * search_text can inspect many megabytes across a long Agent task.
         * Give the whole tool call its own autorelease lifetime, retaining only
         * the actual result/error across the drain into the caller's pool.
         */
        searchPayload = [[_workspace searchText:query
                                   relativePath:path
                                     maxResults:maxResults
                                    skipMatches:[self unsignedArgument:[arguments objectForKey:@"skip_matches"] defaultValue:0U]
                                       fileGlob:([[arguments objectForKey:@"file_glob"] isKindOfClass:[NSString class]] ? [arguments objectForKey:@"file_glob"] : nil)
                                         corpus:([[arguments objectForKey:@"corpus"] isKindOfClass:[NSString class]] ? [arguments objectForKey:@"corpus"] : nil)
                                          error:&error cause:&readCause] retain];
        searchError = [error retain];
        [searchPool drain];

        payload = [searchPayload autorelease];
        error = [searchError autorelease];
    }
    else if ([toolName isEqualToString:@"read_file"]) {
        unsigned int maxBytes =
            [self unsignedArgument:[arguments objectForKey:@"max_bytes"]
                      defaultValue:65536];

        payload =
            [_workspace readFileAtRelativePath:
                [arguments objectForKey:@"path"]
                                   maxBytes:maxBytes
                                      error:&error
                                      cause:&readCause];
        /* 13 Dec (owner, agreed with Astra): in Development the text is numbered as read_file_range numbers it, so a line
         * number is read, never counted.  The hashes still describe the file itself. */
        if (_codingTask && [[payload objectForKey:@"content"] isKindOfClass:[NSString class]] && [payload objectForKey:@"raw_sha256"]==nil) {
            /* read_file_range streams files over 4 MB with other line rules: those are not numbered here (Sol review 42) */
            NSString *file=([[payload objectForKey:@"path"] isKindOfClass:[NSString class]] ? [[_workspace rootPath] stringByAppendingPathComponent:[payload objectForKey:@"path"]] : nil);
            NSDictionary *attributes=(file!=nil ? [[NSFileManager defaultManager] attributesOfItemAtPath:file error:NULL] : nil);
            if (attributes!=nil && [[attributes objectForKey:NSFileSize] unsignedLongLongValue]<=4ULL*1024ULL*1024ULL) payload=PCExecutorNumberedReadPayload(payload);
            else {
                NSMutableDictionary *noted=[NSMutableDictionary dictionaryWithDictionary:payload];
                [noted setObject:@"Not numbered: this file is over 4 MB.  Take line numbers from read_file_range." forKey:@"line_numbers"];
                payload=noted;
            }
        }
    }
    else if ([toolName isEqualToString:@"read_file_range"]) {
        unsigned int startLine =
            [self unsignedArgument:[arguments objectForKey:@"start_line"]
                      defaultValue:1];

        unsigned int lineCount =
            [self unsignedArgument:[arguments objectForKey:@"line_count"]
                      defaultValue:120];
        NSAutoreleasePool *rangePool = [[NSAutoreleasePool alloc] init];
        NSDictionary *rangePayload;
        NSString *rangeError;

        /* read_file_range currently materializes source lines; bound those
         * temporaries to this tool call rather than the whole Agent task. */
        rangePayload = [[_workspace readFileRangeAtRelativePath:
            [arguments objectForKey:@"path"]
                                    startLine:startLine
                                    lineCount:lineCount
                                      fromEnd:[[arguments objectForKey:@"from_end"] boolValue]
                                       corpus:([[arguments objectForKey:@"corpus"] isKindOfClass:[NSString class]] ? [arguments objectForKey:@"corpus"] : nil)
                                        error:&error cause:&readCause] retain];
        rangeError = [error retain];
        [rangePool drain];

        payload = [rangePayload autorelease];
        error = [rangeError autorelease];
    }
    else if ([toolName isEqualToString:@"find_symbol"]) {
        return [self developmentFindSymbol:arguments];
    }
    else if ([toolName isEqualToString:@"web_search"]) {
        PCWebResearchManager *manager = [[[PCWebResearchManager alloc] init] autorelease];
        return [manager searchWeb:[arguments objectForKey:@"query"]
                            count:[self unsignedArgument:[arguments objectForKey:@"count"] defaultValue:5U]];
    }
    else if ([toolName isEqualToString:@"web_fetch"]) {
        PCWebResearchManager *manager = [[[PCWebResearchManager alloc] init] autorelease];
        return [manager fetchURLString:[arguments objectForKey:@"url"]
                              maxBytes:[self unsignedArgument:[arguments objectForKey:@"max_bytes"] defaultValue:65536U]];
    }
    else {
        /* G5C16 PD-4: reached only for a name the gateway admitted (offered) that this dispatcher has no route for: a host
         * dispatch-table invariant, never a model choice */
        return [self hostFault:@"CAPABILITY_NOT_AVAILABLE_READ_ONLY" invariant:@"CAPABILITY_NOT_AVAILABLE_READ_ONLY_HOLDS"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability", @"READ_ONLY_DISPATCH", @"stage", nil]
                       message:[NSString stringWithFormat:@"Tool '%@' is not available in read-only mode.", toolName]];
    }

    if (payload == nil) {
        if (readCause==PCWorkspaceReadHostCapacity)
            return [self hostFault:@"WORKSPACE_BINARY_PLIST_READ_LIMIT" invariant:@"BINARY_PLIST_WITHIN_DECODE_LIMIT"
                             facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability", nil]
                           message:error];
        if (readCause==PCWorkspaceReadHost)
            return [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE"
                             facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability", nil]
                           message:error];
        if (readCause==PCWorkspaceReadEnvironment)
            return PCRefusalEnvironment(@"WORKSPACE", @"WORKSPACE_READ_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY, error, nil);
        if (error!=nil && ([toolName isEqualToString:@"discover_build_system"] || [toolName isEqualToString:@"workspace_info"])) return [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE" facts:[NSDictionary dictionaryWithObject:toolName forKey:@"capability"] message:error];
        /* The environment and workspace information producers always answer a dictionary, so a nil payload is a host invariant
         * (READ_TOOL_PAYLOAD_PRESENT), never the model read refusal below. */
        if ([toolName isEqualToString:@"environment_info"] || [toolName isEqualToString:@"discover_build_system"] ||
            [toolName isEqualToString:@"workspace_info"])
            return [self hostFault:@"CAPABILITY_DISPATCH_MISSING" invariant:@"READ_TOOL_PAYLOAD_PRESENT"
                             facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability", @"READ_ONLY_DISPATCH", @"stage", nil]
                           message:@"The host read capability produced no payload."];
        if (readCause==PCWorkspaceReadInput)
            return PCRefusalModel(@"WORKSPACE", @"WORKSPACE_READ_REFUSED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, error);
        if (readCause==PCWorkspaceReadEnvironment)
            return PCRefusalEnvironment(@"WORKSPACE", @"WORKSPACE_READ_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY, error, nil);
        return PCRefusalUnknown(@"WORKSPACE", @"WORKSPACE_READ_REFUSED", error);
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            payload, @"result",
            nil];
}

- (NSDictionary *)validateBuildAction:(NSString *)action
                                  arguments:(NSDictionary *)arguments
{
    NSString *discoveryError=nil; PCWorkspaceReadCause discoveryCause=PCWorkspaceReadUnknown;
    NSString *projectPath = [PCBuildSystemDiscovery preferredXcodeProjectAtWorkspaceRoot:[_workspace rootPath] error:&discoveryError cause:&discoveryCause];
    /* Discovery has not reserved build storage or started a process. An
     * observed inability to read these inputs makes this operation unavailable;
     * it does not make the investigation's retained authority uncertain. */
    if(discoveryError!=nil) return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,discoveryError,nil);

    if (projectPath == nil) {
        return [self buildEnvironmentRefusal:@"BUILD_PROJECT_NOT_FOUND" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:@"No .xcodeproj was found in the opened workspace. Use discover_build_system to inspect other local build evidence."];
    }

    NSString *target = [arguments objectForKey:@"target"];
    NSString *configuration = [arguments objectForKey:@"configuration"];



    if ([configuration length] == 0)
        configuration = @"Debug";

    NSArray *availableTargets =
        [PCBuildSystemDiscovery xcodeTargetNamesAtXcodeProjectPath:projectPath];
    if (availableTargets == nil) { NSString *message=[NSString stringWithFormat:@"The selected Xcode project metadata is unavailable: %@", [projectPath stringByAppendingPathComponent:@"project.pbxproj"]]; return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,message,nil); }
    NSMutableDictionary *validated =
        [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            projectPath, @"project_path",
            configuration, @"configuration",
            ([action length] > 0 ? action : @"build"), @"build_action",
            nil];

    if ([target length] > 0)
        [validated setObject:target forKey:@"target"];

    return validated;
}

- (NSDictionary *)executeBuildAction:(NSString *)action
                           arguments:(NSDictionary *)arguments
{
    NSDictionary *validation =
        [self validateBuildAction:action arguments:arguments];

    if (![[validation objectForKey:@"ok"] boolValue])
        return PCRefusalWithExtras(validation,[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"build_execution_started"]);

    NSString *projectPath = [validation objectForKey:@"project_path"];
    NSString *target = [validation objectForKey:@"target"];
    NSString *configuration = [validation objectForKey:@"configuration"];

    NSDictionary *result =
        [_buildManager runBuildProjectAtPath:projectPath workspaceRoot:[_workspace rootPath]
                                      target:target
                               configuration:configuration
                                      action:action testCallContext:_testExecutionCallContext];
    NSString *builtID=[result objectForKey:@"build_identifier"];
    if ([action isEqual:@"build"] && [builtID isKindOfClass:[NSString class]]) {
        PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
        NSDictionary *bound=[store authoritativeSuccessfulBuildRecordWithIdentifier:builtID error:NULL];
        if (bound!=nil) {
            @synchronized(self) { [_lastQualifiedBuildIdentifier release]; _lastQualifiedBuildIdentifier=[builtID copy]; }
        }
    }

    /* Rev6 V1 (P4-08): another build of this project is running (the user's Build, or another run): refused before anything was
     * reserved or launched, under the COMMAND_RUNNER_BUSY row (A3), exactly as run_command refuses a second command. */
    if ([[result objectForKey:@"build_admission_busy"] boolValue])
        return PCRefusalWithExtras(PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_RUNNER_BUSY", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY,
                [result objectForKey:@"launch_error"]),
            [NSDictionary dictionaryWithObjectsAndKeys:
                ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"), @"action",
                [NSNumber numberWithBool:NO], @"build_execution_started", nil]);

    if ([[result objectForKey:@"build_process_attempted"] boolValue] &&
        ![[result objectForKey:@"build_history_persisted"] boolValue]) {
        /* A failed final write can have published before reporting failure;
         * the build's effects and audit durability cannot be inferred. */
        NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:@"FINAL_BUILD_AUDIT_RECORD",@"stage",
            ([result objectForKey:@"build_identifier"] != nil ? [result objectForKey:@"build_identifier"] : @""),@"build_identifier",nil];
        NSDictionary *refusal=PCRefusalHostWithMutation(@"BUILD",@"BUILD_HOST_OPERATION_FAILED",@"BUILD_HISTORY_DURABLE",
            facts,PC_MUT_UNKNOWN,nil,@"The build's final durable audit record could not be confirmed.");
        return PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:
            ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"),@"action",
            ([result objectForKey:@"launched"] != nil ? [result objectForKey:@"launched"] : [NSNull null]),@"build_execution_started",result,@"result",nil]);
    }

    if ([[result objectForKey:@"cancelled"] boolValue]) {
        /* the user stopped the build (TASK_AUTHORITY; census ENVIRONMENT, 6) */
        return PCRefusalWithExtras(
            PCExecutorRefusalAfterAuditRecord(@"TASK_AUTHORITY", @"USER_PAUSE_REQUESTED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                @"Build cancelled by user.", [result objectForKey:@"build_identifier"],
                [[result objectForKey:@"build_history_persisted"] boolValue]),
            [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"cancelled",
                ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"), @"action",
                ([result objectForKey:@"launched"]!=nil ? [result objectForKey:@"launched"] : [NSNull null]), @"build_execution_started", result, @"result", nil]);
    }

    if ([[result objectForKey:@"build_process_attempted"] boolValue] &&
        [[result objectForKey:@"launched"] isKindOfClass:[NSNumber class]] &&
        ![[result objectForKey:@"launched"] boolValue]) {
        id identifier=[result objectForKey:@"build_identifier"];
        NSArray *records=([identifier isKindOfClass:[NSString class]] && [identifier length]>0 ? [NSArray arrayWithObject:identifier] : nil);
        NSMutableDictionary *facts=[NSMutableDictionary dictionary];
        NSArray *factKeys=[NSArray arrayWithObjects:@"build_identifier",@"build_process_attempted",@"launched",
            @"build_history_persisted",@"status",@"process_exit_succeeded",@"exec_failure_stage",@"exec_errno",nil];
        for (NSString *key in factKeys) {
            id value=[result objectForKey:key];
            if ([value isKindOfClass:[NSNumber class]] ||
                ([value isKindOfClass:[NSString class]] && [value length]<=256U))
                [facts setObject:value forKey:key];
        }
        NSDictionary *refusal=PCRefusalHostWithMutation(@"BUILD",@"BUILD_HOST_OPERATION_FAILED",@"BUILD_HISTORY_AND_LOG_STORAGE_AVAILABLE",facts,
            (records!=nil ? PC_MUT_DECLARED : PC_MUT_UNKNOWN),records,
            ([result objectForKey:@"launch_error"] ?: @"The build process could not be launched."));
        return PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:
            ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"),@"action",
            [NSNumber numberWithBool:NO],@"build_execution_started",result,@"result",nil]);
    }

    if (![[result objectForKey:@"tool_succeeded"] boolValue] && ![[result objectForKey:@"build_process_attempted"] boolValue]) {
        NSString *truth=[result objectForKey:@"build_truth_state"];
        NSString *message=[result objectForKey:@"launch_error"];
        NSDictionary *refusal;
        if ([truth isEqual:@"BUILD_PROJECT_NOT_FOUND"])
            refusal=[self buildEnvironmentRefusal:@"BUILD_PROJECT_NOT_FOUND" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:message];
        else if ([truth isEqual:@"BUILD_PROJECT_NOT_OWNED"] || [truth isEqual:@"BUILD_ROOT_NOT_OWNED"])
            refusal=[self buildEnvironmentRefusal:@"BUILD_OUTPUT_NOT_CONTAINED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:message];
        else
            refusal=PCRefusalHostWithMutation(@"BUILD",@"BUILD_HOST_OPERATION_FAILED",@"BUILD_HISTORY_AND_LOG_STORAGE_AVAILABLE",nil,PC_MUT_UNKNOWN,nil,(message!=nil ? message : @"Build storage could not be established."));
        return PCRefusalWithExtras(refusal,[NSDictionary dictionaryWithObjectsAndKeys:
            ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"),@"action",
            [NSNumber numberWithBool:NO],@"build_execution_started",result,@"result",nil]);
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"ok",
        ([action isEqualToString:@"clean"] ? @"clean_project" : @"build_project"), @"action",
        ([result objectForKey:@"launched"]!=nil ? [result objectForKey:@"launched"] : [NSNull null]), @"build_execution_started",
        result, @"result",
        nil];
}

- (NSDictionary *)executeTestAction:(NSDictionary *)arguments
{
    NSString *admittedRoot=nil, *admittedArtefact=nil;
    NSDictionary *admission=nil;
    /* D18-02: the run_tests contract accepts only "configuration". */
    {
        NSEnumerator *keys = [arguments keyEnumerator];
        id key;
        while ((key = [keys nextObject]) != nil) {
            if (![key isEqual:@"configuration"] && ![key isEqual:@"direction_id"])
                return [self buildModelRefusal:@"BUILD_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                      message:[NSString stringWithFormat:@"run_tests accepts only the optional 'configuration' argument; '%@' is not part of its contract.", key]];
        }
    }

    NSString *discoveryError=nil; PCWorkspaceReadCause discoveryCause=PCWorkspaceReadUnknown;
    NSDictionary *invocation = [PCBuildSystemDiscovery preferredTestInvocationAtWorkspaceRoot:[_workspace rootPath] error:&discoveryError cause:&discoveryCause];
    if(discoveryError!=nil) return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,discoveryError,nil);

    if (![invocation isKindOfClass:[NSDictionary class]]) {
        /*
         * Pantheon Code ships one canonical self-qualification harness.
         * If ordinary conservative discovery misses it, allow run_tests to
         * recognize only this exact workspace-contained path.  Execution goes
         * through runProjectTestExecutable:, which does not apply the Agent
         * command allowlist; it is admitted instead by the canonical test
         * inventory below (D18-02): only listed, hash-matching harnesses run.
         */
        NSDictionary *fallbackReport = [PCBuildSystemDiscovery discoverAtWorkspaceRoot:[_workspace rootPath] error:&discoveryError cause:&discoveryCause];
        if(fallbackReport==nil) {
            if(discoveryError!=nil) return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,discoveryError,nil);
            return [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE" facts:[NSDictionary dictionaryWithObject:@"run_tests" forKey:@"capability"] message:@"Build-system discovery returned no report or failure diagnostic."];
        }
        NSString *root = [fallbackReport objectForKey:@"workspace_root"];
        NSString *relativeScript = @"Tests/qualify-m9-binary-lab-leopard.sh";
        NSString *scriptPath =
            [PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:root
                                                       relativePath:relativeScript];

        if ([root length] > 0U && [scriptPath length] > 0U) {
            invocation = [NSDictionary dictionaryWithObjectsAndKeys:
                @"shell_script", @"mechanism",
                @"/bin/sh", @"executable",
                [NSArray arrayWithObject:scriptPath], @"arguments",
                root, @"working_directory",
                relativeScript, @"script",
                @"Exact fallback for Pantheon Code's bundled Leopard qualification harness; generic shell execution remains disallowed.", @"evidence",
                nil];
        } else {
            return [self buildEnvironmentRefusal:@"TEST_MECHANISM_NOT_IDENTIFIED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:@"Pantheon Code could not conservatively identify a project-native test mechanism. No test command was guessed or invented. Use discover_build_system to inspect the available project evidence."];
        }
    }

    NSString *mechanism = [invocation objectForKey:@"mechanism"];

    /* Identify and bind the discovered harness before anything executes. */
    {
        NSString *root = [[[[_workspace rootPath] stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath];
        NSString *artefact = nil, *problem;
        if ([mechanism isEqualToString:@"shell_script"])
            artefact = [invocation objectForKey:@"script"];
        else if ([mechanism isEqualToString:@"make_target"])
            artefact = [invocation objectForKey:@"makefile"];
        else if ([mechanism isEqualToString:@"xcode_target"]) {
            NSString *project = [[[[invocation objectForKey:@"project_path"] stringByStandardizingPath]
                stringByResolvingSymlinksInPath] stringByStandardizingPath];
            if ([project hasPrefix:[root stringByAppendingString:@"/"]])
                artefact = [[project substringFromIndex:[root length] + 1U]
                    stringByAppendingPathComponent:@"project.pbxproj"];
        }
        if ([artefact hasPrefix:@"./"]) artefact = [artefact substringFromIndex:2U];
        problem = PCTestArtefactAdmissionProblem(root, artefact, _codingTask, nil, &admission);
        admittedRoot=root; admittedArtefact=artefact;
        if (problem != nil)
            return [self buildEnvironmentRefusal:@"TEST_ARTEFACT_NOT_ADMITTED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:problem];
    }

    if ([mechanism isEqualToString:@"xcode_target"]) {
        NSMutableDictionary *testContext;
        NSString *admissionProblem;
        NSString *projectPath = [invocation objectForKey:@"project_path"];
        NSString *target = [invocation objectForKey:@"target"];
        NSString *configuration = [arguments objectForKey:@"configuration"];
        if ([configuration length] == 0)
            configuration = [invocation objectForKey:@"configuration"];
        if ([configuration length] == 0)
            configuration = @"Debug";

        NSDictionary *workspaceBefore = PCTestWorkspaceSnapshot([_workspace rootPath]);
        testContext=(_testExecutionCallContext!=nil ? [NSMutableDictionary dictionaryWithDictionary:_testExecutionCallContext] : nil);
        if (testContext!=nil) [testContext setObject:(target!=nil ? target : @"") forKey:@"test_requested_target"];
        admissionProblem=PCTestArtefactAdmissionProblem(admittedRoot,admittedArtefact,_codingTask,admission,NULL);
        if (admissionProblem!=nil) return [self buildEnvironmentRefusal:@"TEST_ARTEFACT_NOT_ADMITTED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:admissionProblem];
        NSDictionary *buildResult =
            [_buildManager runBuildProjectAtPath:projectPath workspaceRoot:[_workspace rootPath]
                                          target:target
                                   configuration:configuration
                                          action:@"build" testCallContext:testContext];
        NSDictionary *workspaceAfter = PCTestWorkspaceSnapshot([_workspace rootPath]);

        if ([[buildResult objectForKey:@"build_admission_busy"] boolValue])   /* Rev6 V1 (P4-08): as executeBuildAction */
            return PCRefusalWithExtras(PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_RUNNER_BUSY", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY,
                    [buildResult objectForKey:@"launch_error"]),
                [NSDictionary dictionaryWithObjectsAndKeys:@"run_tests", @"action", [NSNumber numberWithBool:NO], @"launched", nil]);

        BOOL cancelled = [[buildResult objectForKey:@"cancelled"] boolValue];
        BOOL toolSucceeded = [[buildResult objectForKey:@"tool_succeeded"] boolValue];
        /* Building a test-like target does not by itself establish that a test ran. */
        BOOL targetBuildSucceeded = (!cancelled && toolSucceeded && [[buildResult objectForKey:@"build_succeeded"] boolValue]);
        BOOL testsSucceeded = NO;
        NSMutableDictionary *payload =
            [NSMutableDictionary dictionaryWithDictionary:buildResult];
        [payload setObject:mechanism forKey:@"test_mechanism"];
        [payload setObject:(target != nil ? target : @"") forKey:@"test_target"];
        [payload setObject:[NSNumber numberWithBool:testsSucceeded]
                    forKey:@"tests_succeeded"];
        PCTestWorkspaceReportChanges(payload, workspaceBefore, workspaceAfter);
        (void)PCTestApplyAuthority(payload, testsSucceeded, buildResult);
        [payload setObject:[NSNumber numberWithBool:targetBuildSucceeded] forKey:@"test_target_build_succeeded"];
        [payload setObject:@"NOT_ESTABLISHED" forKey:@"test_execution_status"];
        [payload setObject:@"TEST_OUTCOME_NOT_ESTABLISHED" forKey:@"test_authority_state"];
        [payload setObject:@"NOT_ESTABLISHED" forKey:@"test_effective_status"];
        [payload setObject:@"A completed target build does not by itself establish that a test ran or passed." forKey:@"tests_succeeded_meaning"];
        if ([invocation objectForKey:@"evidence"] != nil)
            [payload setObject:[invocation objectForKey:@"evidence"] forKey:@"discovery_evidence"];

        /* RC585 Rev5 (Haiku K3 / B1-001, F2-004, B6-003; REV5-PROC-02): ok is a clean pass (the suite passed, the process tree finished
         * and the evidence was captured whole), never "the test command launched".  `launched` keeps that fact. */
        BOOL cleanPass = (testsSucceeded && PCTestProcessTreeIsClean(buildResult) && PCTestCaptureIsComplete(buildResult));
        NSMutableDictionary *returnValue = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:(!cancelled && cleanPass)], @"ok",
            [NSNumber numberWithBool:toolSucceeded], @"launched",
            @"run_tests", @"action",
            payload, @"result", nil];
        if ([[buildResult objectForKey:@"build_process_attempted"] boolValue] &&
            ![[buildResult objectForKey:@"build_history_persisted"] boolValue])
            return PCExecutorUnsettledTestResult(payload,@"TEST_TARGET_OUTCOME_AND_AUDIT_ESTABLISHED",
                @"The test-target build's final audit could not be confirmed.",
                [buildResult objectForKey:@"build_identifier"],[buildResult objectForKey:@"build_history_persisted"],[buildResult objectForKey:@"launched"]);
        if (cancelled) {
            /* G5C16 PD-11 (INV-2: a user action is not a host fact): the user stopped the tests -- TASK_AUTHORITY,
             * USER_PAUSE_REQUESTED (ENVIRONMENT, 6), declared exactly as the build path's cancellation; the registry row's
             * refusing set "*" covers run_tests.  The run's payload and source-epoch flags are kept as extras. */
            returnValue = [NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(
                PCExecutorRefusalAfterAuditRecord(@"TASK_AUTHORITY", @"USER_PAUSE_REQUESTED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                    @"Test execution cancelled by user.", [buildResult objectForKey:@"build_identifier"],
                    [[buildResult objectForKey:@"build_history_persisted"] boolValue]),
                [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"cancelled",
                    @"run_tests", @"action", payload, @"result", nil])];
        }
        else if (!toolSucceeded) {
            NSString *message = [buildResult objectForKey:@"launch_error"];
            id launched=[buildResult objectForKey:@"launched"], attempted=[buildResult objectForKey:@"build_process_attempted"];
            id persisted=[buildResult objectForKey:@"build_history_persisted"], identifier=[buildResult objectForKey:@"build_identifier"];
            NSDictionary *refusal;
            if ([attempted isKindOfClass:[NSNumber class]] && [attempted boolValue] &&
                [launched isKindOfClass:[NSNumber class]] && ![launched boolValue] &&
                [persisted isKindOfClass:[NSNumber class]] && [persisted boolValue] &&
                [identifier isKindOfClass:[NSString class]] && [identifier length]>0U) {
                refusal=PCExecutorRefusalAfterAuditRecord(@"COMMAND_POLICY",@"COMMAND_LAUNCH_FAILED",PC_DISP_SCIENTIFIC,
                    (message!=nil ? message : @"The Xcode test-target process could not be launched."),identifier,YES);
            } else {
                refusal=PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",@"TEST_TARGET_LAUNCH_AND_AUDIT_KNOWN",
                    [NSDictionary dictionaryWithObject:@"XCODE_TEST_TARGET" forKey:@"stage"],PC_MUT_UNKNOWN,nil,
                    (message!=nil ? message : @"The test-target launch or its retained audit could not be established."));
            }
            returnValue=[NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(refusal,
                [NSDictionary dictionaryWithObjectsAndKeys:@"run_tests",@"action",[NSNumber numberWithBool:NO],@"launched",payload,@"result",nil])];
        }
        if (!cancelled && toolSucceeded) {
            int signalNumber=0;
            BOOL observed=PCExecutorTestBool([buildResult objectForKey:@"launched"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"wait_status_lost"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"process_group_residual"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"process_tree_terminated"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"pipes_abandoned_after_leader_exit"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"stdout_log_complete"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"stderr_log_complete"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"combined_log_complete"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"build_history_persisted"],YES) &&
                PCExecutorTestBool([buildResult objectForKey:@"timed_out"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"output_limit_exceeded"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"termination_failed"],NO) &&
                PCExecutorTestBool([buildResult objectForKey:@"resource_limit_setup_failed"],NO) &&
                PCExecutorTestSignal([buildResult objectForKey:@"signal"],&signalNumber) &&
                (signalNumber==0 || ([[buildResult objectForKey:@"status"] isKindOfClass:[NSNumber class]] &&
                    [[buildResult objectForKey:@"status"] isEqual:[NSNumber numberWithInt:128+signalNumber]] &&
                    [[buildResult objectForKey:@"build_truth_state"] isEqual:@"FAILED"]));
            if (!observed) return PCExecutorUnsettledTestResult(payload,@"TEST_TARGET_OUTCOME_AND_AUDIT_ESTABLISHED",
                @"The test-target build's process settlement, complete capture, or durable history could not be established.",
                [buildResult objectForKey:@"build_identifier"],[buildResult objectForKey:@"build_history_persisted"],[buildResult objectForKey:@"launched"]);
        }
        PCTestApplySourceEpochFlags(returnValue, payload);
        return returnValue;
    }

    if ([mechanism isEqualToString:@"shell_script"] ||
        [mechanism isEqualToString:@"make_target"]) {
        NSString *admissionProblem;
        NSString *executable = [invocation objectForKey:@"executable"];
        if ([mechanism isEqualToString:@"make_target"] &&
            ![[NSFileManager defaultManager] isExecutableFileAtPath:executable] &&
            [[NSFileManager defaultManager] isExecutableFileAtPath:@"/Developer/usr/bin/make"])
            executable = @"/Developer/usr/bin/make";

        if (![[NSFileManager defaultManager] isExecutableFileAtPath:executable])
            return [self buildEnvironmentRefusal:@"TEST_EXECUTABLE_UNAVAILABLE" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:@"The conservatively discovered project test executable is not available on this Leopard system."];

        NSDictionary *workspaceBefore = PCTestWorkspaceSnapshot([_workspace rootPath]);
        admissionProblem=PCTestArtefactAdmissionProblem(admittedRoot,admittedArtefact,_codingTask,admission,NULL);
        if (admissionProblem!=nil) return [self buildEnvironmentRefusal:@"TEST_ARTEFACT_NOT_ADMITTED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:admissionProblem];
        NSDictionary *commandResult =
            [_commandRunner runProjectTestExecutable:executable
                                           arguments:[invocation objectForKey:@"arguments"]
                                    currentDirectory:[invocation objectForKey:@"working_directory"]
                                         callContext:_testExecutionCallContext];
        NSDictionary *workspaceAfter = PCTestWorkspaceSnapshot([_workspace rootPath]);
        NSDictionary *attemptRecord=([[commandResult objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [commandResult objectForKey:@"result"] : nil);
        NSString *attemptID=[attemptRecord objectForKey:@"command_identifier"];
        if ([_testAttributionCallID length]>0U && [[commandResult objectForKey:@"launched"] isKindOfClass:[NSNumber class]] && [[commandResult objectForKey:@"launched"] boolValue] && [attemptID isKindOfClass:[NSString class]] && [attemptID hasPrefix:@"COMMAND-"]) {
            [_testOwnerAttempt release];
            _testOwnerAttempt=[[NSDictionary alloc] initWithObjectsAndKeys:_testAttributionCallID,@"call_id",attemptID,@"command_id",nil];
        }

        BOOL cancelled = [[commandResult objectForKey:@"cancelled"] boolValue];
        /* Rev5: the runner's `ok` is now its clean outcome; "the command ran" is `launched` */
        BOOL commandOK = [[commandResult objectForKey:@"launched"] boolValue];
        int status = [[commandResult objectForKey:@"status"] intValue];
        /* CANCELLATION_TRUTH: success is the command record's own
         * observed PASSED state, never status == 0 alone (a cancelled run, a
         * lost wait status or a launch failure is not a passing test run). */
        NSDictionary *commandRecord = [commandResult objectForKey:@"result"];
        NSString *commandState = [commandRecord objectForKey:@"state"];
        BOOL testsSucceeded = (!cancelled && commandOK && status == 0 &&
            [commandState isEqual:@"PASSED"]);

        NSMutableDictionary *payload = [NSMutableDictionary dictionary];
        [payload setObject:mechanism forKey:@"test_mechanism"];
        [payload setObject:[NSNumber numberWithBool:testsSucceeded] forKey:@"tests_succeeded"];
        PCTestWorkspaceReportChanges(payload, workspaceBefore, workspaceAfter);
        [payload setObject:[NSNumber numberWithInt:status] forKey:@"status"];
        [payload setObject:commandResult forKey:@"command_result"];
        (void)PCTestApplyAuthority(payload, testsSucceeded, commandRecord);
        if ([invocation objectForKey:@"evidence"] != nil)
            [payload setObject:[invocation objectForKey:@"evidence"] forKey:@"discovery_evidence"];
        if ([invocation objectForKey:@"script"] != nil)
            [payload setObject:[invocation objectForKey:@"script"] forKey:@"test_script"];
        if ([invocation objectForKey:@"makefile"] != nil)
            [payload setObject:[invocation objectForKey:@"makefile"] forKey:@"makefile"];
        if ([invocation objectForKey:@"target"] != nil)
            [payload setObject:[invocation objectForKey:@"target"] forKey:@"test_target"];

        /* RC585 Rev5 (Haiku K3 / B1-001, F2-004, B6-003; REV5-PROC-02): ok is a clean pass, never "the test command launched" */
        BOOL cleanPass = (testsSucceeded && PCTestProcessTreeIsClean(commandRecord) && PCTestCaptureIsComplete(commandRecord));
        NSMutableDictionary *returnValue = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:(!cancelled && cleanPass)], @"ok",
            [NSNumber numberWithBool:commandOK], @"launched",
            @"run_tests", @"action",
            payload, @"result", nil];
        if (PCRefusalProvenanceOf(commandResult)==PC_PROV_HOST && PCRefusalDeclarationIsComplete(commandResult,NULL)) {
            NSMutableDictionary *host=[NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(commandResult,[NSDictionary dictionaryWithObjectsAndKeys:@"run_tests",@"action",
                [NSNumber numberWithBool:commandOK],@"launched",payload,@"result",nil])];
            PCTestApplySourceEpochFlags(host,payload);
            return host;
        }
        if (cancelled) {
            /* G5C16 PD-11 (INV-2: a user action is not a host fact): the user stopped the tests -- TASK_AUTHORITY,
             * USER_PAUSE_REQUESTED (ENVIRONMENT, 6), declared exactly as the build path's cancellation; the registry row's
             * refusing set "*" covers run_tests.  The run's payload and source-epoch flags are kept as extras. */
            returnValue = [NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(
                PCExecutorRefusalAfterAuditRecord(@"TASK_AUTHORITY", @"USER_PAUSE_REQUESTED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                    @"Test execution cancelled by user.", [commandRecord objectForKey:@"command_identifier"],
                    [[commandResult objectForKey:@"command_history_persisted"] boolValue]),
                [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"cancelled",
                    @"run_tests", @"action", payload, @"result", nil])];
        }
        else if (!commandOK) {
            if (PCRefusalDeclarationIsComplete(commandResult,NULL) &&
                (PCRefusalMutationOf(commandResult)==PC_MUT_NONE || PCExecutorTestBool([commandResult objectForKey:@"command_history_persisted"],YES)))
                returnValue=[NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(commandResult,
                    [NSDictionary dictionaryWithObjectsAndKeys:@"run_tests",@"action",[NSNumber numberWithBool:NO],@"launched",payload,@"result",nil])];
            else {
                NSString *message=[commandResult objectForKey:@"error"];
                NSDictionary *refusal=PCRefusalHostWithMutation(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",@"TEST_COMMAND_LAUNCH_AND_AUDIT_KNOWN",
                    [NSDictionary dictionaryWithObject:@"PROJECT_TEST_COMMAND" forKey:@"stage"],PC_MUT_UNKNOWN,nil,
                    (message!=nil ? message : @"The test command launch or its retained audit could not be established."));
                returnValue=[NSMutableDictionary dictionaryWithDictionary:PCRefusalWithExtras(refusal,
                    [NSDictionary dictionaryWithObjectsAndKeys:@"run_tests",@"action",[NSNumber numberWithBool:NO],@"launched",payload,@"result",nil])];
            }
        }
        if (!cancelled && commandOK) {
            id effective=[commandRecord objectForKey:@"execution_effective_status"];
            BOOL observed=([effective isEqual:@"COMPLETED_CLEAN"] || [effective isEqual:@"COMPLETED_NONZERO"] || [effective isEqual:@"LEADER_SIGNALLED"]) &&
                PCExecutorTestBool([commandRecord objectForKey:@"process_tree_complete"],YES) &&
                PCExecutorTestBool([commandRecord objectForKey:@"stdout_log_complete"],YES) &&
                PCExecutorTestBool([commandRecord objectForKey:@"stderr_log_complete"],YES) &&
                PCExecutorTestBool([commandRecord objectForKey:@"combined_log_complete"],YES) &&
                PCExecutorTestBool([commandResult objectForKey:@"command_history_persisted"],YES);
            if (!observed) return PCExecutorUnsettledTestResult(payload,@"TEST_COMMAND_OUTCOME_AND_AUDIT_ESTABLISHED",
                @"The test command's process settlement, complete capture, or durable history could not be established.",
                [commandRecord objectForKey:@"command_identifier"],[commandResult objectForKey:@"command_history_persisted"],[commandResult objectForKey:@"launched"]);
        }
        PCTestApplySourceEpochFlags(returnValue, payload);
        return returnValue;
    }

    return [self buildEnvironmentRefusal:@"TEST_MECHANISM_UNSUPPORTED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY message:@"The discovered project test mechanism is not supported by this build."];
}

/* Contract 01 J11: every Binary Lab kernel call runs inside the owners'
 * scientific-commit scope, and its result carries the owner-declared
 * scientific_commit fact.  A Contract 02 transaction envelope already carries
 * the engine's own declaration and is never overwritten. */
static NSDictionary *PCToolResultWithScientificCommit(NSDictionary *result, NSDictionary *commit)
{
    NSMutableDictionary *declared;
    if (![result isKindOfClass:[NSDictionary class]] || ![commit isKindOfClass:[NSDictionary class]]) return result;
    if ([[commit objectForKey:@"authority_read_failure"] isKindOfClass:[NSString class]]) {
        /* IR1 D-04: retained epistemic authority was present but unreadable during this call.  Whatever the capability
         * computed is not authority; the call becomes the existing HOST_INTERNAL refusal (host incident, PAUSED HOST_DEFECT,
         * Resume re-tests).  Records it had already committed stay declared so recovery can adopt them exactly.
         * G5C16 (amend-provenance §5.2 item 2): emitter first, latch second -- a result that is already provenance HOST keeps
         * its code; the latch text is added to its host_facts.authority_read_failure. */
        NSArray *committedRecords = ([[commit objectForKey:@"record_ids"] isKindOfClass:[NSArray class]]
            ? [commit objectForKey:@"record_ids"] : [NSArray array]);
        if ([[result objectForKey:@"provenance"] isEqual:@"HOST"]) {
            NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:
                ([[result objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"host_facts"] : [NSDictionary dictionary])];
            [facts setObject:[commit objectForKey:@"authority_read_failure"] forKey:@"authority_read_failure"];
            declared = [NSMutableDictionary dictionaryWithDictionary:result];
            [declared setObject:facts forKey:@"host_facts"];
            [declared setObject:commit forKey:@"scientific_commit"];
            return declared;
        }
        declared = [NSMutableDictionary dictionaryWithDictionary:
            PCRefusalHostWithMutation(@"TOOL_EXECUTOR", @"BINARY_LAB_HOST_OPERATION_FAILED", @"EPISTEMIC_AUTHORITY_READABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:[commit objectForKey:@"authority_read_failure"], @"authority_read_failure", nil],
                ([committedRecords count] > 0U ? PC_MUT_DECLARED : PC_MUT_NONE), committedRecords,
                [NSString stringWithFormat:@"retained epistemic authority could not be read; the call was not admitted as authority. %@",
                    [commit objectForKey:@"authority_read_failure"]])];
        [declared setObject:commit forKey:@"scientific_commit"];
        return declared;
    }
    if ([result objectForKey:@"scientific_commit"] != nil) {
        /* G5C16 RD-14 (amend-provenance §7.3 item 4): the owner's own declaration stands; the call's journal is attached to it
         * (S3(d) reads scientific_commit.mutation_journal) */
        NSDictionary *own = [result objectForKey:@"scientific_commit"];
        NSMutableDictionary *merged;
        if (![own isKindOfClass:[NSDictionary class]]) return result;
        merged = [NSMutableDictionary dictionaryWithDictionary:own];
        if ([own objectForKey:@"mutation_journal"]==nil && [[commit objectForKey:@"mutation_journal"] isKindOfClass:[NSDictionary class]])
            [merged setObject:[commit objectForKey:@"mutation_journal"] forKey:@"mutation_journal"];
        if ([commit objectForKey:@"owner_receipt_failed"]!=nil)
            [merged setObject:[commit objectForKey:@"owner_receipt_failed"] forKey:@"owner_receipt_failed"];
        declared = [NSMutableDictionary dictionaryWithDictionary:result];
        [declared setObject:merged forKey:@"scientific_commit"];
        return declared;
    }
    declared = [NSMutableDictionary dictionaryWithDictionary:result];
    [declared setObject:commit forKey:@"scientific_commit"];
    return declared;
}

/* Returns `object` with every string equal to the candidate's relative or absolute path replaced by `replacement`. */

/* The one reference-resolution step of a model call (PCReferenceResolver is the canonical owner of sentinel meaning).  It runs
 * when the arguments carry a sentinel.  Returns the resolved arguments, or nil with *refusal set to the resolver's structured refusal. */
- (NSDictionary *)argumentsByResolvingReferences:(NSDictionary *)arguments forToolName:(NSString *)toolName refusal:(NSDictionary **)refusal
{
    NSDictionary *resolution, *resolvedArguments;
    if (refusal != NULL) *refusal = nil;
    resolution = [_binaryLabReferenceResolver resolveArguments:arguments forToolName:toolName];
    if (![[resolution objectForKey:@"ok"] boolValue]) {
        if (refusal != NULL) *refusal = resolution;
        return nil;
    }
    resolvedArguments = [resolution objectForKey:@"arguments"];
    return ([resolvedArguments isKindOfClass:[NSDictionary class]] ? resolvedArguments : arguments);
}

- (NSDictionary *)pcOwnedExecuteAgentToolNamed:(NSString *)toolName
                              arguments:(NSDictionary *)arguments
{
    NSDictionary *result = nil, *left;
    PCScopeToken token;
    BOOL binaryLab = (_binaryLabManager != nil && PCToolCapabilityIsBinaryLab(toolName));
    /* C14-02: a durable Binary Lab mutation runs only as its journaled Contract 02 transaction.  The executor is the
     * transaction client and dispatcher; the semantics are Binary Lab's (PCBinaryLabMutationSemantics).
     * G5C16 RD-14 (amend-provenance §7.3 item 3): on this branch no scope is opened: the C02 engine's journal writes are
     * declared by its envelope, and the owner step opens its own scope (runOwnerMutationNamed:). */
    if (binaryLab && [_binaryLabInvestigationIntentLayer isOwnerJournaledMutation:toolName]) {
        NSDictionary *referenceRefusal = nil;
        if ([arguments isKindOfClass:[NSDictionary class]])
            arguments=(NSDictionary *)PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(arguments);
        /* G5C15 R9 (audit R-5): the transaction engine builds the C02 identity key from these arguments and journals them,
         * so every sentinel (@current, @gap) is resolved HERE, before the engine sees the call.  A
         * sentinel is a pointer to "whatever is current", not an identity: journaled literally it made two different acts
         * (framework_id=@current under two frameworks) one transaction identity, and a recovery re-run re-resolved the
         * journaled arguments against a later state.  This is the one resolution of an owner-journaled call: the owner
         * commit step receives the journaled, resolved arguments and does not resolve again (dispatchAgentToolNamed:). */
        arguments = [self argumentsByResolvingReferences:arguments forToolName:toolName refusal:&referenceRefusal];
        if (referenceRefusal != nil) return referenceRefusal;
        return [_binaryLabInvestigationIntentLayer executeOwnerMutation:toolName arguments:arguments];
    }
    /* G5C16 RD-14 (amend-provenance §7.3 item 3): the outermost scope of this model call opens BEFORE the Binary Lab test, so
     * change ledger, file transaction, debugger, runtime and build capabilities are journalled too. */
    token = [self enterScientificCommitScope];
    @try {
    [_binaryLabManager recordOwnerMutationResult:nil callContext:[_directCurrencyAdapter currentCallContext]];
    if (binaryLab) {
        unsigned long long callTimeout = 0ULL, callOutput = 0ULL;
        NSString *limitRefusal = nil;
        if (PCToolDeclaresCallLimits(toolName))   /* G5C14b R-G1: validated before any effect; refused fail closed, never coerced */
            limitRefusal = PCToolCallLimitArguments(arguments,
                ([toolName isEqualToString:@"binary_lab_capture_runtime_observation"] ? &callTimeout : NULL),
                &callOutput);
        if (limitRefusal != nil) {
            result = [self modelRefusal:PCToolCallLimitRefusalCode(toolName) provenance:PC_PROV_MODEL_INPUT
                            disposition:PC_DISP_MODEL_OBLIGATION message:limitRefusal];
        } else {   /* G5C14b R-G1: the call's validated timeout_s / max_output_bytes reach the helper owners for this call only. */
            [_binaryLabExternalEvidenceManager setCallTimeoutSeconds:callTimeout maxOutputBytes:callOutput];
            [_binaryLabObservationManager setCallTimeoutSeconds:callTimeout maxOutputBytes:callOutput];
            [_binaryLabAutonomyManager setCallTimeoutSeconds:callTimeout maxOutputBytes:callOutput];
            result = [self dispatchAgentToolNamed:toolName arguments:arguments];
            /* every helper-backed call sets its own override first, so a call that raised never leaks past this reset */
            [_binaryLabExternalEvidenceManager setCallTimeoutSeconds:0ULL maxOutputBytes:0ULL];
            [_binaryLabObservationManager setCallTimeoutSeconds:0ULL maxOutputBytes:0ULL];
            [_binaryLabAutonomyManager setCallTimeoutSeconds:0ULL maxOutputBytes:0ULL];
        }
    } else {
        result = [self dispatchAgentToolNamed:toolName arguments:arguments];
        /* G5C16 F37-09 (TOOLS): every result of a capability whose authority row names the debug intent carries the debugger's evidence-retention status */
        if (PCCanonicalCapabilityRequiresIntent([toolName UTF8String], "debug") && [result isKindOfClass:[NSDictionary class]] &&
            [result objectForKey:@"evidence_retention_status"] == nil && _debuggerManager != nil) {
            NSDictionary *status = [_debuggerManager evidenceRetentionStatus];
            if (status != nil) {
                NSMutableDictionary *withStatus = [NSMutableDictionary dictionaryWithDictionary:result];
                [withStatus setObject:status forKey:@"evidence_retention_status"];
                result = withStatus;
            }
        }
    }
    } @finally { [_binaryLabManager recordOwnerMutationResult:nil callContext:nil]; }
    left = [self leaveScientificCommitScope:token];
    if ([[left objectForKey:@"scope_unbalanced"] boolValue]) return [self scopeUnbalancedResult:left capability:toolName token:token];
    if ([toolName isEqualToString:@"binary_lab_working_state"] &&
        [[result objectForKey:@"provenance"] isEqual:@"HOST"] &&
        [[result objectForKey:@"invariant"] isEqual:@"EPISTEMIC_AUTHORITY_READABLE"] &&
        [[result objectForKey:@"mutation"] isEqual:@"NONE"] &&
        [[left objectForKey:@"authority_read_failure"] isKindOfClass:[NSString class]] &&
        [[left objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] &&
        [[left objectForKey:@"record_ids"] count]==0U && ![[left objectForKey:@"committed"] boolValue] &&
        [_binaryLabManager workingStateAuthorityFailureIsTemporaryEvidenceRead]) {
        /* This read produced no working-state authority. Disclose the owner
         * failure without converting unknown facts into an empty state. */
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"binary_lab_working_state",@"action",
            [NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"state",[left objectForKey:@"authority_read_failure"],@"reason",
                @"The retained working state could not be read; no conclusion about it can be drawn.",@"note",nil],@"result",
            [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"committed",[NSArray array],@"record_ids",nil],@"scientific_commit",nil];
    }
    return PCToolResultWithScientificCommit(result, left);
}

/* C14-02: the owner step of a journaled Binary Lab mutation.  The scope is bound to the transaction so that the owner
 * writes its commit receipt before returning; the executor only dispatches.  G5C16 RD-14: it keeps its depth != 0 refusal
 * (after either containment point the depth is 0 again, amend-final M3.3 item 5). */
- (NSDictionary *)receiptReconstructionRecord:(NSString *)identifier directory:(NSString *)directory
{
    return [_binaryLabReconstructionManager recordNamed:identifier inDirectory:directory availability:NULL];
}

- (NSDictionary *)runOwnerMutationNamed:(NSString *)capability arguments:(NSDictionary *)arguments
                            transaction:(NSString *)transaction
{
    NSDictionary *result, *left, *sourceIdentity=nil;
    PCScopeToken token;
    if (_scientificCommitScopeDepth != 0U)
        return [self hostFault:@"BINARY_LAB_HOST_OPERATION_FAILED" invariant:@"JOURNALED_BINARY_LAB_MUTATION_HOLDS"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:
                                   [NSNumber numberWithUnsignedInt:_scientificCommitScopeDepth], @"scope_depth",
                                   (capability != nil ? capability : @""), @"capability",
                                   (transaction != nil ? transaction : @""), @"transaction_id", nil]
                       message:@"A journaled Binary Lab mutation cannot run inside another commit scope."];
    [_binaryLabManager bindScientificCommitScopeToOwnerMutation:transaction capability:capability
                                                       arguments:arguments fingerprintProvider:_binaryLabInvestigationIntentLayer];
    [_binaryLabManager recordOwnerMutationResult:nil callContext:[_directCurrencyAdapter currentCallContext]];
    token = [self enterScientificCommitScope];
    PC_FAULT_POINT("C14.OWNER_BEFORE_EFFECT");
    if ([capability isEqual:@"binary_lab_import"] || [capability isEqual:@"binary_lab_import_external"])
        result = [self dispatchAgentToolNamed:capability arguments:arguments sourceIdentity:&sourceIdentity];
    else result = [self dispatchAgentToolNamed:capability arguments:arguments];
    PC_FAULT_POINT("C14.OWNER_AFTER_EFFECT_BEFORE_SCOPE_END");
    NSMutableDictionary *scopeContext=[NSMutableDictionary dictionaryWithDictionary:([_directCurrencyAdapter currentCallContext]?:[NSDictionary dictionary])];
    if ([[result objectForKey:@"ok"] boolValue] && sourceIdentity!=nil) [scopeContext setObject:sourceIdentity forKey:@"importSourceIdentity"];
    [_binaryLabManager recordOwnerMutationResult:result callContext:scopeContext];
    left = [self leaveScientificCommitScope:token];
    id receiptFailure=[left objectForKey:@"owner_receipt_failed"];
    BOOL receiptConfirmed=(receiptFailure==nil || ([receiptFailure isKindOfClass:[NSNumber class]] &&
        CFGetTypeID((CFTypeRef)receiptFailure)==CFBooleanGetTypeID() && ![receiptFailure boolValue]));
    if ([capability isEqual:@"binary_lab_request_capability"] && ![[left objectForKey:@"scope_unbalanced"] boolValue] && receiptConfirmed)
        [self noteFreshCapabilityRequest:result transaction:transaction];
    if ([[left objectForKey:@"scope_unbalanced"] boolValue]) return [self scopeUnbalancedResult:left capability:capability token:token];
    return PCToolResultWithScientificCommit(result, left);
}

/* Optional attribution observes only an exact new owner publication. A
 * semantically recovered prior specification is not a new attempt. */
- (void)noteFreshCapabilityRequest:(NSDictionary *)result transaction:(NSString *)transaction
{
    NSDictionary *context=_testExecutionCallContext;
    id payload=([result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"result"] : nil);
    if ([_testAttributionCallID length]==0U || ![context isKindOfClass:[NSDictionary class]] ||
        ![[context objectForKey:@"call_id"] isEqual:_testAttributionCallID] ||
        ![[result objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)[result objectForKey:@"ok"])!=CFBooleanGetTypeID() || ![[result objectForKey:@"ok"] boolValue] ||
        ![payload isKindOfClass:[NSDictionary class]] || [payload objectForKey:@"transactionRecovery"]!=nil ||
        ![[payload objectForKey:@"state"] isEqual:@"SPECIFICATION_ONLY_NO_IMPLEMENTATION"] ||
        ![[payload objectForKey:@"capabilityRequestTransactionState"] isEqual:@"CAPABILITY_REQUEST_TRANSACTION_RECONCILED"]) return;
    NSString *request=[payload objectForKey:@"requestIdentifier"], *evidence=[payload objectForKey:@"evidenceIdentifier"];
    NSString *commitID=[payload objectForKey:@"capabilityRequestCommitEvidenceIdentifier"], *opportunity=[payload objectForKey:@"capabilityOpportunityIdentifier"];
    NSString *lineage=[context objectForKey:@"lineage_id"], *journalHash=[context objectForKey:@"journal_hash"];
    if (![request isKindOfClass:[NSString class]] || ![request hasPrefix:@"CAPREQ-"] ||
        ![evidence isKindOfClass:[NSString class]] || ![evidence hasPrefix:@"EVD-"] ||
        ![commitID isKindOfClass:[NSString class]] || ![commitID hasPrefix:@"EVD-"] || [commitID isEqual:evidence] ||
        ![opportunity isEqual:[@"OPP-" stringByAppendingString:request]] || ![lineage isKindOfClass:[NSString class]] ||
        ![journalHash isKindOfClass:[NSString class]] || [journalHash length]!=64U || ![transaction isKindOfClass:[NSString class]]) return;
    BOOL uncertain=YES;
    NSDictionary *receipt=[_binaryLabManager ownerMutationReceiptForTransaction:transaction uncertain:&uncertain];
    id receiptTurn=[receipt objectForKey:@"origin_turn"], contextTurn=[context objectForKey:@"turn"];
    NSArray *recordIDs=[receipt objectForKey:@"record_ids"];
    id storedJSON=[receipt objectForKey:@"owner_result_json"];
    id stored=([storedJSON isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:storedJSON error:NULL] : nil);
    NSString *encodedOwner=[PCJSON stringify:result];
    id normalizedOwner=([encodedOwner isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:encodedOwner error:NULL] : nil);
    NSString *ownerJSON=([normalizedOwner isKindOfClass:[NSDictionary class]] ? [PCTransactionAdapter canonicalStringForValue:normalizedOwner] : nil);
    NSString *storedCanonical=([stored isKindOfClass:[NSDictionary class]] ? [PCTransactionAdapter canonicalStringForValue:stored] : nil);
    if (uncertain || ![receipt isKindOfClass:[NSDictionary class]] ||
        ![[receipt objectForKey:@"capability"] isEqual:@"binary_lab_request_capability"] ||
        ![[receipt objectForKey:@"origin_call_id"] isEqual:_testAttributionCallID] ||
        !PCExecutorExactPositiveTurn(receiptTurn) || !PCExecutorExactPositiveTurn(contextTurn) || ![receiptTurn isEqual:contextTurn] ||
        ![[receipt objectForKey:@"committed"] isKindOfClass:[NSNumber class]] ||
        CFGetTypeID((CFTypeRef)[receipt objectForKey:@"committed"])!=CFBooleanGetTypeID() || ![[receipt objectForKey:@"committed"] boolValue] ||
        ![[receipt objectForKey:@"origin_arguments_sha256"] isEqual:journalHash] ||
        ![PCTransactionAdapter revisionOrigin:receipt matchesCanonicalArguments:[context objectForKey:@"origin_arguments_json"]] ||
        ![recordIDs isKindOfClass:[NSArray class]] || ![recordIDs containsObject:request] || ![recordIDs containsObject:evidence] || ![recordIDs containsObject:commitID] ||
        ownerJSON==nil || ![ownerJSON isEqual:storedCanonical]) return;
    PCEpistemicLedger *ledger=[_binaryLabManager beginManagerAuthorityReadScope];
    BOOL matches=NO;
    @try {
        NSDictionary *requestEvidence=[ledger evidenceForIdentifier:evidence], *commitEvidence=[ledger evidenceForIdentifier:commitID];
        NSDictionary *details=[commitEvidence objectForKey:@"details"];
        matches=([requestEvidence isKindOfClass:[NSDictionary class]] && [commitEvidence isKindOfClass:[NSDictionary class]] &&
            [[requestEvidence objectForKey:@"kind"] isEqual:@"CAPABILITY_REQUEST"] && [[commitEvidence objectForKey:@"kind"] isEqual:@"CAPABILITY_REQUEST_COMMIT"] &&
            [[requestEvidence objectForKey:@"ownerMutationTransaction"] isEqual:transaction] && [[commitEvidence objectForKey:@"ownerMutationTransaction"] isEqual:transaction] &&
            [[requestEvidence objectForKey:@"ownerMutationLineage"] isEqual:lineage] && [[commitEvidence objectForKey:@"ownerMutationLineage"] isEqual:lineage] &&
            [details isKindOfClass:[NSDictionary class]] && [[details objectForKey:@"capability_request_identifier"] isEqual:request] &&
            [[details objectForKey:@"capability_request_evidence_id"] isEqual:evidence] && [[details objectForKey:@"capability_opportunity_identifier"] isEqual:opportunity] &&
            [[details objectForKey:@"capability_request_transaction_fingerprint"] isEqual:[payload objectForKey:@"capability_request_transaction_fingerprint"]]);
    } @finally { [_binaryLabManager endManagerAuthorityReadScope:ledger]; }
    if (matches) {
        [_testOwnerAttempt release];
        _testOwnerAttempt=[[NSDictionary alloc] initWithObjectsAndKeys:_testAttributionCallID,@"call_id",request,@"command_id",nil];
    }
}

/* G5C16 RD-14 (amend-provenance §7.3 items 1, 2, 2a as amended by amend-final M3.3).  The scope is the Manager's single
 * declared-commit buffer and the per-thread mutation journal of the model call.  Every level mints a token (journal and
 * executor depth move in lockstep); only the outermost close fills the journal and drains the manager.  A host inspection
 * runs INSIDE the call that is running the transaction (C03 §4.2): its writes and commits are the outer call's. */
- (PCScopeToken)enterScientificCommitScope
{
    PCScopeToken token;
    token.mj = pc_mj_begin();
    token.level = ++_scientificCommitScopeDepth;
    if (token.level == 1U && _binaryLabManager != nil) [_binaryLabManager beginScientificCommitScope];
    /* G5C16 amend-final M3.6 P3-OC (i): an exception inside a journaled owner step at nested scope depth 2 (Debug only) */
    if (token.level == 2U) PC_FAULT_THROW("G5C16.TOOL.OWNER_CALLBACK");
    return token;
}

- (NSDictionary *)leaveScientificCommitScope:(PCScopeToken)token
{
    pc_mj_journal *journal = (pc_mj_journal *)calloc(1U, sizeof(pc_mj_journal));   /* ~33 KB: never on the stack */
    NSDictionary *journalDictionary, *commit;
    NSMutableDictionary *declared;
    int r;
    if (journal == NULL) {
        /* allocation failure: the journal cannot be read, so the scope is reset and the caller reports it unbalanced */
        (void)pc_mj_unwind(0U, NULL);
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"scope_unbalanced",
            PCMutationJournalDictionary(NULL), @"mutation_journal",
            [self abandonScientificCommitScopeToDepth:0U], @"abandoned", nil];
    }
    r = pc_mj_end(token.mj, journal);
    if (r == PC_MJ_END_MISMATCH || token.level != _scientificCommitScopeDepth) {
        NSDictionary *abandoned;
        /* the journal is already reset by the mismatch; a level mismatch alone pops the journal to 0 as well */
        if (r != PC_MJ_END_MISMATCH) (void)pc_mj_unwind(0U, NULL);
        abandoned = [self abandonScientificCommitScopeToDepth:0U];
        journalDictionary = PCMutationJournalDictionary(journal);
        free(journal);
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"scope_unbalanced",
            journalDictionary, @"mutation_journal",
            (abandoned != nil ? abandoned : [NSDictionary dictionary]), @"abandoned", nil];
    }
    _scientificCommitScopeDepth--;
    if (r == PC_MJ_END_INNER) { free(journal); return nil; }
    /* outermost: the journal closes BEFORE endScientificCommitScope, so the owner-mutation receipt and the checkpoint
     * revalidation writes are not attributed to the call (unchanged reason) */
    journalDictionary = PCMutationJournalDictionary(journal);
    free(journal);
    commit = (_binaryLabManager != nil ? [_binaryLabManager endScientificCommitScopeWithMutationJournal:journalDictionary] : nil);
    declared = [NSMutableDictionary dictionaryWithDictionary:([commit isKindOfClass:[NSDictionary class]] ? commit
        : [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"committed", [NSArray array], @"record_ids", nil])];
    [declared setObject:journalDictionary forKey:@"mutation_journal"];
    return declared;
}

- (NSDictionary *)abandonScientificCommitScopeToDepth:(unsigned int)base
{
    NSDictionary *abandoned = nil;
    _scientificCommitScopeDepth = base;
    if (base == 0U && _binaryLabManager != nil) abandoned = [_binaryLabManager abandonScientificCommitScope];
    return ([abandoned isKindOfClass:[NSDictionary class]] ? abandoned : [NSDictionary dictionary]);
}

- (unsigned int)scientificCommitScopeDepth { return _scientificCommitScopeDepth; }

/* amend-final M3.3 item 2: the calling site of an unbalanced close returns HOST MUTATION_SCOPE_UNBALANCED. */
- (NSDictionary *)scopeUnbalancedResult:(NSDictionary *)left capability:(NSString *)capability token:(PCScopeToken)token
{
    NSDictionary *journal = [left objectForKey:@"mutation_journal"];
    NSDictionary *abandoned = [left objectForKey:@"abandoned"];
    /* G5C16: the scope was not closed in order, so the effects of the call "cannot be attributed" (the message below): the mutation is UNKNOWN, never NONE. */
    return [self hostFault:@"MUTATION_SCOPE_UNBALANCED" invariant:@"MUTATION_SCOPE_BALANCED"
                     facts:[NSDictionary dictionaryWithObjectsAndKeys:
                               ([journal objectForKey:@"levels_unwound"] != nil ? [journal objectForKey:@"levels_unwound"] : [NSNumber numberWithUnsignedInt:0U]), @"levels_unwound",
                               ([journal objectForKey:@"seq"] != nil ? [journal objectForKey:@"seq"] : [NSNumber numberWithUnsignedLong:0UL]), @"journal_seq",
                               [NSNumber numberWithUnsignedInt:token.level], @"token_level",
                               ([capability isKindOfClass:[NSString class]] ? capability : @""), @"capability",
                               (journal != nil ? journal : [NSDictionary dictionary]), @"mutation_journal",
                               ([abandoned objectForKey:@"abandoned_record_ids"] != nil ? [abandoned objectForKey:@"abandoned_record_ids"] : [NSArray array]), @"abandoned_record_ids",
                               nil]
                 mutation:PC_MUT_UNKNOWN
                   message:@"The model call's commit scope was not closed in order; its effects cannot be attributed."];
}

/* ---- G5C16 RD-3 / m13 / I1 bridges: each forwards to the Binary Lab manager and does nothing else ---- */
- (BOOL)bindBinaryLabRunInvestigationIdentifier:(NSString *)identifier reason:(NSString **)reason
{
    if (_binaryLabManager == nil) { if (reason != NULL) *reason = @"BINARY_LAB_UNAVAILABLE"; return NO; }
    return [_binaryLabManager bindRunInvestigationIdentifier:identifier reason:reason];
}

- (NSString *)binaryLabRunBoundInvestigationIdentifier { return [_binaryLabManager runBoundInvestigationIdentifier]; }
- (void)endBinaryLabRunBinding { [_binaryLabManager endRunBinding]; }
- (void)markBinaryLabSessionRunManager { [_binaryLabManager markSessionRunManager]; }

- (NSDictionary *)dispatchAgentToolNamed:(NSString *)toolName arguments:(NSDictionary *)arguments
{ return [self dispatchAgentToolNamed:toolName arguments:arguments sourceIdentity:NULL]; }

- (NSDictionary *)dispatchAgentToolNamed:(NSString *)toolName
                               arguments:(NSDictionary *)arguments sourceIdentity:(NSDictionary **)identity
{
    if (identity!=NULL) *identity=nil;
    PC_FAULT_THROW("G5C16.TOOL.DISPATCH");   /* G5C16 mechanisms §2.8 S2-b: an exception in the executor dispatch (Debug only) */
    if (toolName == nil)   /* G5C16 PD-4: the gateway admits only named, offered capabilities */
        return [self hostFault:@"CAPABILITY_NAME_MISSING" invariant:@"CAPABILITY_NAME_PRESENT"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:@"AGENT_DISPATCH", @"stage", nil]
                       message:@"No tool name supplied."];

    if (arguments == nil)
        arguments = [NSDictionary dictionary];
    arguments = PCToolArgumentsRestoringEmptyStrings(toolName, arguments);   /* RC583 P1 */

    /* __pantheon_* is a host-private namespace.  Model-supplied
     * keys are removed recursively at the executor boundary before stage
     * gating or reference resolution.  The resolver may then add its own
     * host-private transport keys after this fence. */
    if ([arguments isKindOfClass:[NSDictionary class]])
        arguments=(NSDictionary *)PCToolObjectByRemovingModelSuppliedPantheonPrivateKeys(arguments);

    if (PCToolCapabilityIsBinaryLab(toolName) && _binaryLabStorageBindingFailed)   /* G5C16 F37-13 */
        return [self hostFault:@"BINARY_LAB_HOST_OPERATION_FAILED" invariant:@"BINARY_LAB_STORAGE_BOUND"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability",
                                   ([_lineageOwner historyRoot] != nil ? [_lineageOwner historyRoot] : @""), @"history_root",
                                   ([_lineageOwner lineageIdentifier] != nil ? [_lineageOwner lineageIdentifier] : @""), @"lineage_identifier",
                                   nil]
                       message:@"Binary Lab storage could not be bound to the executing lineage; nothing was dispatched."];

    /* RC579.1: a lineage whose first execution entry is a new lineage never ran the entry-time freshness observation, leaving the public-web
     * epoch at 0 for the whole run (no public-web evidence could ever be current).  Establish it (idempotent, establish-only, cached; nothing is
     * written while web is not authorised and available) before any Binary Lab capability - or any other tool whose result this engaged
     * investigation will retain as evidence - is dispatched. */
    if ((PCToolCapabilityIsBinaryLab(toolName) || _binaryLabEngagedForTask) && ![self binaryLabEnsureFreshnessEstablished])
        NSLog(@"PANTHEON RC579.1: public-web freshness could not be established under the lineage lease (tool %@); public-web evidence stays not-current", toolName);

    if (PCToolCapabilityIsBinaryLab(toolName)) {
        /*  If an exact investigation is already bound,
         * they do join that investigation and may contribute retained evidence. */
        NSString *durableSearchScope = [_binaryLabManager activeInvestigationIdentifier];
        /* Engagement follows actual durable investigation authority, not a
         * failed attempt to call an investigation-only tool. The host entry
         * hostOpenInvestigationForLineageWithTitle:mode:lineageIdentifier:error: engages only
         * after it successfully creates/binds the task-local investigation. */
        if ([durableSearchScope length] > 0U)
            _binaryLabEngagedForTask = YES;
        if ([durableSearchScope length] > 0U)
            [_binaryLabExternalEvidenceManager configureSearchMemoryForScopeIdentifier:durableSearchScope];

        /* One live execution fence for every dispatch branch.  A tool
         * classified as investigation-bearing cannot reach a manager entry
         * point unless this task already has exact durable investigation
         * authority.  The host opens the investigation; no tool does. */
        if (PCCanonicalCapabilityRequiresInvestigation([toolName UTF8String]) &&
            [durableSearchScope length]==0U)
            return [self hostFault:@"BINARY_LAB_INVESTIGATION_AUTHORITY_REQUIRED" invariant:@"BINARY_LAB_INVESTIGATION_AUTHORITY_PRESENT" facts:nil message:@"this capability requires an exact task-bound Binary Lab investigation. Host preflight must bind the investigation before model execution; global latest-selection fallback is not execution authority."];

        /* G5C15 R9: an owner-journaled mutation reaches this point only from its OWNER_COMMIT step with the journaled
         * arguments, which executeAgentToolNamed: resolved before its identity was built; it is never resolved twice. */
        if (![toolName isEqualToString:@"binary_lab_revise_hypothesis"] &&
            ![toolName isEqualToString:@"binary_lab_request_external_evidence"] &&
            ![toolName isEqualToString:@"binary_lab_request_kext_decompilation"] &&
            ![_binaryLabInvestigationIntentLayer isOwnerJournaledMutation:toolName]) {
            NSDictionary *referenceRefusal=nil;
            arguments=[self argumentsByResolvingReferences:arguments forToolName:toolName refusal:&referenceRefusal];
            if (referenceRefusal!=nil) return referenceRefusal;
        }
    }

    if ([toolName isEqualToString:@"binary_lab_revise_hypothesis"])
        return [_binaryLabInvestigationIntentLayer executeReviseHypothesisIntent:arguments];

    if ([toolName isEqualToString:@"binary_lab_request_external_evidence"])
        return [_binaryLabInvestigationIntentLayer executeRequestExternalEvidenceIntent:arguments];

    if ([toolName isEqualToString:@"binary_lab_request_kext_decompilation"])
        return [_binaryLabInvestigationIntentLayer executeRequestPharosIntent:arguments];

    if ([toolName isEqualToString:@"binary_lab_status"]) {
        NSDictionary *result = [_binaryLabManager status];
        NSString *scope = [_binaryLabManager activeInvestigationIdentifier];
        /* Investigation/lineage scope only; with no bound investigation there is no search-memory scope. */
        if ([scope length] > 0U) [_binaryLabExternalEvidenceManager configureSearchMemoryForScopeIdentifier:scope];
        else [_binaryLabExternalEvidenceManager clearSearchMemoryScope];
        return result;
    }

    if ([toolName isEqualToString:@"binary_lab_reconstruction_status"])
        return [_binaryLabReconstructionManager statusForGapIdentifier:[arguments objectForKey:@"origin_gap_id"]];

    if ([toolName isEqualToString:@"binary_lab_plan_reconstruction"])
        return [_binaryLabReconstructionManager planReconstructionForGapIdentifier:[arguments objectForKey:@"origin_gap_id"]
            targetEvidenceReferences:[arguments objectForKey:@"target_evidence_refs"]
            referenceComponents:[arguments objectForKey:@"reference_components"]
            interfaceDeltaRows:[arguments objectForKey:@"interface_delta_rows"]
            rationale:[arguments objectForKey:@"rationale"]];

    if ([toolName isEqualToString:@"binary_lab_validate_reconstruction_spec"])
        return [_binaryLabReconstructionManager validateReconstructionSpecForPlanIdentifier:[arguments objectForKey:@"plan_id"]
            transformationUnits:[arguments objectForKey:@"transformation_units"] rationale:[arguments objectForKey:@"rationale"]];

    if ([toolName isEqualToString:@"binary_lab_construct_evidence_bound_candidate"])
        return [_binaryLabReconstructionManager constructCandidateForSpecificationIdentifier:[arguments objectForKey:@"specification_id"]
            candidateName:[arguments objectForKey:@"candidate_name"] sourceFiles:[arguments objectForKey:@"source_files"]];

    if ([toolName isEqualToString:@"binary_lab_qualify_reconstructed_candidate"])
        return [_binaryLabReconstructionManager qualifyCandidateIdentifier:[arguments objectForKey:@"candidate_id"]
            staticEvidenceReferences:[arguments objectForKey:@"static_evidence_refs"]
            outputKind:[arguments objectForKey:@"output_kind"]
            sdkPath:[arguments objectForKey:@"sdk_path"] minimumOSVersion:[arguments objectForKey:@"minimum_os_version"]
            frameworks:[arguments objectForKey:@"frameworks"] libraries:[arguments objectForKey:@"libraries"]];

    if ([toolName isEqualToString:@"binary_lab_search_memory"]) {
        NSString *root = [arguments objectForKey:@"absolute_root"];
        return [_binaryLabExternalEvidenceManager searchMemoryForAbsoluteRoot:root];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_link_closure"]) {
        NSString *kextPath = [arguments objectForKey:@"kext_absolute_path"];
        NSString *kernelPath = [arguments objectForKey:@"kernel_absolute_path"];
        NSArray *repositories = [arguments objectForKey:@"repository_paths"];
        NSArray *comparisonKernels = [arguments objectForKey:@"comparison_kernel_paths"];
        return [_binaryLabExternalEvidenceManager analyzeKextLinkClosureAtAbsolutePath:kextPath
            kernelPath:kernelPath
            repositoryPaths:repositories
            comparisonKernelPaths:comparisonKernels];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_loader_decision"]) {
        NSString *kext=[arguments objectForKey:@"kext_absolute_path"];
        NSString *kernel=[arguments objectForKey:@"kernel_absolute_path"];
        NSArray *repos=[arguments objectForKey:@"repository_paths"];
        NSArray *compKernels=[arguments objectForKey:@"comparison_kernel_paths"];
        NSArray *compRepos=[arguments objectForKey:@"comparison_repository_paths"];
        NSString *diagnostic=[arguments objectForKey:@"loader_diagnostic_absolute_path"];
        if (diagnostic == nil) diagnostic = @"";   /* RC579: the declared "" sentinel is resolved to an absent key at the gateway; absent means no independently retained diagnostic */
        return [_binaryLabExternalEvidenceManager analyzeKextLoaderDecisionAtAbsolutePath:kext
            kernelPath:kernel repositoryPaths:repos comparisonKernelPaths:compKernels
            comparisonRepositoryPaths:compRepos loaderDiagnosticPath:diagnostic];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_symbol_usage"]) {
        NSString *kextPath=[arguments objectForKey:@"kext_absolute_path"]; NSArray *repositories=[arguments objectForKey:@"repository_paths"];
        return [_binaryLabExternalEvidenceManager analyzeKextSymbolUsageAtAbsolutePath:kextPath repositoryPaths:repositories];
    }

    if ([toolName isEqualToString:@"binary_lab_classify_kext_unsatisfied_symbols"]) {
        NSString *kext=[arguments objectForKey:@"kext_absolute_path"]; NSString *kernel=[arguments objectForKey:@"kernel_absolute_path"]; NSArray *repos=[arguments objectForKey:@"repository_paths"]; NSArray *compKernels=[arguments objectForKey:@"comparison_kernel_paths"]; NSArray *compRepos=[arguments objectForKey:@"comparison_repository_paths"];
        id observed=[arguments objectForKey:@"observed_missing_count"]; id evidence=[arguments objectForKey:@"corroborating_evidence_id"];
        if ((observed==nil)!=(evidence==nil)) return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"observed_missing_count and corroborating_evidence_id must be supplied together so count corroboration retains provenance."];
        return [_binaryLabExternalEvidenceManager classifyKextUnsatisfiedSymbolsAtAbsolutePath:kext kernelPath:kernel repositoryPaths:repos comparisonKernelPaths:compKernels comparisonRepositoryPaths:compRepos observedMissingCount:observed corroboratingEvidenceID:evidence];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_symbol_sets"]) {
        NSString *consumer=[arguments objectForKey:@"consumer_absolute_path"]; NSString *target=[arguments objectForKey:@"target_provider_absolute_path"]; NSArray *comparisons=[arguments objectForKey:@"comparison_provider_paths"]; NSArray *repositories=[arguments objectForKey:@"repository_paths"];
        return [_binaryLabExternalEvidenceManager compareSymbolSetsForConsumerAtAbsolutePath:consumer targetProviderPath:target comparisonProviderPaths:comparisons repositoryPaths:repositories];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_kexts"]) {
        NSString *left=[arguments objectForKey:@"left_kext_absolute_path"]; NSString *right=[arguments objectForKey:@"right_kext_absolute_path"];
        return [_binaryLabExternalEvidenceManager compareKextAtAbsolutePath:left withKextAtAbsolutePath:right];
    }

    if ([toolName isEqualToString:@"binary_lab_qualify_negative_claim"]) {
        NSString *root=[arguments objectForKey:@"absolute_root"];
        PCBLEXFrontierFailure frontierFailure=PCBLEXFrontierFailureNone;
        NSString *frontier=[_binaryLabExternalEvidenceManager frontierSignatureForAbsoluteRoot:root failure:&frontierFailure];
        /* G5C16 B-11 / R4 (amend-provenance §4.2 B-11 split): the negative-claim root is prechecked before
         * qualifyNegativeClaim; the traversal's own reason decides the class (it has no host-only failure). */
        if (![frontier isKindOfClass:[NSString class]] || [frontier length]==0U) {
            NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:root,@"absolute_root",nil];
            switch (frontierFailure) {
            case PCBLEXFrontierFailureRootInvalid:
                return [self modelRefusal:@"SEARCH_COVERAGE_ROOT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                  message:[NSString stringWithFormat:@"absolute_root %@ is not a valid absolute corpus root.",root]];
            case PCBLEXFrontierFailureRootNotDirectory:
                return [self modelRefusal:@"SEARCH_COVERAGE_ROOT_NOT_DIRECTORY" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_SCIENTIFIC
                                  message:[NSString stringWithFormat:@"absolute_root %@ is not a directory.",root]];
            case PCBLEXFrontierFailureEntryBoundExceeded:
                return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"binary_lab_qualify_negative_claim",@"action",
                    [NSDictionary dictionaryWithObjectsAndKeys:@"INCOMPLETE_UNSEARCHED_MATERIAL",@"coverage_disposition",@"NONE",@"negative_claim_authority",root,@"corpus_root",@"CORPUS_LIMIT",@"limit_reason",[NSArray array],@"findings",@"No frontier or qualified absence was established.",@"limitation",nil],@"result",nil];
            case PCBLEXFrontierFailureSubdirectoryUnreadable:
            case PCBLEXFrontierFailureRemoteMountBelowRoot:
                /* Rev6 V6 (U5): a fact about the machine, not the model's input */
                return [self environmentRefusal:@"SEARCH_COVERAGE_FRONTIER_UNAVAILABLE" disposition:PC_DISP_SCIENTIFIC
                                        message:@"The corpus frontier could not be bound: a subdirectory below the declared root is unreadable or a remote mount." facts:facts];
            case PCBLEXFrontierFailureEntryVanished:
                return [self environmentRefusal:@"SEARCH_COVERAGE_FRONTIER_UNSTABLE" disposition:PC_DISP_SCIENTIFIC
                                        message:@"The corpus changed while its frontier was being bound (an entry vanished during traversal)." facts:facts];
            default:
                return [self hostFault:@"BINARY_LAB_HOST_OPERATION_FAILED" invariant:@"FRONTIER_FAILURE_REASON_PRESENT" facts:facts
                               message:@"binary_lab_qualify_negative_claim could not rebind the declared corpus frontier and no traversal reason was reported."];
            }
        }
        return [_binaryLabManager qualifyNegativeClaim:[arguments objectForKey:@"claim"]
            claimClass:[arguments objectForKey:@"claim_class"]
            boundSourceClass:[arguments objectForKey:@"bound_source_class"]
            absoluteRoot:root
            coverageEvidenceRefs:[arguments objectForKey:@"coverage_evidence_refs"]
            concreteEvidenceRefs:[arguments objectForKey:@"concrete_evidence_refs"]
            candidateDispositions:[arguments objectForKey:@"candidate_dispositions"]
            currentCorpusFrontierSignature:frontier
            rationale:[arguments objectForKey:@"rationale"]];
    }

    /* Return-side ACQ repair (Contract 03 section 6, parity ledger): the compile and semantic-review entries of the one
     * transaction stay public ONLY for repairing an EXISTING request whose returned material or compiled draft needs repair
     * (ACQUISITION_REPAIR_* states). They share ONE Manager implementation with the
     * transaction's PACKET_COMPILE / PACKET_REVIEW steps; there is no second implementation behind either name. */
    if (PCCanonicalCapabilityExposureGate([toolName UTF8String]) == PCCAP_EXPOSURE_ACQ_REPAIR) {
        NSDictionary *availability=[_binaryLabManager acquisitionRepairAvailability];
        NSString *state=[availability objectForKey:@"state"];
        if (![state isEqualToString:@"ACTIVE"] && ![state isEqualToString:@"INACTIVE"])
            return [self hostFault:@"ACQ_EVIDENCE_REQUEST_AUTHORITY_INVALID" invariant:@"ACTIVE_EVIDENCE_REQUEST_RECORD_READABLE"
                facts:[NSDictionary dictionaryWithObject:([availability objectForKey:@"reason"]?:@"ACTIVE_EVIDENCE_REQUEST_AUTHORITY_UNAVAILABLE") forKey:@"reason"]
                message:@"The active evidence-request authority is unavailable or malformed, so the acquisition repair state cannot be established."];
        if ([state isEqualToString:@"INACTIVE"])
            return [self modelRefusal:@"ACQ_REPAIR_STATE_NOT_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_SCIENTIFIC message:@"This repair capability exists only while an EvidenceRequest is in a return-side state (a return is outstanding, or the request needs acquisition repair). Request new external evidence with binary_lab_request_external_evidence."];
    }

    if ([toolName isEqualToString:@"binary_lab_repair_acquisition_packet"]) {
        id reviewValue=[arguments objectForKey:@"request_model_review"];
        BOOL requestModelReview=([reviewValue isKindOfClass:[NSNumber class]] && [reviewValue boolValue]);
        NSDictionary *generated=[_binaryLabManager generatePortableAcquisitionPacketForEvidenceRequestIdentifier:[arguments objectForKey:@"evidence_request_id"]
            notes:[arguments objectForKey:@"notes"]];
        if (![[generated objectForKey:@"ok"] boolValue]) return generated;
        if (requestModelReview) {
            NSMutableDictionary *pending=[NSMutableDictionary dictionaryWithDictionary:generated];
            [pending setObject:@"You requested optional model review of this exact repair draft. It remains internal and has not been issued; use binary_lab_review_repair_packet to ACCEPT or REVISE it. ACCEPT may retain insufficient elements as limitations, and REVISE need not assert insufficiency." forKey:@"human_message"];
            return pending;
        }
        /* Same canonical host-issue authority as the acquisition transaction:
         * the draft is exported only after its existing technical checks pass. */
        NSDictionary *issued=[_binaryLabManager issueCompiledAcquisitionPacketWithoutModelReviewForRequestIdentifier:
            [[generated objectForKey:@"result"] objectForKey:@"evidenceRequestIdentifier"]];
        if (![[issued objectForKey:@"ok"] boolValue]) return issued;
        NSMutableDictionary *response=[NSMutableDictionary dictionaryWithDictionary:issued];
        NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:
            ([[issued objectForKey:@"result"] isKindOfClass:[NSDictionary class]]?[issued objectForKey:@"result"]:[NSDictionary dictionary])];
        [payload setObject:@"HOST_ISSUED_WITHOUT_MODEL_REVIEW" forKey:@"reviewStatus"];
        [payload setObject:@"HOST_ISSUED_WITHOUT_MODEL_REVIEW" forKey:@"reviewOrigin"];
        [payload setObject:[NSNumber numberWithBool:NO] forKey:@"requires_model_review"];
        [response setObject:payload forKey:@"result"];
        [response setObject:[NSNumber numberWithBool:NO] forKey:@"requires_model_review"];
        return response;
    }

    if ([toolName isEqualToString:@"binary_lab_review_repair_packet"])
        return [_binaryLabManager reviewCompiledAcquisitionPacketIdentifier:[arguments objectForKey:@"acquisition_packet_id"]
            disposition:[arguments objectForKey:@"disposition"]
            contractReviews:[arguments objectForKey:@"contract_reviews"]
            rationale:[arguments objectForKey:@"rationale"]];

    /* G5C16 S5/S6 (owner decision 9 Oct): the G5C7 (D7) revalidation -- no terminal act consumes absence authority whose live corpus changed -- is
     * done inside each of the two terminal acts' own branches, which both end in a return; it was one shared block before.  The behaviour is
     * identical (the same revalidation, then the same refusal or act, for exactly these two tool names). */

    /* Management Charter (DESIGN-01 §4b): the model notes its own direction.  Never required; Pantheon records it only so that it can
     * remind the model of its own plan and recognise a change of plan.  No durable scientific state; the continuity facts of this call
     * reach the liveness supervisor (formerly the retired liveness controller; now the conductor supervision, which reads the call journal). */
    if ([toolName isEqualToString:@"binary_lab_note_direction"]) {
        NSString *step=[arguments objectForKey:@"step"], *decision=[arguments objectForKey:@"decision"];
        NSString *kind=[arguments objectForKey:@"kind"], *why=[arguments objectForKey:@"reason"];
        const char *bytes=NULL; unsigned long long h=1469598103934665603ULL; NSString *trimmed=nil;
        if (![step isKindOfClass:[NSString class]] ||
            [(trimmed=[[step stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString]) length]==0U)
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"binary_lab_note_direction needs the step you mean."];
        if (![kind isKindOfClass:[NSString class]] || !([kind isEqualToString:@"ACQUIRE"] || [kind isEqualToString:@"EXPERIMENT"] ||
              [kind isEqualToString:@"CONCLUDE"] || [kind isEqualToString:@"OTHER"])) kind=@"OTHER";
        if (![why isKindOfClass:[NSString class]]) why=@"";
        for (bytes=[trimmed UTF8String]; bytes!=NULL && *bytes!='\0'; bytes++) { h^=(unsigned char)*bytes; h*=1099511628211ULL; }   /* FNV-1a: same step, same id */
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES],@"ok",
            @"binary_lab_note_direction",@"action",
            [NSDictionary dictionaryWithObjectsAndKeys:
                [NSString stringWithFormat:@"DIR-%016llX",h],@"direction_id",
                step,@"step",decision,@"decision",kind,@"kind",why,@"reason",
                @"Noted. This is your plan, recorded so Pantheon can remind you of it; change it whenever you choose.",@"note",nil],@"result",nil];
    }

    /* Recheck cited corpora and retain factual withdrawal outcomes. Contextual citations are historical information, not a current-absence claim. */
    if ([toolName isEqualToString:@"binary_lab_record_conclusion"]) {
        id citations=[arguments objectForKey:@"evidence"];
        if ([citations isKindOfClass:[NSArray class]] && [citations count]>(NSUInteger)PC_CC_MAX_ADMITTED_ITEMS)
            return PCRefusalModel(@"BINARY_LAB",@"CONCLUSION_ARGUMENT_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"A conclusion may cite at most 2048 evidence items. Reduce the citation list before recording it.");
        /* The retained XML must include this summary. Count only bytes whose
         * presence is certain, including mandatory XML text escapes, before
         * a corpus recheck can produce independent scientific effects. */
        id authoredSummary=[arguments objectForKey:@"summary"];
        if ([authoredSummary isKindOfClass:[NSString class]]) {
            const unsigned char *bytes=(const unsigned char *)[authoredSummary UTF8String];
            NSUInteger length=[authoredSummary lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
            NSUInteger lowerBound=length, i;
            if (bytes!=NULL && lowerBound<=(NSUInteger)PC_CC_MAX_RECORD_BYTES) {
                for (i=0U; i<length && lowerBound<=(NSUInteger)PC_CC_MAX_RECORD_BYTES; i++) {
                    if (bytes[i]=='&') lowerBound+=4U;
                    else if (bytes[i]=='<') lowerBound+=3U;
                }
            }
            if (bytes!=NULL && lowerBound>(NSUInteger)PC_CC_MAX_RECORD_BYTES)
                return PCRefusalModel(@"BINARY_LAB",@"CONCLUSION_ARGUMENT_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"The conclusion summary exceeds the 48 MiB retained-record limit. Reduce the supplied text before recording it.");
        }
        NSArray *effectStart=PCExecutorNegativeSnapshot(_binaryLabManager); NSDictionary *withdrawalFailure=nil;
        id evidence=[arguments objectForKey:@"evidence"];
        NSArray *strict=[_binaryLabManager conclusionEvidenceReferences:evidence contextOnly:NO];
        NSArray *context=[_binaryLabManager conclusionEvidenceReferences:evidence contextOnly:YES];
        NSArray *strictChecks=[self revalidateNegativeClaimCorporaForReferences:strict applyWithdrawals:YES failure:&withdrawalFailure];
        if (withdrawalFailure!=nil) return PCRefusalAddingKnownEffects(withdrawalFailure,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),YES);
        /* A confirmed withdrawal of an explicitly strict citation retains the existing integrity boundary.
         * An unavailable recheck or failed withdrawal is an observation, not a pre-owner verdict. */
        NSMutableArray *confirmedStrict=[NSMutableArray array];
        for (NSDictionary *observation in strictChecks)
            if ([[observation objectForKey:@"withdrawn"] boolValue]) [confirmedStrict addObject:observation];
        if ([confirmedStrict count]>0U) return [self negativeClaimCorpusChangedResultForWithdrawals:confirmedStrict effects:PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart)];
        /* A contextual citation sharing an already observed premise needs no second revalidation or write. */
        NSMutableArray *contextPending=[NSMutableArray array];
        for (NSString *ref in context)
            if (![_binaryLabManager corpusObservations:strictChecks mayAffectEvidenceIdentifier:ref]) [contextPending addObject:ref];
        NSMutableArray *withdrawals=[NSMutableArray arrayWithArray:strictChecks];
        [withdrawals addObjectsFromArray:[self revalidateNegativeClaimCorporaForReferences:contextPending applyWithdrawals:YES failure:&withdrawalFailure]];
        if (withdrawalFailure!=nil) return PCRefusalAddingKnownEffects(withdrawalFailure,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),YES);
        NSDictionary *ownerAnswer=[_binaryLabManager recordConclusionWithOutcome:[arguments objectForKey:@"outcome"]
            summary:[arguments objectForKey:@"summary"]
            evidence:[arguments objectForKey:@"evidence"]
            openQuestions:[arguments objectForKey:@"open_questions"]
            terminal:[arguments objectForKey:@"terminal"]   /* nil (absent) = the documented legacy default, TERMINAL; the model schema requires it */
            projection:_deliverableProjection   /* Gate 2 L (UNVERIFIED): PRESENT / NOT_PRESENT / UNREADABLE as the conductor read it; nil = UNREADABLE */
            ownerTrackedDeliverables:nil   /* Declared user requirements are supplied by the projection. */
            scopeChanges:(_lineageOwner!=nil && [_lineageOwner lineageIdentifier]!=nil ? [_lineageOwner authorisedScopeChangesForLineage:[_lineageOwner lineageIdentifier]] : nil)   /* Gate 2 J (UNVERIFIED): authenticated scope-change fact from the lineage owner; nil = UNAVAILABLE */
            supersessions:[arguments objectForKey:@"supersessions"] corpusObservations:withdrawals];   /* optional declarations remain owner checked */
        [_conclusionOwnerReturnedCallID release];
        _conclusionOwnerReturnedCallID=([ownerAnswer isKindOfClass:[NSDictionary class]] ? [_conclusionAttributionCallID copy] : nil);
        if (![[ownerAnswer objectForKey:@"ok"] boolValue])
            ownerAnswer=PCRefusalAddingKnownEffects(ownerAnswer,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),NO);
        return ownerAnswer;
    }

    if ([toolName isEqualToString:@"binary_lab_external_status"])
        return [_binaryLabExternalEvidenceManager status];

    if ([toolName isEqualToString:@"binary_lab_external_list"]) {
        NSString *path = [arguments objectForKey:@"absolute_path"];
        return [_binaryLabExternalEvidenceManager resultWithManagedMountNote:[_binaryLabExternalEvidenceManager listAbsoluteDirectory:path
            maxEntries:[self unsignedArgument:[arguments objectForKey:@"max_entries"] defaultValue:100U]] forAbsolutePath:path];
    }

    if ([toolName isEqualToString:@"binary_lab_external_find"]) {
        NSString *root = [arguments objectForKey:@"absolute_root"];
        NSString *pattern = [arguments objectForKey:@"name_pattern"];
        return [_binaryLabExternalEvidenceManager resultWithManagedMountNote:[_binaryLabExternalEvidenceManager findUnderAbsoluteRoot:root
            namePattern:pattern
            maxResults:[self unsignedArgument:[arguments objectForKey:@"max_results"] defaultValue:50U]
            searchReason:[arguments objectForKey:@"search_reason"]
            narrowingBasis:[arguments objectForKey:@"narrowing_basis"]
            refresh:([[arguments objectForKey:@"refresh"] isKindOfClass:[NSNumber class]] && [[arguments objectForKey:@"refresh"] boolValue])] forAbsolutePath:root];
    }

    if ([toolName isEqualToString:@"binary_lab_inventory_macho_tree"]) {
        NSString *root=[arguments objectForKey:@"absolute_root"];
        return [_binaryLabExternalEvidenceManager inventoryMachOTreeAtAbsoluteRoot:root];
    }

    if ([toolName isEqualToString:@"binary_lab_qualify_search_coverage"]) {
        NSString *root=[arguments objectForKey:@"absolute_root"];
        return [_binaryLabExternalEvidenceManager qualifySearchCoverageAtAbsoluteRoot:root
            question:[arguments objectForKey:@"question"]
            expectedPaths:[arguments objectForKey:@"expected_paths"]
            aliases:[arguments objectForKey:@"aliases"]
            contentMarkers:[arguments objectForKey:@"content_markers"]];
    }

    if ([toolName isEqualToString:@"binary_lab_external_info"]) {
        NSString *path = [arguments objectForKey:@"absolute_path"];
        return [_binaryLabExternalEvidenceManager infoForAbsolutePath:path];
    }

    if ([toolName isEqualToString:@"binary_lab_reconstruct_dyld_cache_image"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager reconstructDyldSharedCacheImageAtAbsolutePath:cachePath
            imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_materialize_dyld_cache_standalone"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager materializeDyldSharedCacheStandaloneImageAtAbsolutePath:cachePath
            imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_macho_linkedit"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager analyzeDyldSharedCacheLinkeditAtAbsolutePath:cachePath
            imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_plan_macho_linkedit_standalone"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager planDyldSharedCacheStandaloneLinkeditAtAbsolutePath:cachePath
            imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_macho_symbols"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager analyzeDyldSharedCacheSymbolsAtAbsolutePath:cachePath imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_objc_uniquing"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager analyzeDyldSharedCacheObjCUniquingAtAbsolutePath:cachePath imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_macho_fixups"]) {
        NSString *cachePath = [arguments objectForKey:@"cache_absolute_path"];
        NSString *imagePath = [arguments objectForKey:@"image_path"];
        return [_binaryLabExternalEvidenceManager analyzeDyldSharedCacheFixupsAtAbsolutePath:cachePath imagePath:imagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_ppc_metadata_correspondence"]) {
        NSString *targetCachePath = [arguments objectForKey:@"target_cache_absolute_path"];
        NSString *targetImagePath = [arguments objectForKey:@"target_image_path"];
        NSString *sourceCachePath = [arguments objectForKey:@"source_cache_absolute_path"];
        NSString *sourceImagePath = [arguments objectForKey:@"source_image_path"];
        return [_binaryLabExternalEvidenceManager analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath:targetCachePath
            targetImagePath:targetImagePath sourceCacheAtAbsolutePath:sourceCachePath sourceImagePath:sourceImagePath];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_ppc_standalone_correspondence"]) {
        NSString *targetCachePath = [arguments objectForKey:@"target_cache_absolute_path"];
        NSString *targetImagePath = [arguments objectForKey:@"target_image_path"];
        NSString *sourceMachOPath = [arguments objectForKey:@"source_macho_absolute_path"];
        return [_binaryLabExternalEvidenceManager analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath:targetCachePath
            targetImagePath:targetImagePath sourceMachOAtAbsolutePath:sourceMachOPath];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_ppc_code_semantics"]) {
        NSString *left = [arguments objectForKey:@"left_path"];
        NSString *right = [arguments objectForKey:@"right_path"];
        return [_binaryLabStaticEvidenceManager comparePPCCodeSemanticsLeftPath:left
            leftOffset:[self unsignedLongLongArgument:[arguments objectForKey:@"left_offset"] defaultValue:0ULL]
            leftLength:[self unsignedArgument:[arguments objectForKey:@"left_length"] defaultValue:0U]
            rightPath:right
            rightOffset:[self unsignedLongLongArgument:[arguments objectForKey:@"right_offset"] defaultValue:0ULL]
            rightLength:[self unsignedArgument:[arguments objectForKey:@"right_length"] defaultValue:0U]
            cpuClass:[arguments objectForKey:@"cpu_class"]];
    }

    if ([toolName isEqualToString:@"binary_lab_reconstruct_ppc_call_graph"]) {
        unsigned long long base = [self unsignedLongLongArgument:[arguments objectForKey:@"base_address"] defaultValue:0ULL];
        if (base > 0xffffffffULL)
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"binary_lab_reconstruct_ppc_call_graph base_address does not fit the 32-bit PPC target address domain."];
        return [_binaryLabStaticEvidenceManager reconstructPPCCallGraphAtPath:[arguments objectForKey:@"absolute_path"]
            offset:[self unsignedLongLongArgument:[arguments objectForKey:@"offset"] defaultValue:0ULL]
            length:[self unsignedArgument:[arguments objectForKey:@"length"] defaultValue:0U]
            baseAddress:(unsigned int)base
            cpuClass:[arguments objectForKey:@"cpu_class"]
            maxEdges:[self unsignedArgument:[arguments objectForKey:@"max_edges"] defaultValue:256U]];
    }

    if ([toolName isEqualToString:@"binary_lab_inspect_debug_material"])
        return [_binaryLabStaticEvidenceManager inspectDebugMaterialAtAbsolutePath:[arguments objectForKey:@"absolute_path"]
            maxBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"max_bytes"] defaultValue:(4U * 1024U * 1024U)]];

    if ([toolName isEqualToString:@"binary_lab_inspect_archive_package"]) {
        NSString *archivePath = [arguments objectForKey:@"absolute_path"];
        NSString *archiveExtension = ([[archivePath pathExtension] lowercaseString]);
        if ([archiveExtension isEqualToString:@"dmg"] ||
            [archiveExtension isEqualToString:@"sparseimage"] ||
            [archiveExtension isEqualToString:@"iso"]) {
            return [_binaryLabExternalEvidenceManager inspectReadOnlyDiskImageAtAbsolutePath:archivePath
                exactMember:[arguments objectForKey:@"exact_member"]
                maximumMemberBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"maximum_member_bytes"] defaultValue:(8U * 1024U * 1024U)]
                maxEntries:[self unsignedArgument:[arguments objectForKey:@"max_entries"] defaultValue:5000U]];
        }
        return [_binaryLabStaticEvidenceManager inspectArchivePackageAtAbsolutePath:archivePath
            exactMember:[arguments objectForKey:@"exact_member"]
            destinationRelativePath:[arguments objectForKey:@"destination_relative_path"]
            maximumTotalBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"maximum_total_bytes"] defaultValue:(16U * 1024U * 1024U)]
            maximumMemberBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"maximum_member_bytes"] defaultValue:(8U * 1024U * 1024U)]
            maxEntries:[self unsignedArgument:[arguments objectForKey:@"max_entries"] defaultValue:5000U]];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_dyld_load_topology"])
        return [_binaryLabStaticEvidenceManager analyzeDyldLoadTopologyAtAbsolutePath:[arguments objectForKey:@"absolute_path"]
            imagePath:[arguments objectForKey:@"image_path"]
            analysisMode:[arguments objectForKey:@"analysis_mode"]
            architecture:[arguments objectForKey:@"architecture"]
            dependencyRoots:[arguments objectForKey:@"dependency_roots"]
            maxDepth:[self unsignedArgument:[arguments objectForKey:@"max_depth"] defaultValue:8U]
            maxImages:[self unsignedArgument:[arguments objectForKey:@"max_images"] defaultValue:64U]
            maxSymbols:[self unsignedArgument:[arguments objectForKey:@"max_symbols"] defaultValue:20000U]];

    if ([toolName isEqualToString:@"binary_lab_analyze_execution_scope"])
        return [_binaryLabObservationManager analyzeExecutionScopeWithTraces:[arguments objectForKey:@"traces"]];

    if ([toolName isEqualToString:@"binary_lab_capture_web_evidence"] &&
        [[[[arguments objectForKey:@"research_scope_type"] description] uppercaseString] isEqualToString:@"MATERIAL_GAP"] &&
        !([[arguments objectForKey:@"research_scope_identifier"] isKindOfClass:[NSString class]] &&
          [[arguments objectForKey:@"research_scope_identifier"] length] > 0U))
        /* RC583 P1 (review L3): research_scope_identifier became optional for SOLUTION_SPACE (""); MATERIAL_GAP still needs its
         * GAP, as C02 required before RC583, so a capture that could never bind to its gap is refused here, not later. */
        return PCRefusalModel(@"OBSERVATION", @"PUBLIC_WEB_RESEARCH_SCOPE_IDENTIFIER_REQUIRED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"research_scope_type MATERIAL_GAP needs research_scope_identifier: the exact current retained GAP-* handle (use \"\" only with SOLUTION_SPACE).");

    if ([toolName isEqualToString:@"binary_lab_capture_web_evidence"])
        return [_binaryLabObservationManager captureWebEvidenceURL:[arguments objectForKey:@"url"]
            maxBytes:[self unsignedArgument:[arguments objectForKey:@"max_bytes"] defaultValue:65536U]
            sourceClass:[arguments objectForKey:@"source_class"]
            relevantClaimOrExtract:[arguments objectForKey:@"relevant_claim_or_extract"]
            scientificRelevance:[arguments objectForKey:@"scientific_relevance"]
            corroborationState:[arguments objectForKey:@"corroboration_state"]];

    if ([toolName isEqualToString:@"binary_lab_capture_runtime_observation"])
        return [_binaryLabObservationManager captureRuntimeObservationWithBackend:[arguments objectForKey:@"backend"]
            executablePath:[arguments objectForKey:@"executable_path"]
            sourcePath:[arguments objectForKey:@"source_path"]
            arguments:[arguments objectForKey:@"arguments"]
            diagnosticVariables:[arguments objectForKey:@"diagnostic_variables"]
            maxSeconds:[self unsignedArgument:[arguments objectForKey:@"max_seconds"] defaultValue:20U]
            admittedRoots:[_binaryLabExternalEvidenceManager managedMountPoints]];   /* Rev6 V1 (EX-01) */

    if ([toolName isEqualToString:@"binary_lab_inspect_core_dump"]) {
        NSDictionary *coreResult = [_debuggerManager inspectCoreDumpAtPath:[arguments objectForKey:@"core_path"]
            executablePath:[arguments objectForKey:@"executable_path"] taskIdentifier:_taskIdentifier];
        if (![[coreResult objectForKey:@"ok"] boolValue]) return coreResult;
        NSString *crashIdentifier = [coreResult objectForKey:@"crash_evidence_identifier"];
        NSMutableDictionary *classificationInput = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            (crashIdentifier != nil ? crashIdentifier : @""), @"crash_evidence_identifier",
            [NSNumber numberWithBool:NO], @"process_exited", [NSNumber numberWithBool:NO], @"target_execution_observed", [NSNumber numberWithInt:0], @"exit_status",
            [NSNumber numberWithBool:NO], @"terminated_by_signal", [NSNumber numberWithInt:0], @"signal_number",
            @"", @"expected_value", @"", @"observed_value", [NSNumber numberWithUnsignedInt:0U], @"value_width_bytes",
            [NSNumber numberWithBool:NO], @"instruction_requires_alignment", @"", @"effective_address",
            [NSNumber numberWithUnsignedInt:0U], @"required_alignment", nil];
        NSDictionary *classification = [_binaryLabObservationManager classifyPPCFailureObservation:classificationInput];
        NSMutableDictionary *combined = [NSMutableDictionary dictionaryWithDictionary:coreResult];
        if (classification != nil) [combined setObject:classification forKey:@"ppc_failure_evidence_classification"];
        return combined;
    }

    if ([toolName isEqualToString:@"binary_lab_classify_ppc_failure_observation"])
        return [_binaryLabObservationManager classifyPPCFailureObservation:arguments];

    if ([toolName isEqualToString:@"binary_lab_compare_environment_state"])
        return [_binaryLabObservationManager compareEnvironmentStateRoots:[arguments objectForKey:@"roots"]
            referenceIndex:[self unsignedArgument:[arguments objectForKey:@"reference_index"] defaultValue:0U]
            maxEntries:[self unsignedArgument:[arguments objectForKey:@"max_entries"] defaultValue:10000U]];

    if ([toolName isEqualToString:@"binary_lab_compare_cross_architecture_role"])
        return [_binaryLabStaticEvidenceManager compareCrossArchitectureRoleLeftPath:[arguments objectForKey:@"left_path"]
            rightPath:[arguments objectForKey:@"right_path"]];

    if ([toolName isEqualToString:@"binary_lab_capture_network_evidence"])
        return [_binaryLabObservationManager captureNetworkEvidenceWithMode:[arguments objectForKey:@"mode"]
            pcapAbsolutePath:[arguments objectForKey:@"pcap_absolute_path"]
            interface:[arguments objectForKey:@"interface"]
            targetHost:[arguments objectForKey:@"target_host"]
            maxPackets:[self unsignedArgument:[arguments objectForKey:@"max_packets"] defaultValue:1000U]
            userAuthorized:NO];

    if ([toolName isEqualToString:@"binary_lab_capture_hardware_profile"])
        return [_binaryLabObservationManager captureHardwareProfile];

    if ([toolName isEqualToString:@"binary_lab_analyze_concurrency_topology"])
        return [_binaryLabConcurrencyManager analyzeConcurrencyTopologyAtAbsolutePath:[arguments objectForKey:@"absolute_path"]
            maxBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"max_bytes"] defaultValue:(4U * 1024U * 1024U)]];

    if ([toolName isEqualToString:@"binary_lab_analyze_lock_order"])
        return [_binaryLabConcurrencyManager analyzeLockOrderEvents:[arguments objectForKey:@"events"]];

    if ([toolName isEqualToString:@"binary_lab_capture_concurrency_trace"])
        return [_binaryLabConcurrencyManager captureConcurrencyTraceAtAbsolutePath:[arguments objectForKey:@"absolute_path"]
            maxBytes:(unsigned long)[self unsignedArgument:[arguments objectForKey:@"max_bytes"] defaultValue:(4U * 1024U * 1024U)]];

    if ([toolName isEqualToString:@"binary_lab_analyze_mmio_dma_ordering"])
        return [_binaryLabConcurrencyManager analyzeMMIODMAOrderingWorking:[arguments objectForKey:@"working"]
            failing:[arguments objectForKey:@"failing"]];

    if ([toolName isEqualToString:@"binary_lab_model_check_interleavings"])
        return [_binaryLabConcurrencyManager modelCheckInterleavingsThreadOne:[arguments objectForKey:@"thread_one"]
            threadTwo:[arguments objectForKey:@"thread_two"]
            maxInterleavings:[self unsignedArgument:[arguments objectForKey:@"max_interleavings"] defaultValue:10000U]];

    if ([toolName isEqualToString:@"binary_lab_authoring_containment_status"])
        return [_binaryLabAutonomyManager authoringContainmentStatus];

    if ([toolName isEqualToString:@"binary_lab_mount_image"]) {
        NSString *path = [arguments objectForKey:@"absolute_path"];
        if (![path isKindOfClass:[NSString class]])
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"binary_lab_mount_image requires absolute_path."];
        return [_binaryLabExternalEvidenceManager mountReadOnlyImageAtAbsolutePath:path];
    }

    if ([toolName isEqualToString:@"binary_lab_unmount_image"]) {
        NSString *path = [arguments objectForKey:@"mount_path"];
        if (![path isKindOfClass:[NSString class]])
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"binary_lab_unmount_image requires mount_path."];
        return [_binaryLabExternalEvidenceManager unmountManagedPath:path];
    }

    if ([toolName isEqualToString:@"binary_lab_import_external"]) {
        NSString *path = [arguments objectForKey:@"absolute_path"];
        NSString *role = [arguments objectForKey:@"role"];
        if (![path isKindOfClass:[NSString class]] || ![role isKindOfClass:[NSString class]])
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"binary_lab_import_external requires absolute_path and role."];
        return [_binaryLabExternalEvidenceManager importAbsolutePath:path role:role sourceIdentity:identity];
    }

    if ([toolName isEqualToString:@"binary_lab_request_capability"])
        return [_binaryLabManager requestCapability:[arguments objectForKey:@"capability_name"]
            originGapIdentifier:[arguments objectForKey:@"origin_gap_id"]
            question:[arguments objectForKey:@"question"]
            currentToolGap:[arguments objectForKey:@"current_tool_gap"]
            requiredInputs:[arguments objectForKey:@"required_inputs"]
            requiredOutputs:[arguments objectForKey:@"required_outputs"]
            safetyConstraints:[arguments objectForKey:@"safety_constraints"]
            successOrFalsificationCriterion:[arguments objectForKey:@"success_or_falsification_criterion"]
            existingPrimitivesConsidered:[arguments objectForKey:@"existing_primitives_considered"]
            primitiveCompositionAttempted:[[arguments objectForKey:@"primitive_composition_attempted"] boolValue]
            compositionResult:[arguments objectForKey:@"composition_result"]
            implementationFeasibility:[arguments objectForKey:@"implementation_feasibility"]
            hasTargetObservationalComponent:[[arguments objectForKey:@"has_target_observational_component"] boolValue]
            targetObservationalFact:[arguments objectForKey:@"target_observational_fact"]
            targetObservationalEnvironment:[arguments objectForKey:@"target_observational_environment"]
            targetObservationalAcquisitionObjective:[arguments objectForKey:@"target_observational_acquisition_objective"]];

    if ([toolName isEqualToString:@"binary_lab_evidence_status"]) {
        id requestIdentifier=[arguments objectForKey:@"evidence_request_id"];
        if ([requestIdentifier isKindOfClass:[NSString class]] && [requestIdentifier length]==0U) requestIdentifier=nil;
        return [_binaryLabManager evidenceRequestStatusWithAbandonReason:nil requestIdentifier:requestIdentifier];
    }

    if ([toolName isEqualToString:@"binary_lab_withdraw_evidence_request"]) {
        return [_binaryLabManager withdrawEvidenceRequest:[arguments objectForKey:@"evidence_request_id"] reason:[arguments objectForKey:@"reason"]];
    }

    if ([toolName isEqualToString:@"binary_lab_request_user_test"]) {
        /* The declared user requirement this test is for: named by the model, or the only one. Anything else is ambiguous. */
        NSArray *openDeliverables=(_openPatchDeliverableIdentifiers!=nil ? _openPatchDeliverableIdentifiers : [NSArray array]);
        NSString *named=[arguments objectForKey:@"deliverable_id"];
        NSString *bound=nil;
        if ([named isKindOfClass:[NSString class]] && [named length]>0U) {
            if (![openDeliverables containsObject:named])
                return PCExecutorDeliverableBindingRefusal(@"deliverable_id does not name a declared user requirement of this task.");
            bound=named;
        } else if ([openDeliverables count]==1U) {
            bound=[openDeliverables objectAtIndex:0];
        } else if ([openDeliverables count]>1U) {
            return PCExecutorDeliverableBindingRefusal([NSString stringWithFormat:@"This task has %u declared user requirements; name the one this test is for with deliverable_id (%@).",(unsigned int)[openDeliverables count],[openDeliverables componentsJoinedByString:@", "]]);
        }
        [_binaryLabManager setPendingUserTestDeliverableIdentifier:bound];
        NSDictionary *requested=[_binaryLabManager requestUserTestForCandidate:[arguments objectForKey:@"candidate_name"]
            targetPath:[arguments objectForKey:@"target_path"]
            steps:[arguments objectForKey:@"steps"]
            filesChanged:[arguments objectForKey:@"files_changed"]
            summary:[arguments objectForKey:@"summary"]
            restartRequirement:[arguments objectForKey:@"restart_requirement"]
            restartKind:[arguments objectForKey:@"restart_kind"]
            successCriteria:[arguments objectForKey:@"success_criteria"]
            testContractIdentifier:[arguments objectForKey:@"test_contract_id"]
            expectedTargetSHA256:[arguments objectForKey:@"expected_target_sha256"]
            expectedOSBuild:[arguments objectForKey:@"expected_os_build"]
            expectedHardwareModel:[arguments objectForKey:@"expected_hardware_model"]
            operationContractSetID:[arguments objectForKey:@"operation_contract_set_id"]
            operationTarget:[arguments objectForKey:@"target"]
            operationEvidenceItems:[arguments objectForKey:@"evidence_items"]
            verifyCandidateAtTarget:[arguments objectForKey:@"verify_candidate_at_target"]
            reloadAction:[arguments objectForKey:@"reload_action"]
            notes:[arguments objectForKey:@"notes"]];
        [_binaryLabManager setPendingUserTestDeliverableIdentifier:nil];
        NSDictionary *requestPayload=([[requested objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [requested objectForKey:@"result"] : nil);
        id requestID=[requestPayload objectForKey:@"requestIdentifier"];
        if ([_testAttributionCallID length]>0U && [[requested objectForKey:@"ok"] isKindOfClass:[NSNumber class]] && [[requested objectForKey:@"ok"] boolValue] && [requestID isKindOfClass:[NSString class]] && [requestID hasPrefix:@"UTEST-"]) {
            [_testOwnerAttempt release];
            _testOwnerAttempt=[[NSDictionary alloc] initWithObjectsAndKeys:_testAttributionCallID,@"call_id",requestID,@"command_id",nil];
        }
        return requested;
    }

    if ([toolName isEqualToString:@"binary_lab_user_test_status"])
        return [_binaryLabManager userTestStatus];

    if ([toolName isEqualToString:@"binary_lab_record_user_test_result"]) {
        /* BL-12: the model route and the host's Resume capture cross the same Manager entry. */
        NSMutableDictionary *structured = [NSMutableDictionary dictionary];
        id requestIdentifier = [arguments objectForKey:@"request_id"];
        id evidencePaths = [arguments objectForKey:@"evidence_paths"];
        id observations = [arguments objectForKey:@"observations"];
        if (requestIdentifier != nil) [structured setObject:requestIdentifier forKey:@"request_id"];
        if ([arguments objectForKey:@"outcome"] != nil) [structured setObject:[arguments objectForKey:@"outcome"] forKey:@"outcome"];
        [structured setObject:([evidencePaths isKindOfClass:[NSArray class]] ? evidencePaths : [NSArray array]) forKey:@"evidence_files"];
        if (observations != nil) [structured setObject:observations forKey:@"note"];
        return [_binaryLabManager applyUserTestResult:structured];
    }

    if ([toolName isEqualToString:@"binary_lab_import"])
        return [_binaryLabManager importWorkspaceFile:[arguments objectForKey:@"path"]
                                                 role:[arguments objectForKey:@"role"] sourceIdentity:identity];

    if ([toolName isEqualToString:@"binary_lab_create_candidate"])
        return [_binaryLabManager createCandidateFromWorkspaceFile:[arguments objectForKey:@"path"]
                                                              name:[arguments objectForKey:@"candidate_name"]];

    if ([toolName isEqualToString:@"binary_lab_create_repair_candidate"])
        return [_binaryLabManager createRepairCandidateFromWorkspaceKext:[arguments objectForKey:@"path"]
            name:[arguments objectForKey:@"candidate_name"] transformationType:[arguments objectForKey:@"transformation_type"]
            libraryIdentifier:[arguments objectForKey:@"library_identifier"] libraryVersion:[arguments objectForKey:@"library_version"]
            binaryOffset:[self unsignedLongLongArgument:[arguments objectForKey:@"binary_offset"] defaultValue:0ULL]
            expectedHex:[arguments objectForKey:@"expected_hex"] replacementHex:[arguments objectForKey:@"replacement_hex"]
            evidenceReferences:[arguments objectForKey:@"evidence_refs"] rationale:[arguments objectForKey:@"rationale"]];

    if ([toolName isEqualToString:@"binary_lab_working_state"])
        return [_binaryLabManager workingStateForRelevantStateItemIdentifiers:[arguments objectForKey:@"relevant_state_item_ids"]];


    if ([toolName isEqualToString:@"binary_lab_create_framework"])
        return [_binaryLabManager createEpistemicFramework:[arguments objectForKey:@"question"]
            dimensions:[arguments objectForKey:@"dimensions"]
            evidenceReferences:[arguments objectForKey:@"evidence_refs"]
            reason:[arguments objectForKey:@"reason"]];

    if ([toolName isEqualToString:@"binary_lab_record_hypothesis_contract"])
        return [_binaryLabManager recordHypothesisContract:[arguments objectForKey:@"claim"]
            maturity:[arguments objectForKey:@"maturity"]
            predictions:[arguments objectForKey:@"predictions"]
            falsifiers:[arguments objectForKey:@"falsifiers"]
            openQuestions:[arguments objectForKey:@"open_questions"]
            evidenceReferences:[arguments objectForKey:@"evidence_refs"]
            originEvidenceReferences:[arguments objectForKey:@"origin_evidence_refs"]
            frameworkIdentifier:[arguments objectForKey:@"framework_id"]
            assessment:[arguments objectForKey:@"assessment"]
            reason:[arguments objectForKey:@"reason"]];

    if ([toolName isEqualToString:@"binary_lab_record_hypothesis_relation"])
        return [_binaryLabManager recordHypothesisRelation:[arguments objectForKey:@"source_hypothesis_id"]
            targetHypothesisIdentifier:[arguments objectForKey:@"target_hypothesis_id"]
            type:[arguments objectForKey:@"relation_type"]
            rationale:[arguments objectForKey:@"rationale"]
            evidenceReferences:[arguments objectForKey:@"evidence_refs"]
            supersedesRelationIdentifier:[arguments objectForKey:@"supersedes_relation_id"]];

    if ([toolName isEqualToString:@"binary_lab_record_evidence_interpretation"])
        return [_binaryLabManager recordEvidenceInterpretation:[arguments objectForKey:@"evidence_id"]
            frameworkIdentifier:[arguments objectForKey:@"framework_id"]
            effect:[arguments objectForKey:@"effect"]
            relevance:[arguments objectForKey:@"relevance"]
            affectedHypothesisIdentifiers:[arguments objectForKey:@"affected_hypothesis_ids"]
            rationale:[arguments objectForKey:@"rationale"]];

    if ([toolName isEqualToString:@"binary_lab_record_test_contract"])
        return [_binaryLabManager recordTestContract:[arguments objectForKey:@"title"]
            intent:[arguments objectForKey:@"intent"]
            purpose:[arguments objectForKey:@"purpose"]
            frameworkIdentifier:[arguments objectForKey:@"framework_id"]
            hypothesisIdentifiers:[arguments objectForKey:@"hypothesis_ids"]
            assumptions:[arguments objectForKey:@"assumptions"]
            expectedObservations:[arguments objectForKey:@"expected_observations"]
            materialChangeCriterion:[arguments objectForKey:@"material_change_criterion"]
            evidenceReferences:[arguments objectForKey:@"evidence_refs"]
            cost:[arguments objectForKey:@"cost"]
            risk:[arguments objectForKey:@"risk"]
            userIntervention:[arguments objectForKey:@"user_intervention"]];

    if ([toolName isEqualToString:@"binary_lab_revalidate_test_contract"])
        return [_binaryLabManager revalidateTestContract:[arguments objectForKey:@"test_id"]
            frameworkIdentifier:[arguments objectForKey:@"framework_id"]
            disposition:[arguments objectForKey:@"disposition"]
            rationale:[arguments objectForKey:@"rationale"]];

    if ([toolName isEqualToString:@"binary_lab_reconcile_investigation_breadth"]) {
        /* bounded-negative authority is live-frontier scoped. Rebind
         * every cited negative corpus before the ordinary GAP consumer runs;
         * a retained SEARCH_COVERAGE fingerprint is not a promise that the
         * filesystem remained unchanged after qualification. */
        NSArray *gaps=([arguments objectForKey:@"evidence_gaps"]!=nil ? [arguments objectForKey:@"evidence_gaps"] : [NSArray array]);
        NSMutableArray *negativeCandidateRefs=[NSMutableArray array];
        NSEnumerator *ge=([gaps isKindOfClass:[NSArray class]] ? [gaps objectEnumerator] : nil); NSDictionary *gap=nil;
        while((gap=[ge nextObject])!=nil) {
            if (![gap isKindOfClass:[NSDictionary class]]) continue;
            NSArray *refs=([[gap objectForKey:@"evidence_refs"] isKindOfClass:[NSArray class]] ? [gap objectForKey:@"evidence_refs"] : [NSArray array]);
            NSEnumerator *re=[refs objectEnumerator]; NSString *rid=nil;
            while((rid=[re nextObject])!=nil) if (![negativeCandidateRefs containsObject:rid]) [negativeCandidateRefs addObject:rid];
            NSDictionary *basis=([[gap objectForKey:@"resolution_basis"] isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
            refs=([[basis objectForKey:@"evidence_refs"] isKindOfClass:[NSArray class]] ? [basis objectForKey:@"evidence_refs"] : [NSArray array]);
            re=[refs objectEnumerator];
            while((rid=[re nextObject])!=nil) if (![negativeCandidateRefs containsObject:rid]) [negativeCandidateRefs addObject:rid];
        }
        /* G5C7 (D7), narrowed (SO-04 / C11): the references this call cites (and their premises) are revalidated; a changed corpus
         * withdraws its claim and refuses.  Other retained breadth is not seeded into the set: an unrelated stale corpus is not a
         * prerequisite of this call (Charter: unrelated optional records are not prerequisites). */
        NSArray *effectStart=PCExecutorNegativeSnapshot(_binaryLabManager); NSDictionary *withdrawalFailure=nil;
        NSArray *withdrawals=[self revalidateNegativeClaimCorporaForReferences:negativeCandidateRefs applyWithdrawals:YES failure:&withdrawalFailure];
        if (withdrawalFailure!=nil) return PCRefusalAddingKnownEffects(withdrawalFailure,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),YES);
        if ([withdrawals count]>0U) return [self negativeClaimCorpusChangedResultForWithdrawals:withdrawals effects:PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart)];
        /* A3 R3 (G1): a breadth commit no longer refreshes reconstruction exposure (no gap state participates in it) */
        return [_binaryLabManager reconcileInvestigationBreadth:[arguments objectForKey:@"source_coverage"]
            evidenceGaps:[arguments objectForKey:@"evidence_gaps"]
            dispositionStatements:[arguments objectForKey:@"disposition_statements"]   /* G5C14b R-C1 */
            reason:[arguments objectForKey:@"reason"]];
    }

    if ([toolName isEqualToString:@"binary_lab_qualify_verification_basis"]) {
        NSArray *refs=([arguments objectForKey:@"evidence_refs"]!=nil ? [arguments objectForKey:@"evidence_refs"] : [NSArray array]);
        BOOL validTop=([refs isKindOfClass:[NSArray class]] && [refs count]>0U);
        if (validTop) for (id ref in refs)
            if (![ref isKindOfClass:[NSString class]] || [[ref stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) { validTop=NO; break; }
        if (validTop) {
            NSMutableArray *merged=[NSMutableArray array];
            for (id ref in refs) if (![merged containsObject:ref]) [merged addObject:ref];
            id basis=[arguments objectForKey:@"verification_basis"];
            id concrete=([basis isKindOfClass:[NSDictionary class]] ? [basis objectForKey:@"concrete_evidence_refs"] : nil);
            if ([concrete isKindOfClass:[NSArray class]])
                for (id ref in concrete) if ([ref isKindOfClass:[NSString class]] && ![merged containsObject:ref]) [merged addObject:ref];
            refs=merged;
        }
        NSArray *effectStart=PCExecutorNegativeSnapshot(_binaryLabManager); NSDictionary *withdrawalFailure=nil;
        NSArray *withdrawals=[self revalidateNegativeClaimCorporaForReferences:refs applyWithdrawals:YES failure:&withdrawalFailure];
        if (withdrawalFailure!=nil) return PCRefusalAddingKnownEffects(withdrawalFailure,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),YES);
        if ([withdrawals count]>0U) return [self negativeClaimCorpusChangedResultForWithdrawals:withdrawals effects:PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart)];
        return [_binaryLabManager qualifyVerificationBasisForProposition:[arguments objectForKey:@"proposition"]
            claimScope:[arguments objectForKey:@"claim_scope"]
            validatorType:[arguments objectForKey:@"validator_type"]
            evidenceReferences:refs
            verificationBasis:[arguments objectForKey:@"verification_basis"]
            originGapIdentifier:[arguments objectForKey:@"origin_gap_id"]];
    }

    if ([toolName isEqualToString:@"binary_lab_record_state"])
        return [_binaryLabManager recordStateClaim:[arguments objectForKey:@"claim"]
                                          category:[arguments objectForKey:@"category"]
                                            status:[arguments objectForKey:@"status"]
                                        confidence:[arguments objectForKey:@"confidence"]
                                evidenceReferences:[arguments objectForKey:@"evidence_refs"]
                    dependencyStateItemIdentifiers:[arguments objectForKey:@"dependency_state_item_ids"]
                                        claimScope:[arguments objectForKey:@"claim_scope"]
                                     validatorType:[arguments objectForKey:@"validator_type"]
                                 verificationBasis:[arguments objectForKey:@"verification_basis"]
                                            reason:[arguments objectForKey:@"reason"]];

    if ([toolName isEqualToString:@"binary_lab_transition_state"])
        return [_binaryLabManager transitionStateItem:[arguments objectForKey:@"state_item_id"]
                                             toStatus:[arguments objectForKey:@"to_status"]
                                               reason:[arguments objectForKey:@"reason"]
                                   evidenceReferences:[arguments objectForKey:@"evidence_refs"]
                                  successorIdentifier:[arguments objectForKey:@"successor_state_item_id"]
                                 verificationBasis:[arguments objectForKey:@"verification_basis"]];

    if ([toolName isEqualToString:@"binary_lab_record_experiment"])
        return [_binaryLabManager recordExperiment:[arguments objectForKey:@"hypothesis_state_item_id"]
                                        environment:[arguments objectForKey:@"environment"]
                                            actions:[arguments objectForKey:@"actions"]
                                             result:[arguments objectForKey:@"result"]
                                         conclusion:[arguments objectForKey:@"conclusion"]
                                 evidenceReferences:[arguments objectForKey:@"evidence_refs"]];

    if ([toolName isEqualToString:@"binary_lab_check_pathway"])
        return [_binaryLabManager checkPathway:[arguments objectForKey:@"state_item_ids"]
                                proposedAction:[arguments objectForKey:@"proposed_action"]
                       reconsiderationRationale:[arguments objectForKey:@"reconsideration_rationale"]];

    if ([toolName isEqualToString:@"binary_lab_read_decompilation"]) {
        id first=[arguments objectForKey:@"start_line"], count=[arguments objectForKey:@"max_lines"];
        if (![first isKindOfClass:[NSNumber class]] || ![count isKindOfClass:[NSNumber class]] ||
            CFGetTypeID((CFTypeRef)first)==CFBooleanGetTypeID() || CFGetTypeID((CFTypeRef)count)==CFBooleanGetTypeID() ||
            CFNumberIsFloatType((CFNumberRef)first) || CFNumberIsFloatType((CFNumberRef)count) ||
            [first compare:[NSNumber numberWithInt:1]]==NSOrderedAscending || [first compare:[NSNumber numberWithInt:16777216]]==NSOrderedDescending ||
            [count compare:[NSNumber numberWithInt:1]]==NSOrderedAscending || [count compare:[NSNumber numberWithInt:200]]==NSOrderedDescending)
            return [self modelRefusal:@"BINARY_LAB_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"Use a 1-based integer start_line and max_lines between 1 and 200."];
        return [_binaryLabManager readPharosDecompilationEvidence:[arguments objectForKey:@"evidence_id"] function:[arguments objectForKey:@"function_request_id"]
                                                        startLine:[first unsignedIntegerValue] maxLines:[count unsignedIntegerValue]];
    }
    if ([toolName isEqualToString:@"binary_lab_read_ledger_item"])
        return [_binaryLabManager readLedgerItem:[arguments objectForKey:@"identifier"]];

    if ([toolName isEqualToString:@"binary_lab_invalidate_evidence"])
        return [_binaryLabManager invalidateEvidence:[arguments objectForKey:@"evidence_id"]
                                               reason:[arguments objectForKey:@"reason"]
                                   evidenceReferences:[arguments objectForKey:@"evidence_refs"]];

    if ([toolName isEqualToString:@"run_command"] && _agentCommandScope > 0)   /* Authority tiers: Medium and High */
        return [self containedRunCommandWithArguments:arguments];

    if ([toolName isEqualToString:@"run_command"]) {
        NSString *requestedExecutable = [arguments objectForKey:@"executable"];
        NSArray *commandArguments = [arguments objectForKey:@"arguments"];
        NSString *relativeCWD = [arguments objectForKey:@"working_directory"];
        NSString *resolved = [self resolvedToolchainExecutable:requestedExecutable];
        if ([resolved length] == 0) {
            NSDictionary *unavailable=PCToolchainUnavailable(requestedExecutable,[_workspace rootPath]);
            if (unavailable!=nil) return unavailable;
            return [self modelRefusal:@"COMMAND_EXECUTABLE_UNRESOLVED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"The requested toolchain executable could not be resolved on this Leopard system."];
        }

        NSString *cwdError = nil;
        PCWorkspaceReadCause cwdCause=PCWorkspaceReadUnknown;
        NSString *cwd = [self canonicalWorkspaceDirectoryForRelativePath:relativeCWD error:&cwdError cause:&cwdCause];
        if(cwd==nil && cwdCause!=PCWorkspaceReadInput) return ((cwdCause==PCWorkspaceReadEnvironment || cwdCause==PCWorkspaceReadHost) ? PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,cwdError,nil) : (cwdCause==PCWorkspaceReadUnknown ? PCRefusalUnknown(@"WORKSPACE",@"WORKSPACE_READ_REFUSED",cwdError) : [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE" facts:[NSDictionary dictionaryWithObject:toolName forKey:@"capability"] message:cwdError]));
        if (cwd == nil)
            return [self modelRefusal:@"COMMAND_WORKING_DIRECTORY_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:cwdError];

        return [_commandRunner runAgentExecutable:resolved
                                        arguments:(commandArguments != nil ? commandArguments : [NSArray array])
                                 currentDirectory:cwd callContext:_testExecutionCallContext];
    }

    if ([toolName isEqualToString:@"run_tests"])   /* G5C12 N-4: bound to the source state it tested */
        return [self resultByStampingChangeLedgerSourceState:[self executeTestAction:arguments]];

    if ([toolName isEqualToString:@"debug_status"])
        return [_debuggerManager debuggerStatusSummary];

    if ([toolName isEqualToString:@"debug_launch"]) {
        if (_runtimeManager != nil && [_runtimeManager isRunning])
            return [self modelRefusal:@"DEBUGGER_RUNTIME_ACTIVE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:@"Stop the ordinary Pantheon Code-managed runtime before launching the product under debugger control."];
        NSDictionary *debugBuildResult = [self buildResultForProductLaunch];
        return [_debuggerManager
            debugLaunchLatestBuiltProductWithTaskIdentifier:_taskIdentifier
                                                 buildResult:debugBuildResult];
    }

    if ([toolName isEqualToString:@"debug_attach"]) {
        id pidValue = [arguments objectForKey:@"pid"];
        if (![pidValue respondsToSelector:@selector(intValue)] || [pidValue intValue] <= 1)
            return [self modelRefusal:@"DEBUGGER_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"debug_attach requires a process identifier of 2 or more (pid 1, launchd, is never a target)."];
        return [_debuggerManager debugAttachToProcessIdentifier:[pidValue intValue]
                                                  taskIdentifier:_taskIdentifier];
    }

    if ([toolName isEqualToString:@"debug_set_breakpoint"]) {
        NSString *path = [arguments objectForKey:@"path"];
        id lineValue = [arguments objectForKey:@"line"];
        int signedLine = ([lineValue respondsToSelector:@selector(intValue)] ? [lineValue intValue] : 0);
        if (signedLine < 1 || signedLine > 10000000)
            return [self modelRefusal:@"DEBUGGER_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"debug_set_breakpoint line must be between 1 and 10000000."];
        return [_debuggerManager setBreakpointAtWorkspaceRelativePath:path
                                                                 line:(unsigned int)signedLine];
    }

    if ([toolName isEqualToString:@"debug_continue"])
        return [_debuggerManager continueExecution];

    if ([toolName isEqualToString:@"debug_step"]) {
        id kindValue = [arguments objectForKey:@"kind"];
        return [_debuggerManager stepExecutionWithKind:kindValue];
    }

    if ([toolName isEqualToString:@"debug_threads"])
        return [_debuggerManager threads];

    if ([toolName isEqualToString:@"debug_stack"])
        return [_debuggerManager stackFrames];

    if ([toolName isEqualToString:@"debug_select_frame"]) {
        id frameValue = [arguments objectForKey:@"frame"];
        int signedFrame = [frameValue intValue];
        if (signedFrame < 0 || signedFrame > 10000)
            return [self modelRefusal:@"DEBUGGER_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"debug_select_frame frame must be between 0 and 10000."];
        return [_debuggerManager selectFrame:(unsigned int)signedFrame];
    }

    if ([toolName isEqualToString:@"debug_read_locals"])
        return [_debuggerManager locals];

    if ([toolName isEqualToString:@"debug_read_arguments"])
        return [_debuggerManager arguments];

    if ([toolName isEqualToString:@"debug_read_memory"]) {
        id expressionValue = [arguments objectForKey:@"address_expression"];
        id byteCountValue = [arguments objectForKey:@"byte_count"];
        unsigned int byteCount = [byteCountValue unsignedIntValue];
        if (byteCount == 0U || byteCount > 256U)
            return [self modelRefusal:@"DEBUGGER_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:@"debug_read_memory byte_count must be between 1 and 256."];
        return [_debuggerManager readMemoryAtExpression:expressionValue byteCount:byteCount];
    }

    if ([toolName isEqualToString:@"debug_detach"])
        return [_debuggerManager detach];

    if ([toolName isEqualToString:@"launch_product"]) {
        NSDictionary *runtimeBuildResult = [self buildResultForProductLaunch];
        NSDictionary *attempt=[_buildManager lastBuildResult];
        NSDictionary *launched=[_runtimeManager launchLatestBuiltProductWithTaskIdentifier:_taskIdentifier buildResult:runtimeBuildResult];
        if (!_codingTask) return launched;
        launched=[_runtimeManager codingPresentationForRuntimeEnvelope:launched];
        NSDictionary *payload=[launched objectForKey:@"result"];
        if (![[launched objectForKey:@"ok"] boolValue] || ![payload isKindOfClass:[NSDictionary class]]) return launched;
        NSString *launchedID=[runtimeBuildResult objectForKey:@"build_identifier"], *attemptID=[attempt objectForKey:@"build_identifier"];
        BOOL latest=!([[attempt objectForKey:@"action"] isEqual:@"build"] && ![[attempt objectForKey:@"build_succeeded"] boolValue] && ![attemptID isEqual:launchedID]);
        NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:payload];
        if ([launchedID isKindOfClass:[NSString class]]) [view setObject:launchedID forKey:@"launched_build_identifier"];
        id recorded=[runtimeBuildResult objectForKey:@"recorded_at"];
        if (recorded!=nil) [view setObject:recorded forKey:@"launched_build_recorded_at"];
        [view setObject:[NSNumber numberWithBool:latest] forKey:@"launched_build_is_latest"];
        if (!latest) [view setObject:@"A newer build did not succeed; this is an older binary, not the current source." forKey:@"launched_build_warning"];
        NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:launched];
        [result setObject:view forKey:@"result"];
        return result;
    }

    if ([toolName isEqualToString:@"terminate_product"])
        return [_runtimeManager terminateProduct];

    if ([toolName isEqualToString:@"get_runtime_status"]) {
        NSDictionary *status=[_runtimeManager runtimeStatus];
        return (_codingTask ? [_runtimeManager codingPresentationForRuntimeEnvelope:status] : status);
    }

    if ([toolName isEqualToString:@"get_runtime_output"]) {
        unsigned int maxCharacters =
            [self unsignedArgument:
                [arguments objectForKey:@"max_characters"]
                      defaultValue:12000];

        if (maxCharacters < 1000)
            maxCharacters = 1000;
        if (maxCharacters > 60000)
            maxCharacters = 60000;

        return [_runtimeManager
            runtimeOutputWithMaximumCharacters:maxCharacters];
    }

    if ([toolName isEqualToString:@"build_project"])   /* G5C12 N-4: bound to the source state it built */
        return [self resultByStampingChangeLedgerSourceState:[self executeBuildAction:@"build" arguments:arguments]];

    if ([toolName isEqualToString:@"clean_project"])
        return [self executeBuildAction:@"clean" arguments:arguments];

    if ([toolName isEqualToString:@"get_build_diagnostics"]) {
        NSDictionary *last = [_buildManager lastBuildResult];
        if (last == nil)
            return [self buildModelRefusal:@"BUILD_RESULT_UNAVAILABLE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:@"No build has been run in this agent session yet."];

        NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            ([last objectForKey:@"build_succeeded"] != nil ? [last objectForKey:@"build_succeeded"] : [NSNumber numberWithBool:NO]), @"build_succeeded",
            ([last objectForKey:@"status"] != nil ? [last objectForKey:@"status"] : [NSNumber numberWithInt:-1]), @"status",
            ([last objectForKey:@"diagnostics"] != nil ? [last objectForKey:@"diagnostics"] : [NSArray array]), @"diagnostics",
            ([last objectForKey:@"diagnostic_count"] != nil ? [last objectForKey:@"diagnostic_count"] : [NSNumber numberWithInt:0]), @"diagnostic_count",
            ([last objectForKey:@"error_count"] != nil ? [last objectForKey:@"error_count"] : [NSNumber numberWithInt:0]), @"error_count",
            ([last objectForKey:@"warning_count"] != nil ? [last objectForKey:@"warning_count"] : [NSNumber numberWithInt:0]), @"warning_count",
            ([last objectForKey:@"project"] != nil ? [last objectForKey:@"project"] : @""), @"project",
            ([last objectForKey:@"configuration"] != nil ? [last objectForKey:@"configuration"] : @"Debug"), @"configuration",
            nil];
        PCToolCopyBuildQualifications(payload,last);

        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            @"get_build_diagnostics", @"action",
            payload, @"result",
            nil];
    }

    if ([toolName isEqualToString:@"check_file"])   /* Development only: syntax-only, writes nothing */
        return [self developmentCheckFile:arguments];
    if ([toolName isEqualToString:@"report_problems"])   /* Development only: records the model's findings; writes no source */
        return [self developmentReportProblems:arguments];

    if ([toolName isEqualToString:@"get_build_log"]) {
        NSDictionary *last = [_buildManager lastBuildResult];
        if (last == nil)
            return [self buildModelRefusal:@"BUILD_RESULT_UNAVAILABLE" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_MODEL_OBLIGATION message:@"No build has been run in this agent session yet."];

        unsigned int maxBytes =
            [self unsignedArgument:[arguments objectForKey:@"max_bytes"]
                      defaultValue:65536];

        if (maxBytes > 262144)
            maxBytes = 262144;

        BOOL truncated = NO;
        NSString *log = [_buildManager buildLogForResult:last maxBytes:maxBytes truncated:&truncated];
        if (log == nil)
            return [self buildHostFault:@"BUILD_HOST_OPERATION_FAILED" invariant:@"BUILD_LOG_READ_HOLDS" message:@"The retained build log could not be read."];

        NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            log, @"content",
            [NSNumber numberWithUnsignedInt:(unsigned int)[log length]], @"characters_returned",
            [NSNumber numberWithBool:truncated], @"truncated_from_start",
            ([last objectForKey:@"log_path"] != nil ? [last objectForKey:@"log_path"] : @""), @"retained_log_path",
            nil];
        PCToolCopyBuildQualifications(payload,last);

        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            @"get_build_log", @"action",
            payload, @"result",
            nil];
    }

    if ([toolName isEqualToString:@"environment_info"] ||
        [toolName isEqualToString:@"discover_build_system"] ||
        [toolName isEqualToString:@"workspace_info"] ||
        [toolName isEqualToString:@"list_directory"] ||
        [toolName isEqualToString:@"file_info"] ||
        [toolName isEqualToString:@"list_task_changes"] ||
        [toolName isEqualToString:@"search_text"] ||
        [toolName isEqualToString:@"find_symbol"] ||
        [toolName isEqualToString:@"read_file"] ||
        [toolName isEqualToString:@"read_file_range"]) {
        /* inside the agent call's own scope (one outermost opening per model call) */
        return [self dispatchReadOnlyToolNamed:toolName arguments:arguments];
    }

    if ([toolName isEqualToString:@"create_file"]) {   /* 13 Dec (Astra F1): Development only, as the authority row says */
        NSString *relative=[arguments objectForKey:@"path"], *content=[arguments objectForKey:@"content"], *root=[_workspace rootPath];
        if (!_codingTask) return PCDevRefusal(@"create_file is a Development tool.");
        char rootBytes[PATH_MAX];
        if (realpath([root fileSystemRepresentation],rootBytes)!=NULL) root=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:rootBytes length:strlen(rootBytes)];
        NSDictionary *policy=[_policyEngine decisionForAgentToolNamed:toolName arguments:arguments allowWrites:_agentWritesAuthorized cancellationRequested:NO];
        if (![[policy objectForKey:@"allowed"] boolValue]) return policy;
        NSString *canonical=(PCLedgerRelativePathLexicallySafe(relative) ? PCLedgerResolvedWorkspacePath(root,relative) : nil);
        if (canonical==nil || ![content isKindOfClass:[NSString class]] || [relative hasSuffix:@".pantheon-code-created-file"])
            return PCRefusalModel(@"FILE_TRANSACTION",@"PATCH_PATH_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"create_file requires a workspace-relative path and text content.");
        struct stat st;
        if (lstat([canonical fileSystemRepresentation],&st)==0 || errno!=ENOENT)
            return PCRefusalModel(@"FILE_TRANSACTION",@"PATCH_PATH_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"The requested file already exists or cannot be established absent.");
        NSError *taskError=nil; NSArray *taskRecords=nil;
        if (![self ensureChangeTask:&taskError newlyCreatedRecords:&taskRecords]) return [self changeFailureResultForCapability:toolName error:taskError];
        NSMutableArray *effects=[NSMutableArray arrayWithArray:(taskRecords?:[NSArray array])];
        NSError *reconcileError=nil; NSDictionary *reconciled=[_changeLedger reconcilePendingEdits:&reconcileError];
        if (reconciled==nil) return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:reconcileError],effects,NO);
        for (id record in [reconciled objectForKey:@"mutation_records"]) if (![effects containsObject:record]) [effects addObject:record];
        NSString *parent=[canonical stringByDeletingLastPathComponent], *current=root;
        NSString *relativeParent=[relative stringByDeletingLastPathComponent];
        if (![relativeParent isEqual:@"."]) for (NSString *component in [relativeParent pathComponents]) {
            current=[current stringByAppendingPathComponent:component];
            if (lstat([current fileSystemRepresentation],&st)!=0) {
                if (errno!=ENOENT) return PCRefusalAddingKnownEffects(PCRefusalEnvironment(@"FILE_TRANSACTION",@"PATCH_WRITE_FAILED",PC_DISP_CAPABILITY_ADMISSIBILITY,@"A parent directory could not be inspected.",nil),effects,NO);
                pc_mj_labelled_enter(); int made=mkdir([current fileSystemRepresentation],0755); if(made==0) pc_mj_note(PC_MJ_WRITE,[current fileSystemRepresentation]); pc_mj_labelled_leave();
                if (made!=0) return PCRefusalAddingKnownEffects(PCRefusalEnvironment(@"FILE_TRANSACTION",@"PATCH_WRITE_FAILED",PC_DISP_CAPABILITY_ADMISSIBILITY,@"A parent directory could not be created.",nil),effects,NO);
                [effects addObject:current];
                if (lstat([current fileSystemRepresentation],&st)!=0) return PCRefusalAddingKnownEffects(PCRefusalHost(@"FILE_TRANSACTION",@"PATCH_HOST_OPERATION_FAILED",@"CHANGE_ERROR_DOMAIN_KNOWN",nil,@"The created parent directory could not be confirmed."),effects,NO);
                if (pc_df_sync_parent_directory([current fileSystemRepresentation])!=0) return PCRefusalAddingKnownEffects(PCRefusalHost(@"FILE_TRANSACTION",@"PATCH_HOST_OPERATION_FAILED",@"CHANGE_ERROR_DOMAIN_KNOWN",nil,@"The created parent directory could not be made durable."),effects,NO);
            }
            if (!S_ISDIR(st.st_mode)) return PCRefusalAddingKnownEffects(PCRefusalModel(@"FILE_TRANSACTION",@"PATCH_PATH_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"A parent path is not a real directory."),effects,NO);
        }
        if (![parent isEqual:current] || ![PCLedgerResolvedWorkspacePath(root,relative) isEqual:canonical])
            return PCRefusalAddingKnownEffects(PCRefusalHost(@"FILE_TRANSACTION",@"PATCH_HOST_OPERATION_FAILED",@"CHANGE_ERROR_DOMAIN_KNOWN",nil,@"The workspace path changed before creation."),effects,NO);
        NSError *writeError=nil; NSDictionary *created=[PCFileTransaction createTextFileAtPath:canonical content:content ledger:_changeLedger error:&writeError];
        if (created==nil) return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:writeError],effects,NO);
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"create_file",@"action",created,@"result",reconciled,@"pending_edit_reconciliation",nil];
    }

    if ([toolName isEqualToString:@"add_file_to_project"]) {   /* Development only: one apply_patch of project.pbxproj */
        NSDictionary *projectRefusal=nil, *projectPatch=[self developmentProjectPatchForArguments:arguments refusal:&projectRefusal];
        if (projectPatch==nil) return projectRefusal;
        toolName=@"apply_patch"; arguments=projectPatch;   /* same policy, transaction, Change Ledger record and revert as apply_patch */
    }

    if ([toolName isEqualToString:@"apply_patch"]) {
        NSString *relativePath = [arguments objectForKey:@"path"];

        /*
         * Execution-edge defense in depth. The orchestrator normally runs
         * the full policy first. The executor independently rechecks
         * invariants intrinsic to apply_patch itself.
         */
        NSDictionary *patchPolicy =
            [_policyEngine decisionForAgentToolNamed:toolName
                                           arguments:arguments
                                         allowWrites:_agentWritesAuthorized
                               cancellationRequested:NO];

        if (![[patchPolicy objectForKey:@"allowed"] boolValue]) {
            /* G5C16 R3: the policy decision carries its own declaration (provenance A.2 PCPolicyEngine row): a declared
             * decision is propagated unchanged; the execution-edge recheck of apply_patch is otherwise the model's choice
             * of a write the task does not authorise (POLICY_WRITE_NOT_AUTHORIZED, MODEL_CHOICE, 6). */
            NSString *policyCode = ([[patchPolicy objectForKey:@"code"] isKindOfClass:[NSString class]]
                ? [patchPolicy objectForKey:@"code"] : @"POLICY_WRITE_NOT_AUTHORIZED");
            NSString *policyMessage = ([[patchPolicy objectForKey:@"message"] isKindOfClass:[NSString class]]
                ? [patchPolicy objectForKey:@"message"] : @"Action denied by policy.");
            NSDictionary *denied;
            if (PCRefusalDeclarationIsComplete(patchPolicy, NULL))
                denied = patchPolicy;
            else
                denied = PCRefusalModel(@"TOOL_EXECUTOR", @"POLICY_WRITE_NOT_AUTHORIZED", PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY, policyMessage);   /* the engine's own code travels as policy_code (G1: a finite literal) */
            return PCRefusalWithExtras(denied, [NSDictionary dictionaryWithObjectsAndKeys:policyCode, @"policy_code", nil]);
        }

        NSString *expectedSHA256 =
            [arguments objectForKey:@"expected_sha256"];
        NSString *oldText = [arguments objectForKey:@"old_text"];
        NSString *newText = [arguments objectForKey:@"new_text"];


        NSString *pathError = nil;
        PCWorkspaceReadCause pathCause=PCWorkspaceReadUnknown;
        NSString *canonical = [self canonicalExistingWorkspacePathForRelativePath:relativePath error:&pathError cause:&pathCause];
        if(canonical==nil && pathCause!=PCWorkspaceReadInput) return ((pathCause==PCWorkspaceReadEnvironment || pathCause==PCWorkspaceReadHost) ? PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,pathError,nil) : (pathCause==PCWorkspaceReadUnknown ? PCRefusalUnknown(@"WORKSPACE",@"WORKSPACE_READ_REFUSED",pathError) : [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE" facts:[NSDictionary dictionaryWithObject:toolName forKey:@"capability"] message:pathError]));

        if (canonical == nil)
            return [self modelRefusal:@"PATCH_PATH_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION message:pathError];

        NSError *taskError = nil;
        NSArray *taskCreationRecords = nil;

        if (![self ensureChangeTask:&taskError newlyCreatedRecords:&taskCreationRecords])
            return [self changeFailureResultForCapability:toolName error:taskError];

        NSError *reconcileError = nil;
        NSDictionary *reconciled = [_changeLedger reconcilePendingEdits:&reconcileError];
        if (reconciled == nil)
            return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:reconcileError],(taskCreationRecords?:[NSArray array]),NO);

        NSError *transactionError = nil;
        NSDictionary *result =
            [PCFileTransaction applyTextPatchAtPath:canonical
                                          expectedSHA256:expectedSHA256
                                                 oldText:oldText
                                                 newText:newText
                                                  ledger:_changeLedger
                                                   error:&transactionError];

        if (result == nil) {
            NSMutableArray *prior=[NSMutableArray arrayWithArray:(taskCreationRecords?:[NSArray array])];
            for (id record in [reconciled objectForKey:@"mutation_records"]) if (![prior containsObject:record]) [prior addObject:record];
            return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:transactionError],prior,NO);
        }

        return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:YES], @"ok",
                @"apply_patch", @"action",
                result, @"result",
                reconciled, @"pending_edit_reconciliation",
                nil];
    }

    if ([toolName isEqualToString:@"revert_last_edit"]) {
        if (_changeLedger == nil ||
            [_changeLedger currentTaskPath] == nil) {
            return [self modelRefusal:@"REVERT_NOTHING_TO_REVERT" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_SCIENTIFIC message:@"There is no current agent task with an edit to revert."];
        }

        NSError *reconcileError = nil;
        NSDictionary *reconciled=[_changeLedger reconcilePendingEdits:&reconcileError];
        if (reconciled == nil)
            return [self changeFailureResultForCapability:toolName error:reconcileError];

        NSError *revertError = nil;

        if (![_changeLedger revertLastEdit:&revertError])
            return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:revertError],([reconciled objectForKey:@"mutation_records"]?:[NSArray array]),NO);

        return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:YES], @"ok",
                @"revert_last_edit", @"action",
                @"The most recent active agent edit was restored from its retained copy.",
                    @"message",
                nil];
    }

    if ([toolName isEqualToString:@"revert_file"]) {
        if (_changeLedger == nil ||
            [_changeLedger currentTaskPath] == nil) {
            return [self modelRefusal:@"REVERT_NOTHING_TO_REVERT" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_SCIENTIFIC message:@"There is no current agent task to revert."];
        }

        NSString *relativePath = [arguments objectForKey:@"path"];

        if (![relativePath isKindOfClass:[NSString class]] ||
            [relativePath length] == 0 ||
            [relativePath hasPrefix:@"/"]) {
            return [self modelRefusal:@"REVERT_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"revert_file requires a workspace-relative path."];
        }
        /* G5C16 B-17 (provenance B.1): the ledger's own lexical predicate (exported, not copied), before any reconciliation */
        if (!PCLedgerRelativePathLexicallySafe(relativePath))
            return [self modelRefusal:@"REVERT_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"revert_file requires a normalised workspace-relative path (no ./ or .. components)."];
        /* G5C16 B-18: the CALLER-supplied path resolving outside the workspace through a symbolic link is the model's input;
         * the ledger's error 37 stays reachable only for retained paths (a host invariant there). */
        if (!PCLedgerRelativePathResolvesInsideWorkspace([_changeLedger workspaceRoot], relativePath))
            return PCRefusalWithExtras([self modelRefusal:@"REVERT_ARGUMENT_INVALID" provenance:PC_PROV_MODEL_INPUT
                                               disposition:PC_DISP_MODEL_OBLIGATION
                                                   message:@"The path resolves outside the workspace through a symbolic link."],
                                       [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"resolves_outside_workspace", nil]);

        NSError *reconcileError = nil;
        NSDictionary *reconciled=[_changeLedger reconcilePendingEdits:&reconcileError];
        if (reconciled == nil)
            return [self changeFailureResultForCapability:toolName error:reconcileError];

        NSError *revertError = nil;

        if (![_changeLedger revertFileAtRelativePath:relativePath
                                               error:&revertError]) {
            return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:revertError],([reconciled objectForKey:@"mutation_records"]?:[NSArray array]),NO);
        }

        return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:YES], @"ok",
                @"revert_file", @"action",
                relativePath, @"path",
                @"The file was restored to its task-start retained state.",
                    @"message",
                nil];
    }

    if ([toolName isEqualToString:@"revert_task"]) {
        if (_changeLedger == nil ||
            [_changeLedger currentTaskPath] == nil) {
            return [self modelRefusal:@"REVERT_NOTHING_TO_REVERT" provenance:PC_PROV_MODEL_CHOICE disposition:PC_DISP_SCIENTIFIC message:@"There is no current agent task to revert."];
        }

        NSError *reconcileError = nil;
        NSDictionary *reconciled=[_changeLedger reconcilePendingEdits:&reconcileError];
        if (reconciled == nil)
            return [self changeFailureResultForCapability:toolName error:reconcileError];

        NSError *revertError = nil;

        if (![_changeLedger revertCurrentTask:&revertError])
            return PCRefusalAddingKnownEffects([self changeFailureResultForCapability:toolName error:revertError],([reconciled objectForKey:@"mutation_records"]?:[NSArray array]),NO);

        return [NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithBool:YES], @"ok",
                @"revert_task", @"action",
                @"All files touched by the current agent task were restored to task-start state.",
                    @"message",
                nil];
    }

    /* G5C16 PD-4: an admitted (offered) name with no dispatch route is a host dispatch-table invariant */
    return [self hostFault:@"CAPABILITY_DISPATCH_MISSING" invariant:@"CAPABILITY_DISPATCH_PRESENT"
                     facts:[NSDictionary dictionaryWithObjectsAndKeys:toolName, @"capability", @"AGENT_DISPATCH", @"stage", nil]
                   message:[NSString stringWithFormat:@"Tool '%@' is not available to the agent.", toolName]];
}

/* The gateway checks the manager's applicability predicate before entering this
 * boundary; the manager also checks it for its other callers. Retention runs
 * in its own scope and a missing result or owner outcome fails closed. */
- (NSDictionary *)recordBinaryLabEvidenceForToolName:(NSString *)toolName
                                           arguments:(NSDictionary *)arguments
                                              result:(NSDictionary *)result
{
    NSDictionary *recorded, *left;
    PCScopeToken token;
    if (![result isKindOfClass:[NSDictionary class]])
        return [self hostFault:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED" invariant:@"EVIDENCE_RETENTION_OUTCOME_MISSING"
                         facts:[NSDictionary dictionaryWithObject:@"TOOL_RESULT" forKey:@"stage"]
                       message:@"The tool result was unavailable for evidence retention; the result was withheld."];
    /* Binary Lab evidence exists only inside an engaged investigation. Ordinary task tools must keep their usable result
     * without fabricating an investigation evidence record; once engaged, missing manager/retention remains fail-closed. */
    if (!_binaryLabEngagedForTask)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"ok", @"NOT_APPLICABLE", @"retention", nil];
    if (_binaryLabManager == nil)
        return [self hostFault:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED" invariant:@"EVIDENCE_TOOL_ONLY_WHEN_ENGAGED"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:
                                   ([toolName isKindOfClass:[NSString class]] ? toolName : @""), @"capability",
                                   [NSNumber numberWithBool:(_binaryLabManager != nil)], @"manager_present",
                                   [NSNumber numberWithBool:_binaryLabEngagedForTask], @"engaged", nil]
                       message:@"Binary Lab evidence retention is required for this result but no investigation is engaged; the result was withheld."];
    token = [self enterScientificCommitScope];
    @try {
    [_binaryLabManager recordOwnerMutationResult:nil callContext:[_directCurrencyAdapter currentCallContext]];
    recorded = [_binaryLabManager recordAgentToolEvidence:toolName
                                                arguments:arguments
                                                   result:result];
    } @finally { [_binaryLabManager recordOwnerMutationResult:nil callContext:nil]; }
    left = [self leaveScientificCommitScope:token];
    if ([[left objectForKey:@"scope_unbalanced"] boolValue]) return [self scopeUnbalancedResult:left capability:toolName token:token];
    if (![recorded isKindOfClass:[NSDictionary class]])   /* a missing or malformed owner outcome cannot establish retention */
        return PCToolResultWithScientificCommit([self hostFault:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED" invariant:@"EVIDENCE_RETENTION_OUTCOME_MISSING"
                         facts:[NSDictionary dictionaryWithObjectsAndKeys:
                                   ([toolName isKindOfClass:[NSString class]] ? toolName : @""), @"capability", nil]
                      mutation:PC_MUT_UNKNOWN   /* The owner ran; its complete outcome is unknown. */
                       message:@"Binary Lab evidence retention returned no outcome; the result was withheld."], left);
    return PCToolResultWithScientificCommit(recorded, left);
}

/* ---- Contract 03 host entries ---- */

- (NSString *)hostOpenInvestigationForLineageWithTitle:(NSString *)title mode:(NSString *)mode lineageIdentifier:(NSString *)lineageIdentifier error:(NSString **)error
{
    NSDictionary *result;
    NSString *scope;
    _binaryLabHostOpenMutation = PC_MUT_NONE;   /* SP3 item 4 */
    if (_binaryLabManager == nil) {
        if (error != NULL) *error = @"Binary Lab is unavailable.";
        return nil;
    }
    /* BL-10: the one investigation of the lineage; the mode is fixed by S1 and the model has no say in it. */
    result = [_binaryLabManager beginInvestigationWithTitle:title mode:mode lineageIdentifier:lineageIdentifier];
    scope = [_binaryLabManager activeInvestigationIdentifier];
    if (![[result objectForKey:@"ok"] boolValue] || [scope length] == 0U) {
        {   /* SP3 item 4: the refusal's own declaration (NONE / ROLLED_BACK with proof / UNKNOWN); an undeclared result is UNKNOWN, never NONE */
            int declared = PCRefusalMutationOf(result);
            _binaryLabHostOpenMutation = (declared == PC_MUT_NONE || declared == PC_MUT_ROLLED_BACK ? declared : PC_MUT_UNKNOWN);
        }
        NSString *message = [result objectForKey:@"error"];
        if (error != NULL)
            *error = ([message isKindOfClass:[NSString class]] && [message length] > 0U
                ? message : @"The Binary Lab investigation could not be opened.");
        return nil;
    }
    _binaryLabEngagedForTask = YES;
    [_binaryLabExternalEvidenceManager configureSearchMemoryForScopeIdentifier:scope];
    return scope;
}

- (BOOL)binaryLabRetireAbandonedInvestigation:(NSString *)investigationIdentifier lineageIdentifier:(NSString *)lineageIdentifier error:(NSString **)error
{
    NSDictionary *result;
    if (_binaryLabManager == nil) {
        if (error != NULL) *error = @"Binary Lab is unavailable.";
        return NO;
    }
    result = [_binaryLabManager retireAbandonedInvestigationWithIdentifier:investigationIdentifier lineageIdentifier:lineageIdentifier];
    if ([[result objectForKey:@"ok"] boolValue]) return YES;
    if (error != NULL) *error = ([[result objectForKey:@"error"] isKindOfClass:[NSString class]] ? [result objectForKey:@"error"]
                                 : @"The abandoned investigation could not be retired.");
    return NO;
}

- (BOOL)binaryLabResumeLocalAccess:(NSString **)reason
{
    if (!_binaryLabEngagedForTask) return YES;
    if (_binaryLabManager == nil) { if (reason != NULL) *reason = @"BINARY_LAB_OWNER_UNAVAILABLE"; return NO; }
    if ([[_binaryLabManager activeInvestigationIdentifier] length] == 0U) { if (reason != NULL) *reason = @"BINARY_LAB_INVESTIGATION_UNAVAILABLE"; return NO; }
    return [_binaryLabInvestigationIntentLayer resumeLocalAccessForOpenTransactions:reason];
}

- (NSDictionary *)binaryLabApplyReturnedEvidenceIntake
{
    NSDictionary *result;
    if (!_binaryLabEngagedForTask)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"ok",
            [NSNumber numberWithBool:NO], @"applied", @"NOT_APPLICABLE", @"state", nil];
    if (_binaryLabManager == nil || [[_binaryLabManager activeInvestigationIdentifier] length] == 0U)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"ok",
            [NSNumber numberWithBool:NO], @"applied", @"BINARY_LAB_OWNER_UNAVAILABLE", @"code",
            @"The engaged Binary Lab owner is unavailable; returned evidence intake could not be established.", @"error", nil];
    {
        PCScopeToken token = [self enterScientificCommitScope];
        NSDictionary *left;
        result = [_binaryLabManager applyReturnedEvidenceIntake];
        left = [self leaveScientificCommitScope:token];
        if ([[left objectForKey:@"scope_unbalanced"] boolValue])
            return [self scopeUnbalancedResult:left capability:@"binary_lab_import_returned_evidence" token:token];
        return PCToolResultWithScientificCommit(result, left);
    }
}

- (NSString *)binaryLabDependencyOwnerStateForKind:(NSString *)kind ownerReference:(NSString *)ownerReference
{
    if (![kind isKindOfClass:[NSString class]] || ![ownerReference isKindOfClass:[NSString class]] || [ownerReference length] == 0U)
        return @"UNKNOWN";
    if ([kind isEqualToString:@"LOCAL_ACCESS"])
        return [_binaryLabInvestigationIntentLayer dependencyOwnerStateForLocalAccessReference:ownerReference];
    if ([kind isEqualToString:@"EXTERNAL_EVIDENCE"] || [kind isEqualToString:@"USER_TEST"])
        return (_binaryLabManager != nil ? [_binaryLabManager dependencyOwnerStateForKind:kind ownerReference:ownerReference] : @"UNKNOWN");
    return @"UNKNOWN";
}

/* S4 owner receipts: passthroughs only (no composition here).  @"" is "the owner gave nothing" and the caller treats it as UNAVAILABLE. */
- (NSString *)binaryLabDependencyReceiptForKind:(NSString *)kind ownerReference:(NSString *)ownerReference
{
    if (![kind isKindOfClass:[NSString class]] || ![ownerReference isKindOfClass:[NSString class]] || [ownerReference length] == 0U) return @"";
    if ([kind isEqualToString:@"LOCAL_ACCESS"])
        return (_binaryLabInvestigationIntentLayer != nil ? [_binaryLabInvestigationIntentLayer dependencyReceiptForLocalAccessReference:ownerReference] : @"");
    if ([kind isEqualToString:@"EXTERNAL_EVIDENCE"] || [kind isEqualToString:@"USER_TEST"])
        return (_binaryLabManager != nil ? [_binaryLabManager dependencyReceiptForKind:kind ownerReference:ownerReference] : @"");
    return @"";
}

- (NSString *)binaryLabLatestLicenceReceiptForSubject:(NSString *)subject
{
    return (_binaryLabExternalEvidenceManager != nil ? [_binaryLabExternalEvidenceManager latestLicenceReceiptForSubject:subject] : @"");
}




- (NSDictionary *)binaryLabUserTestObservationContext
{
    return (_binaryLabManager != nil ? [_binaryLabManager userTestObservationContext] : nil);
}

- (NSDictionary *)binaryLabScientificCorrectionContinuityCue
{
    return (_binaryLabManager != nil ? [_binaryLabManager scientificCorrectionContinuityCue] : nil);
}

- (NSDictionary *)binaryLabApplyUserTestResult:(NSDictionary *)structuredResult
{
    NSDictionary *result, *left;
    PCScopeToken token;
    if (_binaryLabManager == nil)
        return [self hostFault:@"BINARY_LAB_HOST_OPERATION_FAILED" invariant:@"BINARY_LAB_UNAVAILABLE_HOLDS" facts:nil
                       message:@"Binary Lab is unavailable."];
    token = [self enterScientificCommitScope];
    result = [_binaryLabManager applyHostCapturedUserTestResult:structuredResult];   /* G5C14b R-D4: the host's Resume capture */
    left = [self leaveScientificCommitScope:token];
    if ([[left objectForKey:@"scope_unbalanced"] boolValue])
        return [self scopeUnbalancedResult:left capability:@"binary_lab_record_user_test_result" token:token];
    return PCToolResultWithScientificCommit(result, left);
}

- (NSDictionary *)contextualTerminalObservation:(NSDictionary *)terminal
{
    NSDictionary *payload=[[terminal objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [terminal objectForKey:@"result"] : nil;
    NSString *outcome=[payload objectForKey:@"outcome"];
    NSDictionary *conclusion=[payload objectForKey:@"conclusion"];
    if (![outcome isKindOfClass:[NSString class]] || [outcome isEqualToString:@"NONE"]) return terminal;
    NSMutableArray *references=[NSMutableArray arrayWithArray:[_binaryLabManager conclusionEvidenceReferences:[conclusion objectForKey:@"evidence"] contextOnly:YES]];
    for (NSString *ref in [_binaryLabManager conclusionEvidenceReferences:[conclusion objectForKey:@"evidence"] contextOnly:NO]) if (![references containsObject:ref]) [references addObject:ref];
    NSArray *observations=[self revalidateNegativeClaimCorporaForReferences:references applyWithdrawals:NO];
    if ([observations count]>0U) {
        NSMutableDictionary *copy=[NSMutableDictionary dictionaryWithDictionary:terminal];
        NSMutableDictionary *current=[NSMutableDictionary dictionaryWithDictionary:payload];
        [current setObject:observations forKey:@"corpusRevalidationCurrent"];
        [current setObject:@"Current corpus observations are information; they do not establish scientific sufficiency or completion." forKey:@"corpusRevalidationCurrentNote"];
        NSMutableDictionary *currentConclusion=[NSMutableDictionary dictionaryWithDictionary:conclusion];
        NSMutableArray *citations=[NSMutableArray array];
        for (NSDictionary *sourceCitation in [conclusion objectForKey:@"evidence"]) {
            NSMutableDictionary *citation=[NSMutableDictionary dictionaryWithDictionary:sourceCitation];
            if ([_binaryLabManager corpusObservations:observations mayAffectEvidenceIdentifier:[citation objectForKey:@"evidence_id"]]) {
                [citation setObject:@"CURRENT_AUTHORITY_NOT_ESTABLISHED" forKey:@"evidence_currentness_current"];
                [citation setObject:@"UNKNOWN" forKey:@"evidence_verification_eligibility"];
                [citation removeObjectForKey:@"evidence_verification_eligible"];
                [citation setObject:@"Current corpus information does not establish current evidence authority." forKey:@"evidence_currentness_note"];
            }
            [citations addObject:citation];
        }
        [currentConclusion setObject:citations forKey:@"evidence"];
        [current setObject:currentConclusion forKey:@"conclusion"];
        [copy setObject:current forKey:@"result"];
        return copy;
    }
    return terminal;
}

- (void)resetTestExecutionWitness { [_commandRunner resetTestExecutionWitness]; [_buildManager resetTestExecutionWitness]; }
- (NSString *)testExecutionIdentifierForContext:(NSDictionary *)context
{ return [_commandRunner testExecutionIdentifierForContext:context]; }
- (NSString *)testBuildExecutionIdentifierForContext:(NSDictionary *)context
{ return [_buildManager testExecutionIdentifierForContext:context]; }
- (void)setTestExecutionCallContext:(NSDictionary *)context
{
    [_testExecutionCallContext release]; _testExecutionCallContext=[context copy];
}
- (void)setTestAttributionContext:(NSDictionary *)context
{
    [_testAttributionCallID release]; _testAttributionCallID=nil;
    if ([context isKindOfClass:[NSDictionary class]] && [[context objectForKey:@"call_id"] isKindOfClass:[NSString class]])
        _testAttributionCallID=[[context objectForKey:@"call_id"] copy];
}
- (void)resetTestOwnerAttempt { [_testOwnerAttempt release]; _testOwnerAttempt=nil; }
- (NSDictionary *)testOwnerAttemptForCallID:(NSString *)callID
{
    return ([[ _testOwnerAttempt objectForKey:@"call_id"] isEqual:callID] ? _testOwnerAttempt : nil);
}

- (void)setConclusionAttributionContext:(NSDictionary *)context
{
    [_conclusionAttributionCallID release]; _conclusionAttributionCallID=nil;
    if ([context isKindOfClass:[NSDictionary class]] && [[context objectForKey:@"call_id"] isKindOfClass:[NSString class]])
        _conclusionAttributionCallID=[[context objectForKey:@"call_id"] copy];
    [_binaryLabManager setConclusionAttributionContext:context];
}
- (void)resetConclusionOwnerReturned
{
    [_conclusionOwnerReturnedCallID release]; _conclusionOwnerReturnedCallID=nil;
}
- (BOOL)conclusionOwnerReturnedForCallID:(NSString *)callID
{
    return ([callID isKindOfClass:[NSString class]] && [_conclusionOwnerReturnedCallID isEqual:callID]);
}

- (NSDictionary *)binaryLabBoundTerminalConclusionForIdentifier:(NSString *)identifier
{
    if (_binaryLabManager==nil || !_binaryLabEngagedForTask) return nil;
    return [_binaryLabManager boundTerminalConclusionForIdentifier:identifier];
}

- (NSDictionary *)binaryLabBoundNonterminalFindingForIdentifier:(NSString *)identifier
{
    if (_binaryLabManager==nil || !_binaryLabEngagedForTask) return nil;
    return [_binaryLabManager boundNonterminalFindingForIdentifier:identifier];
}

- (NSDictionary *)binaryLabRebaseWorkingState
{
    if (_binaryLabManager == nil || !_binaryLabEngagedForTask) return nil;
    return [_binaryLabManager workingState];
}

- (NSDictionary *)binaryLabScientificTerminalPresentationState
{
    if (_binaryLabManager == nil || !_binaryLabEngagedForTask) return nil;
    return [self contextualTerminalObservation:[_binaryLabManager scientificTerminalState]];
}

- (NSDictionary *)binaryLabScientificTerminalState
{
    if (_binaryLabManager == nil || !_binaryLabEngagedForTask)
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            @"scientific_terminal_state", @"action",
            [NSDictionary dictionaryWithObjectsAndKeys:
                @"NONE", @"outcome",
                [NSNumber numberWithBool:NO], @"investigation_bound",
                @"", @"basis_fingerprint",
                @"", @"basis_record",
                @"", @"host_defect", nil], @"result", nil];
    NSDictionary *terminal=[_binaryLabManager scientificTerminalState];
    NSString *outcome=[[terminal objectForKey:@"result"] isKindOfClass:[NSDictionary class]] ? [[terminal objectForKey:@"result"] objectForKey:@"outcome"] : nil;
    if ([outcome isKindOfClass:[NSString class]] && ![outcome isEqualToString:@"NONE"]) {
        NSDictionary *payload=[terminal objectForKey:@"result"];
        NSDictionary *conclusion=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"conclusion"] : nil);
        NSArray *references=[_binaryLabManager conclusionEvidenceReferences:[conclusion objectForKey:@"evidence"] contextOnly:NO];
        BOOL alreadyUncertain=NO;
        for (NSDictionary *prior in [conclusion objectForKey:@"corpusRevalidationAtRecording"])
            if ([[prior objectForKey:@"state"] isEqual:@"UNAVAILABLE"] || ![[prior objectForKey:@"withdrawn"] boolValue]) { alreadyUncertain=YES; break; }
        /* A failed/unavailable attempt has already been disclosed. Re-reading it must not repeat writes. */
        NSArray *effectStart=PCExecutorNegativeSnapshot(_binaryLabManager); NSDictionary *withdrawalFailure=nil;
        NSArray *checks=[self revalidateNegativeClaimCorporaForReferences:references applyWithdrawals:!alreadyUncertain failure:&withdrawalFailure];
        if (withdrawalFailure!=nil) return PCRefusalAddingKnownEffects(withdrawalFailure,PCExecutorNegativeEffectsSince(_binaryLabManager,effectStart),YES);
        BOOL confirmedWithdrawal=NO;
        for (NSDictionary *check in checks) if ([[check objectForKey:@"withdrawn"] boolValue]) confirmedWithdrawal=YES;
        if (confirmedWithdrawal) terminal=[_binaryLabManager scientificTerminalState];
        if ([checks count]>0U && [[terminal objectForKey:@"ok"] boolValue]) {
            NSDictionary *observed=[self contextualTerminalObservation:terminal];
            NSMutableDictionary *outer=[NSMutableDictionary dictionaryWithDictionary:observed];
            NSMutableDictionary *current=[NSMutableDictionary dictionaryWithDictionary:[observed objectForKey:@"result"]];
            NSMutableArray *merged=[NSMutableArray arrayWithArray:checks];
            for (NSDictionary *entry in [current objectForKey:@"corpusRevalidationCurrent"]) {
                BOOL found=NO; for (NSDictionary *prior in merged) if ([[prior objectForKey:@"evidence_id"] isEqual:[entry objectForKey:@"evidence_id"]]) { found=YES; break; }
                if (!found) [merged addObject:entry];
            }
            [current setObject:merged forKey:@"corpusRevalidationCurrent"];
            [current setObject:@"Current corpus observations are information; they do not establish scientific sufficiency or completion." forKey:@"corpusRevalidationCurrentNote"];
            [outer setObject:current forKey:@"result"]; return outer;
        }
    }
    return [self contextualTerminalObservation:terminal];
}

- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)citedReferences
{
    return [self revalidateNegativeClaimCorporaForReferences:citedReferences applyWithdrawals:YES];
}

- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)citedReferences applyWithdrawals:(BOOL)applyWithdrawals
{ return [self revalidateNegativeClaimCorporaForReferences:citedReferences applyWithdrawals:applyWithdrawals failure:NULL]; }

- (NSArray *)revalidateNegativeClaimCorporaForReferences:(NSArray *)citedReferences applyWithdrawals:(BOOL)applyWithdrawals failure:(NSDictionary **)failure
{
    NSMutableArray *references=[NSMutableArray array];
    NSMutableArray *withdrawals=[NSMutableArray array];
    NSEnumerator *xe=([citedReferences isKindOfClass:[NSArray class]] ? [citedReferences objectEnumerator] : nil); id extra=nil;
    while((extra=[xe nextObject])!=nil) if ([extra isKindOfClass:[NSString class]] && ![references containsObject:extra]) [references addObject:extra];
    NSEnumerator *be=[[_binaryLabManager negativeClaimCorpusBindingsForEvidenceReferences:references] objectEnumerator]; NSDictionary *binding=nil;
    while((binding=[be nextObject])!=nil) {
        NSString *root=[binding objectForKey:@"corpus_root"];
        NSString *qualified=[binding objectForKey:@"qualified_frontier_signature"];
        PCBLEXFrontierFailure frontierFailure=PCBLEXFrontierFailureNone;
        NSString *live=[_binaryLabExternalEvidenceManager frontierSignatureForAbsoluteRoot:root failure:&frontierFailure];
        if (![live isKindOfClass:[NSString class]] || [live length]==0U || ![qualified isKindOfClass:[NSString class]] || [qualified length]==0U) {
            [withdrawals addObject:[NSDictionary dictionaryWithObjectsAndKeys:([binding objectForKey:@"evidence_id"]?:@""),@"evidence_id",
                (root?:@""),@"corpus_root",@"UNAVAILABLE",@"state",[NSNumber numberWithInt:frontierFailure],@"frontier_failure",nil]];
            continue;
        }
        if (PCEINegativeClaimFrontierCurrent([qualified UTF8String],[live UTF8String])) continue;
        if (!applyWithdrawals) {
            [withdrawals addObject:[NSDictionary dictionaryWithObjectsAndKeys:[binding objectForKey:@"evidence_id"],@"evidence_id",(root?:@""),@"corpus_root",@"CHANGED",@"state",qualified,@"qualified_frontier_signature",live,@"live_frontier_signature",[NSNumber numberWithBool:NO],@"withdrawal_attempted",nil]];
            continue;
        }
        NSDictionary *withdrawal=[_binaryLabManager invalidateNegativeClaimEvidence:[binding objectForKey:@"evidence_id"]
            corpusRoot:root qualifiedFrontier:qualified liveFrontier:([live isKindOfClass:[NSString class]] ? live : @"")];
        if (![[withdrawal objectForKey:@"ok"] boolValue] && failure!=NULL && PCRefusalProvenanceOf(withdrawal)==PC_PROV_HOST &&
            (PCRefusalMutationOf(withdrawal)!=PC_MUT_NONE ||
             ([[withdrawal objectForKey:@"known_surviving_records"] isKindOfClass:[NSArray class]] && [[withdrawal objectForKey:@"known_surviving_records"] count]>0U))) {
            *failure=withdrawal; return withdrawals;
        }
        NSMutableDictionary *observed=[NSMutableDictionary dictionaryWithObjectsAndKeys:[binding objectForKey:@"evidence_id"],@"evidence_id",
            (root?:@""),@"corpus_root",@"CHANGED",@"state",qualified,@"qualified_frontier_signature",live,@"live_frontier_signature",
            [NSNumber numberWithBool:[[withdrawal objectForKey:@"ok"] boolValue]],@"withdrawn",nil];
        if ([[withdrawal objectForKey:@"code"] isKindOfClass:[NSString class]]) [observed setObject:[withdrawal objectForKey:@"code"] forKey:@"withdrawal_code"];
        if ([[withdrawal objectForKey:@"mutation"] isKindOfClass:[NSString class]]) [observed setObject:[withdrawal objectForKey:@"mutation"] forKey:@"withdrawal_mutation"];
        [withdrawals addObject:observed];
    }
    return withdrawals;
}

/* G5C16 A.3 / G4-R (amend-provenance §7.6): the withdrawals above wrote durable ledger records (the CORPUS_FRONTIER_OBSERVATION
 * evidence and the invalidation of each withdrawn negative claim) before this refusal, so it declares DECLARED with the
 * withdrawn evidence identities (MODEL_CHOICE, 3: the model relied on a negative authority whose corpus changed). */
- (NSDictionary *)negativeClaimCorpusChangedResultForWithdrawals:(NSArray *)withdrawals effects:(NSArray *)effects
{
    NSMutableArray *records=[NSMutableArray array];
    NSEnumerator *we=[withdrawals objectEnumerator]; NSDictionary *withdrawal=nil;
    NSMutableDictionary *result;
    NSUInteger failed=0U;
    NSUInteger unavailable=0U;
    NSString *message;
    /* Rev5 W2P1-06: only an invalidation that returned withdrawn:YES is a durable record this refusal may declare; one that
     * returned withdrawn:NO is reported as not withdrawn (its effect, if any, is not attributable: mutation UNKNOWN when none succeeded). */
    while((withdrawal=[we nextObject])!=nil)
        if ([withdrawal isKindOfClass:[NSDictionary class]] && [[withdrawal objectForKey:@"evidence_id"] isKindOfClass:[NSString class]]) {
            if ([[withdrawal objectForKey:@"state"] isEqualToString:@"UNAVAILABLE"]) unavailable++;
            else if ([[withdrawal objectForKey:@"withdrawn"] boolValue]) [records addObject:[withdrawal objectForKey:@"evidence_id"]];
            else failed++;
        }
    if (unavailable>0U) {
        message=@"A cited negative claim's corpus could not be rechecked. Its current frontier is unknown; retry when it is readable. Any separately observed changes and withdrawals are listed.";
        if ([records count]>0U)
            result=[NSMutableDictionary dictionaryWithDictionary:PCRefusalDeclared(@"TOOL_EXECUTOR",@"NEGATIVE_CLAIM_CORPUS_UNAVAILABLE",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,records,message)];
        else if (failed>0U)
            result=[NSMutableDictionary dictionaryWithDictionary:PCRefusalRolledBack(@"TOOL_EXECUTOR",@"NEGATIVE_CLAIM_CORPUS_UNAVAILABLE",PC_PROV_ENVIRONMENT,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message)];
        else
            result=[NSMutableDictionary dictionaryWithDictionary:PCRefusalEnvironment(@"TOOL_EXECUTOR",@"NEGATIVE_CLAIM_CORPUS_UNAVAILABLE",PC_DISP_SCIENTIFIC,message,nil)];
        [result setObject:withdrawals forKey:@"corpus_revalidation_results"];
        return PCRefusalAddingKnownEffects(result,effects,NO);
    }
    if (failed==0U)
        message=@"A bounded negative authority this closure depends on no longer matches its live declared corpus; it has been withdrawn. Rerun deterministic search coverage and requalify absence before relying on it.";
    else
        message=[NSString stringWithFormat:@"A bounded negative authority this closure depends on no longer matches its live declared corpus. %lu of its negative claim(s) could NOT be withdrawn (see withdrawn_negative_claims); %lu %@ withdrawn. Rerun deterministic search coverage and requalify absence before relying on it.",
            (unsigned long)failed,(unsigned long)[records count],([records count]==1U ? @"was" : @"were")];
    if ([records count]>0U || failed==0U)
        result=[NSMutableDictionary dictionaryWithDictionary:PCRefusalDeclared(@"TOOL_EXECUTOR",@"NEGATIVE_CLAIM_CORPUS_CHANGED_SINCE_QUALIFICATION",
            PC_PROV_MODEL_CHOICE,PC_DISP_SCIENTIFIC,records,message)];
    else
        result=[NSMutableDictionary dictionaryWithDictionary:PCRefusalRolledBack(@"TOOL_EXECUTOR",@"NEGATIVE_CLAIM_CORPUS_CHANGED_SINCE_QUALIFICATION",
            PC_PROV_MODEL_CHOICE,PC_DISP_SCIENTIFIC,nil,nil,nil,nil,message)];
    [result setObject:withdrawals forKey:@"withdrawn_negative_claims"];
    return PCRefusalAddingKnownEffects(result,effects,NO);
}

- (BOOL)binaryLabAcquisitionRepairStateActive
{
    return (_binaryLabManager != nil && [_binaryLabManager acquisitionRepairStateActive]);
}

- (NSDictionary *)binaryLabUserActionProjection   /* RC579.12 D5 */
{
    if (_binaryLabManager == nil || !_binaryLabEngagedForTask) return nil;
    return [_binaryLabManager userActionProjection];
}

- (NSDictionary *)binaryLabOwnerOutstandingDependenciesResult   /* four-state settlement owner enumeration */
{
    if (!_binaryLabEngagedForTask)
        return [NSDictionary dictionaryWithObjectsAndKeys:@"NOT_APPLICABLE",@"state",@"BINARY_LAB_NOT_ENGAGED",@"reason",[NSArray array],@"dependencies",nil];
    if (_binaryLabManager == nil)
        return [NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"state",@"BINARY_LAB_OWNER_UNAVAILABLE",@"reason",[NSArray array],@"dependencies",nil];
    return [_binaryLabManager ownerOutstandingDependenciesResult];
}

- (void)setAgentWritesAuthorized:(BOOL)authorized
{
    _agentWritesAuthorized = authorized;
}

/* ------------------------------------------------------------------------------------------------ authority tiers (19 Dec 2026) */

- (void)setAgentCommandScope:(int)scope
{
    [self setAgentCommandScope:scope authorityRevision:_rememberedTargetsRevision approvedTargets:nil];
}

/* Authority tiers: the scope for the next dispatch, the conductor's permission revision, and (scope 2) the canonical external locations
 * the user approved for this one call.  High's remembered locations survive only while every dispatch stays at High within ONE
 * authority epoch: any lower scope, or any change of authority (even away and back), revokes them. */
- (void)setAgentCommandScope:(int)scope authorityRevision:(unsigned long)revision approvedTargets:(NSArray *)approved
{
    _agentCommandScope = (scope < 0 ? 0 : (scope > 3 ? 3 : scope));
    if (_agentCommandScope < 3 || revision != _rememberedTargetsRevision) {
        [_rememberedCommandTargets release];
        _rememberedCommandTargets = nil;
    }
    _rememberedTargetsRevision = revision;
    [_approvedCommandTargets release];
    _approvedCommandTargets = (_agentCommandScope == 2 && [approved isKindOfClass:[NSArray class]] ? [approved copy] : nil);
}

/* nil when contained commands can run on this Mac; otherwise why not.  Probed once per executor (an executor lives for one run). */
- (NSString *)containmentProblem
{
    if (_containmentProbeState == 0) {
        NSString *why = PCContainedProbe();
        _containmentProbeState = (why == nil ? 1 : -1);
        [_containmentProbeDetail release];
        _containmentProbeDetail = [why copy];
    }
    return (_containmentProbeState == 1 ? nil : (_containmentProbeDetail != nil ? _containmentProbeDetail : @"containment was not established"));
}

/* Runs argv contained to writableRoots through the command runner (recorded, logged, cancellable as any agent command). */
- (NSDictionary *)runContainedArguments:(NSArray *)argv inDirectory:(NSString *)cwd writableRoots:(NSArray *)roots displayText:(NSString *)display
{
    return [self runContainedArguments:argv inDirectory:cwd writableRoots:roots displayText:display forAcquisitionPacket:NO];
}

- (NSDictionary *)runContainedArguments:(NSArray *)argv inDirectory:(NSString *)cwd writableRoots:(NSArray *)roots displayText:(NSString *)display
                   forAcquisitionPacket:(BOOL)forPacket
{
    NSString *problem = [self containmentProblem], *profilePath;
    NSMutableArray *wrapped;
    NSDictionary *result;
    if (problem != nil)
        return PCRefusalEnvironment(@"COMMAND_POLICY", @"COMMAND_CONTAINMENT_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY,
            [NSString stringWithFormat:@"Pantheon runs development commands only inside its containment, and containment could not be established on this Mac (%@). Nothing was run.", problem],
            [NSDictionary dictionaryWithObject:problem forKey:@"containment_probe"]);
    profilePath = PCContainedWriteProfile(PCContainedProfileFor(roots, forPacket));
    if (profilePath == nil)
        return PCRefusalEnvironment(@"COMMAND_POLICY", @"COMMAND_CONTAINMENT_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY,
            @"The containment profile for this command could not be written. Nothing was run.", nil);
    wrapped = [NSMutableArray arrayWithObjects:@"-f", profilePath, nil];
    [wrapped addObjectsFromArray:argv];
    @try {
        result = [_commandRunner runContainedAgentExecutable:@"/usr/bin/sandbox-exec" arguments:wrapped currentDirectory:cwd
                                                 displayText:display callContext:_testExecutionCallContext];
    } @finally {
        [[NSFileManager defaultManager] removeItemAtPath:profilePath error:NULL];
    }
    if ([result isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *decorated = [NSMutableDictionary dictionaryWithDictionary:result];
        NSMutableDictionary *containment = [NSMutableDictionary dictionaryWithObjectsAndKeys:roots, @"writable_locations", @"OUTBOUND_DENIED", @"network",
            (forPacket ? @"sudo, su, login, launchctl, shutdown, reboot, halt, diskutil, killall, osascript; and any setuid or setgid program except /bin/ps, which this acquisition packet may start, read-only, to observe its own processes"
                       : @"sudo, su, login, launchctl, shutdown, reboot, halt, diskutil, kill, killall, osascript; and any setuid or setgid program (ps, top, crontab...)"), @"programs_not_started",
            @"identity claims, Pantheon Code.app, PantheonTestInventory.sha256", @"never_writable",
            @"Inside containment the sandbox refuses the programs above, network connections and writes outside writable_locations, typically "
             "with \"Operation not permitted\". Such a refusal is a limit of this command's containment, not evidence about the system or the "
             "investigation's target: do not draw conclusions about the target from it. For local process inspection run /bin/ps directly with run_command.", @"refusals_are_not_evidence", nil];
        {   /* a hint, not a host fact: the words may be the command's own data (a log it read), and a permission error has other causes */
            NSArray *streams = [NSArray arrayWithObjects:@"stdout", @"stderr", nil];
            NSEnumerator *names = [streams objectEnumerator]; NSString *stream;
            while ((stream = [names nextObject]) != nil) {
                id value = [result objectForKey:stream];
                if ([value isKindOfClass:[NSString class]] && [value rangeOfString:@"Operation not permitted"].location != NSNotFound) {
                    [containment setObject:@"The output contains \"Operation not permitted\". If a program printed that about something it tried "
                        "to do, containment may have refused it (its cause is not determined here); if the text is data the command read, such as a log, "
                        "it is an ordinary observation. Before drawing a conclusion from a refusal, check which it is." forKey:@"possible_sandbox_refusal_in_output"];
                    break;
                }
            }
        }
        [decorated setObject:containment forKey:@"containment"];
        result = decorated;
    }
    return result;
}

/* The canonical locations outside the workspace that a run_command call names in target_paths (none when it names none, or only
 * locations already inside the workspace).  nil with *refusal when an entry is malformed or protected.  The conductor uses this before
 * Medium's question, so the user is asked only about real external locations that could be granted. */
- (NSArray *)externalCommandTargetsForArguments:(NSDictionary *)arguments refusal:(NSDictionary **)refusal
{
    id targets = ([arguments isKindOfClass:[NSDictionary class]] ? [arguments objectForKey:@"target_paths"] : nil);
    NSString *workspace = PCContainedRealPath([_workspace rootPath]);
    NSMutableArray *external = [NSMutableArray array];
    NSEnumerator *e; id item;
    if (refusal != NULL) *refusal = nil;
    if (targets == nil) return external;
    if (![targets isKindOfClass:[NSArray class]]) {
        if (refusal != NULL) *refusal = PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_TARGET_NOT_GRANTABLE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"target_paths must be an array of absolute paths.");
        return nil;
    }
    if (workspace == nil) {
        if (refusal != NULL) *refusal = PCRefusalEnvironment(@"WORKSPACE", @"WORKSPACE_READ_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY, @"The workspace location could not be resolved.", nil);
        return nil;
    }
    e = [targets objectEnumerator];
    while ((item = [e nextObject]) != nil) {
        NSString *real = ([item isKindOfClass:[NSString class]] ? PCContainedRealPath(item) : nil), *problem;
        if (real == nil) {
            if (refusal != NULL) *refusal = PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_TARGET_NOT_GRANTABLE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"target_paths entry '%@' is not an absolute path.", ([item isKindOfClass:[NSString class]] ? item : @"(not a string)")]);
            return nil;
        }
        if (PCContainedPathIsOrIsUnder(real, workspace)) continue;   /* already writable; declares nothing new (checked first: a workspace may itself be under /private) */
        problem = PCContainedTargetProblem(real);
        if (problem != nil) {
            if (refusal != NULL) *refusal = PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_TARGET_NOT_GRANTABLE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                [NSString stringWithFormat:@"%@ cannot be a target: it %@.", real, problem]);
            return nil;
        }
        if (![external containsObject:real]) [external addObject:real];
    }
    return external;
}

/* run_command at Medium (_agentCommandScope 1, or 2 for a call the user approved) and High (3).  Any executable, contained: see the block comment above PCContainedRealPath. */
- (NSDictionary *)containedRunCommandWithArguments:(NSDictionary *)arguments
{
    NSString *requested = [arguments objectForKey:@"executable"], *relativeCWD = [arguments objectForKey:@"working_directory"];
    id commandArguments = [arguments objectForKey:@"arguments"];
    NSString *cwd, *cwdError = nil, *executable = nil, *name, *workspace;
    PCWorkspaceReadCause cwdCause = PCWorkspaceReadUnknown;
    NSMutableArray *roots, *argv, *grantedTargets = [NSMutableArray array], *words;
    NSUInteger requestedTargetCount = 0U;
    NSArray *hardDeny;
    NSEnumerator *e; id item;
    struct stat st;

    if (![requested isKindOfClass:[NSString class]] || [requested length] == 0U)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"run_command requires an executable.");
    if (commandArguments != nil && ![commandArguments isKindOfClass:[NSArray class]])
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"run_command arguments must be an array of strings.");
    e = [(commandArguments != nil ? commandArguments : [NSArray array]) objectEnumerator];
    while ((item = [e nextObject]) != nil) if (![item isKindOfClass:[NSString class]])
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_MISSING", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"run_command arguments must be an array of strings.");

    cwd = [self canonicalWorkspaceDirectoryForRelativePath:relativeCWD error:&cwdError cause:&cwdCause];
    if (cwd == nil && cwdCause != PCWorkspaceReadInput)   /* the same cause-aware refusal as the read-only branch */
        return ((cwdCause==PCWorkspaceReadEnvironment || cwdCause==PCWorkspaceReadHost) ? PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,cwdError,nil) :
                (cwdCause==PCWorkspaceReadUnknown ? PCRefusalUnknown(@"WORKSPACE",@"WORKSPACE_READ_REFUSED",cwdError) :
                 [self hostFault:@"WORKSPACE_READ_FAILED" invariant:@"WORKSPACE_READABLE" facts:[NSDictionary dictionaryWithObject:@"run_command" forKey:@"capability"] message:cwdError]));
    if (cwd == nil)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_WORKING_DIRECTORY_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            (cwdError != nil ? cwdError : @"run_command working_directory must be an existing directory inside the workspace."));
    workspace = PCContainedRealPath([_workspace rootPath]);
    cwd = PCContainedRealPath(cwd);
    if (workspace == nil || cwd == nil)
        return PCRefusalEnvironment(@"WORKSPACE", @"WORKSPACE_READ_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY, @"The workspace location could not be resolved.", nil);
    {
        NSString *problem = PCContainedWorkspaceProblem(workspace);
        if (problem != nil)
            return PCRefusalEnvironment(@"COMMAND_POLICY", @"COMMAND_TARGET_NOT_GRANTABLE", PC_DISP_CAPABILITY_ADMISSIBILITY,
                [NSString stringWithFormat:@"Commands that change files run only in a specific project workspace; this workspace (%@) %@. Open a specific project folder as the workspace.", workspace, problem], nil);
    }

    /* Targets outside the workspace.  The gateway has already applied the tier, using this same classification (High yes, Medium the
     * user's answer for this call, Low no); this is the execution-edge recheck. */
    {
        NSDictionary *targetRefusal = nil;
        NSArray *external = [self externalCommandTargetsForArguments:arguments refusal:&targetRefusal];
        if (external == nil) return targetRefusal;
        [grantedTargets addObjectsFromArray:external];
    }
    requestedTargetCount = [grantedTargets count];   /* this call's own target_paths, before High adds remembered grants */
    if ([grantedTargets count] > 0U && _agentCommandScope < 2)
        return PCRefusalEnvironment(@"SESSION", @"COMMAND_TARGET_NOT_APPROVED", PC_DISP_CAPABILITY_ADMISSIBILITY,
            @"This command names target_paths outside the workspace, which were not approved for this call.", nil);
    if (_agentCommandScope == 2) {   /* Medium: only the locations the user was shown and approved */
        e = [grantedTargets objectEnumerator];
        while ((item = [e nextObject]) != nil) if (![_approvedCommandTargets containsObject:item])
            return PCRefusalEnvironment(@"SESSION", @"COMMAND_TARGET_NOT_APPROVED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                [NSString stringWithFormat:@"%@ was not among the locations the user approved for this command.", item], nil);
    }
    if (_agentCommandScope >= 3) {   /* High: a granted location stays granted for the rest of this task */
        if (_rememberedCommandTargets == nil) _rememberedCommandTargets = [[NSMutableArray alloc] init];
        e = [grantedTargets objectEnumerator];
        while ((item = [e nextObject]) != nil) if (![_rememberedCommandTargets containsObject:item]) [_rememberedCommandTargets addObject:item];
        e = [_rememberedCommandTargets objectEnumerator];
        while ((item = [e nextObject]) != nil) if (![grantedTargets containsObject:item]) [grantedTargets addObject:item];
    }

    /* The executable: a bare name from the system and developer tool folders, a workspace-relative path (a program Pantheon built), or
     * an absolute path.  It runs contained wherever it lives. */
    if ([requested hasPrefix:@"/"]) executable = PCContainedRealPath(requested);
    else if ([requested rangeOfString:@"/"].location != NSNotFound) executable = PCContainedRealPath([cwd stringByAppendingPathComponent:requested]);
    else {
        e = [PCToolchainRoots() objectEnumerator];
        while (executable == nil && (item = [e nextObject]) != nil) {
            NSString *candidate = [item stringByAppendingPathComponent:requested];
            if (stat([candidate fileSystemRepresentation], &st) == 0 && S_ISREG(st.st_mode)) executable = PCContainedRealPath(candidate);
        }
    }
    {
        int statError = 0;
        BOOL usable = (executable != nil && stat([executable fileSystemRepresentation], &st) == 0 && S_ISREG(st.st_mode) &&
                       [[NSFileManager defaultManager] isExecutableFileAtPath:executable]);
        if (executable != nil && !usable && stat([executable fileSystemRepresentation], &st) != 0) statError = errno;
        if (!usable) {
            NSDictionary *unavailable = PCToolchainUnavailable(requested, [_workspace rootPath]);   /* as the read-only branch */
            if (unavailable != nil) return unavailable;
            if (statError != 0 && statError != ENOENT && statError != ENOTDIR)
                return PCRefusalEnvironment(@"COMMAND_POLICY", @"COMMAND_LAUNCH_FAILED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                    [NSString stringWithFormat:@"%@ could not be examined (%s).", executable, strerror(statError)], nil);
        }
        if (!usable) executable = nil;
    }
    if (executable == nil)
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_EXECUTABLE_UNRESOLVED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            [NSString stringWithFormat:@"'%@' does not resolve to an executable file. Use a tool name from /usr/bin, /bin, /usr/sbin, /sbin or /Developer/usr/bin, a workspace-relative path, or an absolute path; run scripts as /bin/sh with the script as an argument.", requested]);
    name = [[executable lastPathComponent] lowercaseString];
    hardDeny = [NSArray arrayWithObjects:@"sudo", @"su", @"login", @"launchctl", @"reboot", @"shutdown", @"halt", @"diskutil", @"kill", @"killall", @"osascript", nil];
    if ([hardDeny containsObject:name])
        return PCRefusalModel(@"COMMAND_POLICY", @"COMMAND_HARD_DENY", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
            @"That command is outside Pantheon Code's boundary at every authority level (administrator rights, system control, other processes or applications).");

    /* 20 Dec (owner): Mac OS X never starts a setuid or setgid program inside a sandbox (/bin/ps is setuid root on Leopard).  Such a
     * program that the read-only inspection policy admits (in practice ps, for local process inspection) runs as it does at Low:
     * through the same runner and policy, uncontained, read-only, with no target locations.  Any other is refused before launch with
     * the cause, so a refusal is never mistaken for an observation of the system. */
    if ((st.st_mode & (S_ISUID | S_ISGID)) != 0) {
        PCCommandPolicy *policy = [[[PCCommandPolicy alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
        NSDictionary *decision = [policy decisionForExecutable:executable arguments:(commandArguments != nil ? commandArguments : [NSArray array])
                                              currentDirectory:cwd];
        BOOL admitted = ([[decision objectForKey:@"allowed"] respondsToSelector:@selector(boolValue)] && [[decision objectForKey:@"allowed"] boolValue]);
        NSString *reason;
        /* Only this call's own target_paths matter: a location remembered from an earlier High call grants writing, which this
         * read-only route never uses, and must not stop a later process listing. */
        if (admitted && requestedTargetCount == 0U)
            return [_commandRunner runAgentExecutable:executable arguments:(commandArguments != nil ? commandArguments : [NSArray array])
                                     currentDirectory:cwd callContext:_testExecutionCallContext];
        if (!admitted)
            reason = [NSString stringWithFormat:@"The read-only inspection policy did not admit it: %@",
                      ([[decision objectForKey:@"message"] isKindOfClass:[NSString class]] ? [decision objectForKey:@"message"] : @"not on the read-only list.")];
        else
            reason = @"It names target_paths; read-only inspection takes none. Call it again without target_paths.";
        return PCRefusalEnvironment(@"COMMAND_POLICY", @"COMMAND_LAUNCH_FAILED", PC_DISP_CAPABILITY_ADMISSIBILITY,
            [NSString stringWithFormat:@"%@ was not run. It is a setuid or setgid program, which Mac OS X does not start inside Pantheon's "
             "containment, so it can run only as read-only inspection outside containment. %@ This refusal says nothing about the system "
             "or the investigation's target.", executable, reason],
            [NSDictionary dictionaryWithObjectsAndKeys:@"SETUID_PROGRAM_NOT_STARTED_IN_CONTAINMENT", @"sandbox_refusal",
                (admitted ? @"TARGET_PATHS_NAMED" : ([[decision objectForKey:@"code"] isKindOfClass:[NSString class]] ? [decision objectForKey:@"code"] : @"NOT_ADMITTED")), @"read_only_route_refused_because",
                [NSNumber numberWithBool:NO], @"is_evidence_about_target", nil]);
    }

    roots = [NSMutableArray arrayWithObject:workspace];
    e = [PCContainedTemporaryRoots() objectEnumerator];
    while ((item = [e nextObject]) != nil) if (![roots containsObject:item]) [roots addObject:item];
    [roots addObjectsFromArray:grantedTargets];
    argv = [NSMutableArray arrayWithObject:executable];
    if (commandArguments != nil) [argv addObjectsFromArray:commandArguments];
    words = [NSMutableArray arrayWithObject:requested];
    if (commandArguments != nil) [words addObjectsFromArray:commandArguments];
    return [self runContainedArguments:argv inDirectory:cwd writableRoots:roots displayText:[words componentsJoinedByString:@" "]];
}

static NSString *PCContainedHostHardwareModel(void)
{
    char model[256]; size_t length = sizeof(model);
    if (sysctlbyname("hw.model", model, &length, NULL, 0) != 0 || length == 0U) return nil;
    model[sizeof(model) - 1U] = '\0';
    return [NSString stringWithUTF8String:model];
}

- (NSDictionary *)prepareAcquisitionPacketOnThisMacInFolder:(NSString *)relativeFolder reason:(NSString **)reason
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *folder, *cwdError = nil, *runMe, *workspace, *why = nil;
    PCWorkspaceReadCause cause = PCWorkspaceReadUnknown;
    NSDictionary *packet, *identity, *host;
    NSString *hostVersion, *hostBuild, *hostArchitecture, *hostModel;
    struct stat st;
    if (reason != NULL) *reason = nil;
    if (![relativeFolder isKindOfClass:[NSString class]] || ![relativeFolder hasPrefix:@"99-Working/AcquisitionPackets/"] ||
        [[relativeFolder pathComponents] containsObject:@".."]) why = @"the acquisition folder is not a workspace packet folder";
    folder = (why == nil ? [self canonicalWorkspaceDirectoryForRelativePath:relativeFolder error:&cwdError cause:&cause] : nil);
    if (why == nil && folder == nil) why = (cwdError != nil ? cwdError : @"the packet folder is unavailable");
    runMe = (folder != nil ? [folder stringByAppendingPathComponent:@"RUN ME.command"] : nil);
    if (why == nil && (lstat([runMe fileSystemRepresentation], &st) != 0 || !S_ISREG(st.st_mode))) why = @"the packet has no RUN ME.command";
    if (why == nil) {
        /* Every exported packet ships an empty Results skeleton (Results/OPERATION-LOGS); RUN ME treats Results as used only when it
         * holds a file, and so does this. */
        NSDirectoryEnumerator *walk = [fm enumeratorAtPath:[folder stringByAppendingPathComponent:@"Results"]];
        NSString *entry;
        while (why == nil && (entry = [walk nextObject]) != nil)
            if (![[[walk fileAttributes] fileType] isEqualToString:NSFileTypeDirectory]) why = @"the packet has already been run (its Results folder holds results)";
    }
    packet = (why == nil ? [NSDictionary dictionaryWithContentsOfFile:[folder stringByAppendingPathComponent:@"PACKET.plist"]] : nil);
    identity = ([packet isKindOfClass:[NSDictionary class]] ? [packet objectForKey:@"expectedTargetIdentity"] : nil);
    if (why == nil && ![identity isKindOfClass:[NSDictionary class]]) why = @"the packet records no target identity";
    if (why == nil) {
        NSArray *keys = [NSArray arrayWithObjects:@"productVersion", @"buildVersion", @"architecture", @"hardwareModel", nil];
        NSEnumerator *e = [keys objectEnumerator]; NSString *key;
        host = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
        hostVersion = [host objectForKey:@"ProductVersion"]; hostBuild = [host objectForKey:@"ProductBuildVersion"];
        hostArchitecture = [NSString stringWithUTF8String:PCEHostArchitectureName()]; hostModel = PCContainedHostHardwareModel();
        while (why == nil && (key = [e nextObject]) != nil) {
            NSString *expected = [identity objectForKey:key];
            NSString *actual = ([key isEqual:@"productVersion"] ? hostVersion : ([key isEqual:@"buildVersion"] ? hostBuild : ([key isEqual:@"architecture"] ? hostArchitecture : hostModel)));
            if (![expected isKindOfClass:[NSString class]] || [expected length] == 0U)
                why = [NSString stringWithFormat:@"the packet does not record the target's %@, so it cannot be shown to be for this Mac", key];
            else if (![actual isKindOfClass:[NSString class]] || [expected caseInsensitiveCompare:actual] != NSOrderedSame)
                why = [NSString stringWithFormat:@"the packet is for another machine (its %@ is %@; this Mac's is %@)", key, expected, (actual != nil ? actual : @"unknown")];
        }
    }
    workspace = (why == nil ? PCContainedRealPath([_workspace rootPath]) : nil);
    if (why == nil && workspace == nil) why = @"the workspace location could not be resolved";
    if (why == nil && (why = PCContainedWorkspaceProblem(workspace)) != nil) why = [NSString stringWithFormat:@"the workspace %@", why];
    if (why == nil && (why = [self containmentProblem]) != nil) why = [NSString stringWithFormat:@"containment is not established (%@)", why];
    if (why == nil && (why = PCContainedProbeFor(YES)) != nil)
        why = [NSString stringWithFormat:@"on this Mac a contained packet cannot observe and stop its own processes (%@), so its results could be wrong", why];
    if (why != nil) { if (reason != NULL) *reason = why; return nil; }
    {
        NSMutableArray *roots = [NSMutableArray arrayWithObject:workspace];
        NSEnumerator *e = [PCContainedTemporaryRoots() objectEnumerator]; id item;
        while ((item = [e nextObject]) != nil) if (![roots containsObject:item]) [roots addObject:item];
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSArray arrayWithObjects:@"/bin/sh", runMe, nil], @"argv", PCContainedRealPath(folder), @"cwd", roots, @"roots",
            [NSString stringWithFormat:@"/bin/sh '%@/RUN ME.command'   (High authority: acquisition run on this Mac by Pantheon)", relativeFolder], @"display", nil];
    }
}

- (NSDictionary *)runPreparedAcquisitionPacket:(NSDictionary *)plan
{
    if (![plan isKindOfClass:[NSDictionary class]]) return nil;
    return [self runContainedArguments:[plan objectForKey:@"argv"] inDirectory:[plan objectForKey:@"cwd"] writableRoots:[plan objectForKey:@"roots"]
                           displayText:[plan objectForKey:@"display"] forAcquisitionPacket:YES];
}

/* LT (B1-006, A5): the executor never outlives its run, so its owners keep the run's Stop latched: a build or command admitted
 * before the Stop but not yet started is cancelled too (the owners used to clear a not-yet-started cancellation at reservation). */
- (void)cancelActiveBuild
{
    [_buildManager cancelAllBuildsIncludingPending];
}

- (void)clearCheckStop { _checkStopRequested=NO; }

- (void)cancelActiveCommand
{
    _checkStopRequested=YES;
    [_commandRunner cancelIncludingPendingRuns];
}

- (void)terminateActiveRuntime
{
    if (_runtimeManager != nil && [_taskIdentifier length]>0U)
        [_runtimeManager terminateProductForTaskIdentifier:_taskIdentifier];
}

- (void)cancelActiveDebugger
{
    if (_debuggerManager != nil && [_debuggerManager hasUnsettledOperation])
        [_debuggerManager terminateDebugger];
}

- (void)setOpenPatchDeliverableIdentifiers:(NSArray *)identifiers
{
    [_openPatchDeliverableIdentifiers autorelease];
    _openPatchDeliverableIdentifiers=[identifiers copy];
}

- (void)setDeliverableProjection:(NSDictionary *)projection
{
    [_deliverableProjection autorelease];
    _deliverableProjection=[projection copy];
}

- (void)dealloc
{
    PCBinaryLabClearStoppedOwner(self);
    [_activeWebRequestToken release];
    [_containmentProbeDetail release];
    [_rememberedCommandTargets release];
    [_approvedCommandTargets release];
    [_environmentInspector release];
    [_deliverableProjection release];
    [_openPatchDeliverableIdentifiers release];
    /* Nothing the layer or the manager holds may point back at this executor once it is gone. */
    [_binaryLabInvestigationIntentLayer setInspectionRunner:nil];
    [_binaryLabManager setLocalMaterialFenceCheck:NULL user:NULL];
    if (_directCurrencyAdapter != nil && [_directCurrencyAdapter engine] != NULL)   /* G5C14b D-06 */
        pc_tx_unbind_owner((pc_tx_engine *)[_directCurrencyAdapter engine], self);
    [_directCurrencyAdapter release];
    [_workspace release];
    [_changeLedger release];
    [_userRequest release];
    [_buildManager release];
    [_lastQualifiedBuildIdentifier release];
    [_policyEngine release];
    [_commandRunner release];
    [_runtimeManager release];
    [_debuggerManager release];
    [_taskIdentifier release];
    [_conclusionAttributionCallID release];
    [_conclusionOwnerReturnedCallID release];
    [_testAttributionCallID release];
    [_testExecutionCallContext release];
    [_testOwnerAttempt release];
    [_binaryLabManager release];
    [_binaryLabExternalEvidenceManager release];
    [_binaryLabStaticEvidenceManager release];
    [_binaryLabObservationManager release];
    [_binaryLabConcurrencyManager release];
    [_binaryLabAutonomyManager release];
    [_binaryLabReconstructionManager release];
    [_binaryLabReferenceResolver release];
    [_binaryLabInvestigationIntentLayer release];
    [_lineageOwner release];
    [_developmentFindingLineage release]; [_developmentKnownFindingIDs release]; [_developmentFixTargetIDs release];
    [super dealloc];
}

@end

/* ---- 12 Dec (owner): Development-only tools: check_file, find_symbol, add_file_to_project ---- */

static NSDictionary *PCDevRefusal(NSString *message)
{
    return PCRefusalModel(@"DEVELOPMENT",@"DEVELOPMENT_TOOL_REFUSED",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,message);
}

static BOOL PCDevIdentifierCharacter(unichar c)
{
    return (c=='_' || (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9'));
}

/* A C/Objective-C name: letters, digits and underscore, not starting with a digit; one trailing ':' (a selector part) is dropped. */
static NSString *PCDevSymbolName(id value)
{
    NSString *name; NSUInteger i;
    if (![value isKindOfClass:[NSString class]]) return nil;
    name=[(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([name hasSuffix:@":"]) name=[name substringToIndex:[name length]-1U];
    if ([name length]==0U || [name length]>200U || ([name characterAtIndex:0]>='0' && [name characterAtIndex:0]<='9')) return nil;
    for (i=0U;i<[name length];i++) if (!PCDevIdentifierCharacter([name characterAtIndex:i])) return nil;
    return name;
}

/* Every whole-word position of name in text (not part of a longer identifier). */
static NSArray *PCDevWholeWordLocations(NSString *text, NSString *name)
{
    NSMutableArray *found=[NSMutableArray array];
    NSUInteger start=0U, length=[text length];
    while (start<length) {
        NSRange r=[text rangeOfString:name options:NSLiteralSearch range:NSMakeRange(start,length-start)];
        if (r.location==NSNotFound) break;
        BOOL before=(r.location>0U && PCDevIdentifierCharacter([text characterAtIndex:r.location-1U]));
        BOOL after=(NSMaxRange(r)<length && PCDevIdentifierCharacter([text characterAtIndex:NSMaxRange(r)]));
        if (!before && !after) [found addObject:[NSNumber numberWithUnsignedInteger:r.location]];
        start=NSMaxRange(r);
    }
    return found;
}

static unichar PCDevNextNonSpace(NSString *text, NSUInteger index)
{
    while (index<[text length]) { unichar c=[text characterAtIndex:index]; if (c!=' ' && c!='\t') return c; index++; }
    return 0;
}

/* The kind of definition a source line gives name, or nil when the line only uses it.  Deliberately plain text rules, not a parser. */
static NSString *PCDevDefinitionKind(NSString *line, NSString *name, NSString *path, NSArray *locations)
{
    NSString *trimmed=[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSString *extension=[[path pathExtension] lowercaseString];
    BOOL header=([extension isEqual:@"h"] || [extension isEqual:@"hh"] || [extension isEqual:@"hpp"] || [extension isEqual:@"pch"]);
    NSArray *keywords=[NSArray arrayWithObjects:@"@interface",@"@implementation",@"@protocol",@"@class",nil];
    for (NSString *keyword in keywords) {
        if (![trimmed hasPrefix:keyword]) continue;
        NSString *rest=[[trimmed substringFromIndex:[keyword length]] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([keyword isEqual:@"@class"]) return ([PCDevWholeWordLocations(rest,name) count]>0U ? @"class_forward" : nil);
        if ([PCDevWholeWordLocations(rest,name) count]>0U && [[rest substringToIndex:MIN([rest length],[name length])] isEqual:name])
            return [keyword substringFromIndex:1U];
        return nil;
    }
    if ([trimmed hasPrefix:@"#define"]) {
        NSString *rest=[[trimmed substringFromIndex:7U] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        return ([rest hasPrefix:name] && ([rest length]==[name length] || !PCDevIdentifierCharacter([rest characterAtIndex:[name length]])) ? @"macro" : nil);
    }
    if ([trimmed hasPrefix:@"-"] || [trimmed hasPrefix:@"+"]) {   /* method signature: the name is a selector part */
        for (NSNumber *n in locations) {
            NSUInteger at=[n unsignedIntegerValue], end=at+[name length];
            unichar next=PCDevNextNonSpace(line,end);
            NSString *before=[[line substringToIndex:at] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if ((next==':' || next==0 || next=='{' || next==';') && ([before hasSuffix:@")"] || next==':')) return @"method";
        }
        return nil;
    }
    if ([trimmed hasPrefix:@"@property"]) return ([trimmed hasSuffix:[name stringByAppendingString:@";"]] ? @"property" : nil);
    if ([trimmed hasPrefix:@"typedef"] || [trimmed hasPrefix:@"}"]) {
        NSString *bare=[trimmed stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"; \t"]];
        if ([bare hasSuffix:name] && ([bare length]==[name length] || !PCDevIdentifierCharacter([bare characterAtIndex:[bare length]-[name length]-1U]))) return @"type";
    }
    if ([trimmed hasPrefix:@"struct "] || [trimmed hasPrefix:@"enum "] || [trimmed hasPrefix:@"union "] || [trimmed hasPrefix:@"typedef struct "] || [trimmed hasPrefix:@"typedef enum "]) {
        NSArray *words=[trimmed componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t{"]];
        for (NSString *word in words) if ([word isEqual:name]) return @"type";
    }
    if (header && [trimmed hasPrefix:name]) {   /* an enum member in a header: "NAME = 1," or "NAME," */
        unichar next=PCDevNextNonSpace(trimmed,[name length]);
        if (next=='=' || next==',' || next==0) return @"constant";
    }
    if ([line length]>0U && [locations count]>0U) {   /* functions at any indentation; variables only at column one (not locals) */
        BOOL columnOne=([line characterAtIndex:0]!=' ' && [line characterAtIndex:0]!='\t');
        NSUInteger at=[[locations objectAtIndex:0] unsignedIntegerValue];
        NSString *before=[[line substringToIndex:at] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        unichar next=PCDevNextNonSpace(line,at+[name length]);
        NSArray *statements=[NSArray arrayWithObjects:@"return",@"if",@"while",@"for",@"switch",@"else",@"case",@"goto",@"sizeof",nil];
        NSString *first=[[before componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] objectAtIndex:0];
        if ([before length]>0U && [before rangeOfString:@"="].location==NSNotFound && [before rangeOfString:@"("].location==NSNotFound &&
            ![statements containsObject:first] && (PCDevIdentifierCharacter([before characterAtIndex:[before length]-1U]) || [before hasSuffix:@"*"])) {
            if (next=='(' && ![trimmed hasSuffix:@";"]) return @"function";
            if (next=='(' && columnOne) return @"function";   /* a prototype at column one */
            if (columnOne && (next=='=' || next==';' || next=='[')) return @"variable";
        }
    }
    return nil;
}

/* Split one shell command line as xcodebuild prints it: backslash escapes and single/double quotes. */
static NSArray *PCDevShellWords(NSString *line)
{
    NSMutableArray *words=[NSMutableArray array];
    NSMutableString *word=nil; unichar quote=0; NSUInteger i;
    for (i=0U;i<[line length];i++) {
        unichar c=[line characterAtIndex:i];
        if (quote!=0) {
            if (c==quote) quote=0;
            else if (c=='\\' && quote=='"' && i+1U<[line length]) { i++; [word appendFormat:@"%C",[line characterAtIndex:i]]; }
            else [word appendFormat:@"%C",c];
            continue;
        }
        if (c==' ' || c=='\t') { if (word!=nil) { [words addObject:word]; word=nil; } continue; }
        if (word==nil) word=[NSMutableString string];
        if (c=='"' || c=='\'') quote=c;
        else if (c=='\\' && i+1U<[line length]) { i++; [word appendFormat:@"%C",[line characterAtIndex:i]]; }
        else [word appendFormat:@"%C",c];
    }
    if (word!=nil) [words addObject:word];
    return (quote==0 ? words : nil);
}

static BOOL PCDevCompilerName(NSString *executable)
{
    NSString *base=[[executable lastPathComponent] lowercaseString];
    return ([base hasPrefix:@"gcc"] || [base hasPrefix:@"g++"] || [base isEqual:@"cc"] || [base isEqual:@"c++"] || [base hasPrefix:@"clang"] ||
            [base hasPrefix:@"llvm-gcc"] || [base hasPrefix:@"llvm-g++"] || [base hasPrefix:@"cc-"]);
}

/* The compile command for path in a retained xcodebuild log, as {arguments, directory}; nil when the log has none. */
static NSDictionary *PCDevRetainedCompileCommand(NSString *log, NSArray *paths)
{
    NSString *directory=nil; NSDictionary *found=nil;
    for (NSString *raw in [log componentsSeparatedByString:@"\n"]) {
        NSString *line=[raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([line hasPrefix:@"cd "]) { NSArray *cd=PCDevShellWords(line); directory=([cd count]==2U ? [cd objectAtIndex:1] : nil); continue; }
        if ([line rangeOfString:@" -c "].location==NSNotFound) continue;
        NSArray *words=PCDevShellWords(line);
        NSUInteger c=(words!=nil ? [words indexOfObject:@"-c"] : NSNotFound);
        if (c==NSNotFound || c+1U>=[words count] || !PCDevCompilerName([words objectAtIndex:0])) continue;
        NSString *source=[words objectAtIndex:c+1U];
        if (![source isAbsolutePath] && directory!=nil) source=[directory stringByAppendingPathComponent:source];
        if ([paths containsObject:[source stringByStandardizingPath]]) {
            found=[NSDictionary dictionaryWithObjectsAndKeys:words,@"arguments",(directory?:@""),@"directory",nil];
            break;   /* the first architecture is enough for a syntax check */
        }
    }
    return found;
}

/* A retained compiler is run only from the system's developer folders (the run_command toolchain roots), never from a path a
 * build log names elsewhere. */
static BOOL PCDevApprovedCompiler(NSString *executable)
{
    NSArray *roots=PCToolchainRoots();
    NSString *resolved;
    struct stat st;
    if (![executable isAbsolutePath] || ![[executable stringByStandardizingPath] isEqual:executable] || !PCDevCompilerName(executable)) return NO;
    if (![roots containsObject:[executable stringByDeletingLastPathComponent]]) return NO;
    resolved=[[executable stringByResolvingSymlinksInPath] stringByStandardizingPath];
    {   /* a link must end at a compiler in a toolchain folder, or in the installed Xcode's or Command Line Tools' own usr/bin */
        NSString *folder=[resolved stringByDeletingLastPathComponent];
        BOOL toolchain=([roots containsObject:folder] ||
            ([folder hasSuffix:@"/usr/bin"] && ([folder hasPrefix:@"/Applications/Xcode.app/Contents/Developer/"] || [folder hasPrefix:@"/Library/Developer/CommandLineTools/"])));
        if (!toolchain || !PCDevCompilerName(resolved)) return NO;
    }
    return (stat([resolved fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode));
}

/* The retained command made syntax-only.  Only flags that select the language, target, headers, macros, warnings and code
 * generation are kept; everything else (output and dependency files, plug-ins, tool and pass-through options, response files,
 * other inputs) is dropped, and the checked file is the one input.  Nothing is written. */
static NSArray *PCDevSyntaxOnlyArguments(NSArray *words, NSString *source)
{
    NSMutableArray *out=[NSMutableArray arrayWithObject:@"-fsyntax-only"];
    NSArray *withValue=[NSArray arrayWithObjects:@"-x",@"-arch",@"-I",@"-iquote",@"-isystem",@"-idirafter",@"-F",@"-D",@"-U",@"-include",@"-isysroot",nil];
    NSArray *prefixes=[NSArray arrayWithObjects:@"-I",@"-F",@"-D",@"-U",@"-std=",@"-O",@"-g",@"-m",@"-W",@"-f",@"-pipe",@"-ansi",@"-pedantic",@"-w",@"-nostdinc",
        @"-iquote",@"-isystem",@"-idirafter",@"-isysroot",nil];   /* audit DEV-05: their joined spellings (-isystem<dir>) as well */
    NSArray *refused=[NSArray arrayWithObjects:@"-Wl,",@"-Wa,",@"-Wp,",@"-mllvm",@"-fplugin",@"-fpass-plugin",@"-fprofile",@"-fdump",@"-fsave",@"-fcrash",@"-fmodule",@"-ftime-trace",@"-frewrite",@"-fsyntax-only",nil];
    NSUInteger i;
    for (i=1U;i<[words count];i++) {
        NSString *w=[words objectAtIndex:i];
        BOOL keep=NO;
        if ([withValue containsObject:w]) {
            if (i+1U<[words count] && ![[words objectAtIndex:i+1U] hasPrefix:@"-"]) { [out addObject:w]; [out addObject:[words objectAtIndex:i+1U]]; }
            i++; continue;
        }
        for (NSString *prefix in prefixes) if ([w hasPrefix:prefix]) { keep=YES; break; }
        for (NSString *prefix in refused) if ([w hasPrefix:prefix]) { keep=NO; break; }
        if (keep) [out addObject:w];
    }
    [out addObject:source];
    return out;
}

static NSString *PCDevLanguageForExtension(NSString *extension)
{
    if ([extension isEqual:@"m"]) return @"objective-c";
    if ([extension isEqual:@"mm"]) return @"objective-c++";
    if ([extension isEqual:@"c"]) return @"c";
    if ([extension isEqual:@"cc"] || [extension isEqual:@"cp"] || [extension isEqual:@"cpp"] || [extension isEqual:@"cxx"]) return @"c++";
    return nil;
}

/* Folders holding headers and the first prefix header, bounded; build output, version control and project bundles are skipped. */
static void PCDevHeaderFolders(NSString *root, NSMutableArray *folders, NSString **prefix)
{
    NSMutableArray *queue=[NSMutableArray arrayWithObject:@""];
    NSFileManager *files=[NSFileManager defaultManager];
    NSUInteger visited=0U;
    while ([queue count]>0U && visited<2000U && [folders count]<300U) {
        NSString *relative=[queue objectAtIndex:0], *folder=([relative length]==0U ? root : [root stringByAppendingPathComponent:relative]);
        BOOL headers=NO;
        [queue removeObjectAtIndex:0]; visited++;
        for (NSString *name in [files contentsOfDirectoryAtPath:folder error:NULL]) {
            NSString *path=[folder stringByAppendingPathComponent:name], *extension=[[name pathExtension] lowercaseString];
            struct stat st;
            if ([name hasPrefix:@"."] || lstat([path fileSystemRepresentation],&st)!=0) continue;
            if (S_ISDIR(st.st_mode)) {
                if (![name isEqual:@"build"] && ![extension isEqual:@"xcodeproj"] && ![extension isEqual:@"app"] && ![extension isEqual:@"framework"] && [[relative pathComponents] count]<8U)
                    [queue addObject:([relative length]==0U ? name : [relative stringByAppendingPathComponent:name])];
            } else if (S_ISREG(st.st_mode)) {
                if ([extension isEqual:@"h"] || [extension isEqual:@"hh"] || [extension isEqual:@"hpp"]) headers=YES;
                if ([extension isEqual:@"pch"] && prefix!=NULL && *prefix==nil) *prefix=path;
            }
        }
        if (headers) [folders addObject:folder];
    }
}

static NSString *PCDevPlatformCompiler(void)
{
    NSArray *candidates=[NSArray arrayWithObjects:@"/usr/bin/gcc-4.0",@"/usr/bin/gcc",@"/usr/bin/cc",nil];
    for (NSString *path in candidates) if ([[NSFileManager defaultManager] isExecutableFileAtPath:path]) return path;
    return nil;
}

/* 24 upper-case hex digits not already present in text (Xcode's object identifier form). */
static NSString *PCDevProjectIdentifier(NSString *text, NSString *seed)
{
    unsigned int attempt;
    for (attempt=0U;attempt<64U;attempt++) {
        NSString *digest=[PCFileTransaction sha256ForData:[[NSString stringWithFormat:@"%@|%u|%f",seed,attempt,[NSDate timeIntervalSinceReferenceDate]] dataUsingEncoding:NSUTF8StringEncoding]];
        NSString *identifier=[[digest substringToIndex:24U] uppercaseString];
        if ([text rangeOfString:identifier].location==NSNotFound) return identifier;
    }
    return nil;
}

/* Insert line after the "key = (" line inside the object identifier's block; NO when the block or list is not found. */
static BOOL PCDevInsertIntoObjectList(NSMutableString *text, NSString *identifier, NSString *key, NSString *line)
{
    NSRange start=[text rangeOfString:[NSString stringWithFormat:@"\n\t\t%@ ",identifier]];
    if (start.location==NSNotFound) start=[text rangeOfString:[NSString stringWithFormat:@"\n\t\t%@=",identifier]];
    if (start.location==NSNotFound) return NO;
    NSRange end=[text rangeOfString:@"\n\t\t};" options:0 range:NSMakeRange(NSMaxRange(start),[text length]-NSMaxRange(start))];
    NSRange list=[text rangeOfString:[key stringByAppendingString:@" = ("] options:0 range:NSMakeRange(NSMaxRange(start),[text length]-NSMaxRange(start))];
    if (end.location==NSNotFound || list.location==NSNotFound || list.location>end.location) return NO;
    NSRange lineEnd=[text rangeOfString:@"\n" options:0 range:NSMakeRange(NSMaxRange(list),[text length]-NSMaxRange(list))];
    if (lineEnd.location==NSNotFound) return NO;
    [text insertString:line atIndex:NSMaxRange(lineEnd)];
    return YES;
}

static BOOL PCDevInsertBeforeMarker(NSMutableString *text, NSString *marker, NSString *line)
{
    NSRange r=[text rangeOfString:marker];
    if (r.location==NSNotFound) return NO;
    [text insertString:line atIndex:r.location];
    return YES;
}

@implementation PCToolExecutor (PCDevelopmentTools)

- (NSDictionary *)developmentFindSymbol:(NSDictionary *)arguments
{
    NSString *name=PCDevSymbolName([arguments objectForKey:@"name"]), *error=nil;
    PCWorkspaceReadCause cause=PCWorkspaceReadUnknown;
    BOOL references=(![[arguments objectForKey:@"include_references"] isKindOfClass:[NSNumber class]] || [[arguments objectForKey:@"include_references"] boolValue]);
    NSArray *sourceExtensions=[NSArray arrayWithObjects:@"h",@"hh",@"hpp",@"pch",@"m",@"mm",@"c",@"cc",@"cp",@"cpp",@"cxx",@"def",@"r",nil];
    NSMutableArray *definitions=[NSMutableArray array], *uses=[NSMutableArray array];
    NSUInteger useCount=0U, unclassified=0U;
    if (!_codingTask) return PCDevRefusal(@"find_symbol is a Development tool.");
    if (name==nil) return PCDevRefusal(@"Give one C or Objective-C name: letters, digits and underscore, not starting with a digit.");
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSDictionary *found=[[_workspace searchText:name relativePath:@"" maxResults:10000U skipMatches:0U fileGlob:nil corpus:nil error:&error cause:&cause] retain];
    [error retain];
    [pool drain];
    [found autorelease]; [error autorelease];
    if (found==nil) {
        if (cause==PCWorkspaceReadEnvironment || cause==PCWorkspaceReadHost || cause==PCWorkspaceReadHostCapacity)
            return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,(error?:@"The workspace could not be searched."),nil);
        return PCRefusalModel(@"WORKSPACE",@"WORKSPACE_READ_REFUSED",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,(error?:@"The workspace could not be searched for that name."));
    }
    for (NSDictionary *match in [found objectForKey:@"matches"]) {
        NSString *path=[match objectForKey:@"path"], *text=[match objectForKey:@"text"], *kind;
        NSArray *locations;
        if (![path isKindOfClass:[NSString class]] || ![text isKindOfClass:[NSString class]] || ![sourceExtensions containsObject:[[path pathExtension] lowercaseString]]) continue;
        locations=PCDevWholeWordLocations(text,name);
        if ([locations count]==0U && [text hasSuffix:[NSString stringWithFormat:@"%C",(unichar)0x2026]]) {
            /* audit DEV-06: the search preview stops at 500 characters, so the name may lie beyond it: keep the line as an
             * unclassified use instead of dropping it. */
            unclassified++; useCount++;
            if (references && [uses count]<200U)
                [uses addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",([match objectForKey:@"line"]?:[NSNumber numberWithInt:0]),@"line",
                    [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]],@"text",@"UNCLASSIFIED_LONG_LINE",@"kind",nil]];
            continue;
        }
        if ([locations count]==0U) continue;
        kind=PCDevDefinitionKind(text,name,path,locations);
        NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:path,@"path",([match objectForKey:@"line"]?:[NSNumber numberWithInt:0]),@"line",
            [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]],@"text",kind,@"kind",nil];
        if (kind!=nil) [definitions addObject:entry];
        else { useCount++; if (references && [uses count]<200U) [uses addObject:entry]; }
    }
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:name,@"name",definitions,@"definitions",
        [NSNumber numberWithUnsignedInteger:[definitions count]],@"definition_count",[NSNumber numberWithUnsignedInteger:useCount],@"reference_count",
        [NSNumber numberWithBool:([[found objectForKey:@"truncated"] boolValue] || [[found objectForKey:@"has_more"] boolValue])],@"search_truncated",nil];
    if (references) { [payload setObject:uses forKey:@"references"]; [payload setObject:[NSNumber numberWithBool:(useCount>[uses count])] forKey:@"references_truncated"]; }
    if ([found objectForKey:@"coverage"]!=nil) [payload setObject:[found objectForKey:@"coverage"] forKey:@"coverage"];
    if ([[payload objectForKey:@"search_truncated"] boolValue]) [payload setObject:@"The name is so common that the search stopped at 10,000 matching lines, so definitions and uses may be missing. Search a narrower name, or read the likely file." forKey:@"truncation_note"];
    if (unclassified>0U) {
        [payload setObject:[NSNumber numberWithUnsignedInteger:unclassified] forKey:@"unclassified_long_lines"];
        [payload setObject:@"Some matching lines are longer than 500 characters and were not classified; one of them may hold the definition. Read those lines." forKey:@"classification_note"];
    }
    if ([definitions count]==0U) [payload setObject:@"No definition was recognised. The name may come from a system header or framework, or be declared in a form these plain-text rules do not recognise; the references still show where it is used." forKey:@"note"];
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"find_symbol",@"action",payload,@"result",nil];
}

- (NSDictionary *)developmentCheckFile:(NSDictionary *)arguments
{
    NSString *relative=[arguments objectForKey:@"path"], *pathError=nil, *root=[_workspace rootPath];
    PCWorkspaceReadCause pathCause=PCWorkspaceReadUnknown;
    if (!_codingTask) return PCDevRefusal(@"check_file is a Development tool.");
    NSString *canonical=([relative isKindOfClass:[NSString class]] ? [self canonicalExistingWorkspacePathForRelativePath:relative error:&pathError cause:&pathCause] : nil);
    if (canonical==nil && (pathCause==PCWorkspaceReadEnvironment || pathCause==PCWorkspaceReadHost))
        return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,(pathError?:@"The file is unavailable."),nil);
    if (canonical==nil) return PCDevRefusal((pathError?:@"Name an existing workspace source file."));
    NSString *extension=[[canonical pathExtension] lowercaseString], *language=PCDevLanguageForExtension(extension);
    if (language==nil) return PCDevRefusal(@"check_file compiles a .c, .m, .mm, .cp or .cpp file. A header is checked through a source file that includes it.");

    /* The exact command of the newest Pantheon build that compiled this file. */
    NSArray *spellings=[NSArray arrayWithObjects:[canonical stringByStandardizingPath],[[root stringByAppendingPathComponent:relative] stringByStandardizingPath],
        [[[root stringByResolvingSymlinksInPath] stringByAppendingPathComponent:relative] stringByStandardizingPath],nil];
    NSDictionary *command=nil; NSString *method=@"retained_build_command", *buildIdentifier=nil;
    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:root] autorelease];
    for (NSDictionary *record in [store recentBuildsWithLimit:10U failure:NULL]) {
        NSString *logPath=[record objectForKey:@"log_path"];
        NSDictionary *attributes=([logPath isKindOfClass:[NSString class]] ? [[NSFileManager defaultManager] attributesOfItemAtPath:logPath error:NULL] : nil);
        if (attributes==nil || [[attributes objectForKey:NSFileSize] unsignedLongLongValue]>32ULL*1024ULL*1024ULL) continue;
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        NSData *bytes=[NSData dataWithContentsOfFile:logPath];
        NSString *log=(bytes!=nil ? [[[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding] autorelease] : nil);
        if (log==nil && bytes!=nil) log=[[[NSString alloc] initWithData:bytes encoding:NSISOLatin1StringEncoding] autorelease];
        command=[PCDevRetainedCompileCommand(log,spellings) retain];
        [pool drain];
        [command autorelease];
        if (command!=nil) { buildIdentifier=[record objectForKey:@"build_identifier"]; break; }
    }
    NSString *executable, *directory, *untrusted=nil; NSMutableArray *argv;
    if (command!=nil && !PCDevApprovedCompiler([[command objectForKey:@"arguments"] objectAtIndex:0])) {
        untrusted=[[[command objectForKey:@"arguments"] objectAtIndex:0] retain]; [untrusted autorelease];
        command=nil; buildIdentifier=nil; method=@"approximate";
    }
    if (command!=nil) {
        NSArray *words=[command objectForKey:@"arguments"];
        executable=[words objectAtIndex:0];
        argv=[NSMutableArray arrayWithArray:PCDevSyntaxOnlyArguments(words,canonical)];
        directory=([[command objectForKey:@"directory"] length]>0U ? [command objectForKey:@"directory"] : [canonical stringByDeletingLastPathComponent]);
    } else {
        NSMutableArray *folders=[NSMutableArray array]; NSString *prefix=nil;
        method=@"approximate";
        executable=PCDevPlatformCompiler();
        if (executable==nil) return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,@"No C compiler (gcc-4.0, gcc or cc) is installed in /usr/bin.",nil);
        PCDevHeaderFolders(root,folders,&prefix);
        argv=[NSMutableArray arrayWithObjects:@"-fsyntax-only",@"-x",language,nil];
        for (NSString *folder in folders) [argv addObject:[@"-I" stringByAppendingString:folder]];
        if (prefix!=nil && ([language hasPrefix:@"objective-c"])) { [argv addObject:@"-include"]; [argv addObject:prefix]; }
        [argv addObject:canonical];
        directory=root;
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:executable])
        return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,[NSString stringWithFormat:@"The compiler %@ is not available on this Mac.",executable],nil);

    /* Output goes to a private temporary file, so a large error listing cannot block the compiler; bounded by two minutes. */
    NSString *outputPath=[NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"pantheon-check-%@.txt",[[NSProcessInfo processInfo] globallyUniqueString]]];
    if (![[NSFileManager defaultManager] createFileAtPath:outputPath contents:[NSData data] attributes:[NSDictionary dictionaryWithObject:[NSNumber numberWithShort:0600] forKey:NSFilePosixPermissions]])
        return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,@"A temporary file for the compiler output could not be created.",nil);
    NSFileHandle *output=[NSFileHandle fileHandleForWritingAtPath:outputPath];
    NSTask *task=[[[NSTask alloc] init] autorelease];
    BOOL timedOut=NO, stopped=NO; int status=-1; NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:120.0], *started=[NSDate date];
    if (_checkStopRequested) { [output closeFile]; [[NSFileManager defaultManager] removeItemAtPath:outputPath error:NULL]; return PCDevRefusal(@"check_file was stopped by the user."); }
    [task setLaunchPath:executable]; [task setArguments:argv]; [task setCurrentDirectoryPath:directory];
    [task setStandardOutput:output]; [task setStandardError:output]; [task setStandardInput:[NSFileHandle fileHandleWithNullDevice]];
    @try { [task launch]; }
    @catch (NSException *exception) {
        [output closeFile]; [[NSFileManager defaultManager] removeItemAtPath:outputPath error:NULL];
        return PCRefusalEnvironment(@"WORKSPACE",@"WORKSPACE_READ_UNAVAILABLE",PC_DISP_CAPABILITY_ADMISSIBILITY,[NSString stringWithFormat:@"The compiler could not be started: %@",[exception reason]],nil);
    }
    while ([task isRunning]) {
        struct stat written;
        if (_checkStopRequested) { stopped=YES; timedOut=YES; break; }
        if ([deadline timeIntervalSinceNow]<0.0 || (stat([outputPath fileSystemRepresentation],&written)==0 && written.st_size>(off_t)(16*1024*1024))) { timedOut=YES; break; }
        usleep(20000);
    }
    if (timedOut) {   /* stop it; one that ignores the request is killed after five seconds */
        unsigned waited=0U;
        [task terminate];
        while ([task isRunning] && waited<250U) { usleep(20000); waited++; }
        if ([task isRunning]) kill([task processIdentifier],SIGKILL);
    }
    [task waitUntilExit];
    status=[task terminationStatus];
    [output closeFile];
    if (_checkStopRequested) stopped=YES;   /* a Stop from admission to here, even one the polling loop never saw */
    if (stopped) { [[NSFileManager defaultManager] removeItemAtPath:outputPath error:NULL]; return PCDevRefusal(@"check_file was stopped by the user."); }
    NSFileHandle *reader=[NSFileHandle fileHandleForReadingAtPath:outputPath];
    NSData *bytes=[reader readDataOfLength:1024U*1024U];   /* diagnostics beyond the first megabyte are not read */
    [reader closeFile];
    [[NSFileManager defaultManager] removeItemAtPath:outputPath error:NULL];
    NSString *text=(bytes!=nil ? [[[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding] autorelease] : nil);
    if (text==nil && bytes!=nil) text=[[[NSString alloc] initWithData:bytes encoding:NSISOLatin1StringEncoding] autorelease];
    if (text==nil) text=@"";
    NSArray *diagnostics=[PCBuildDiagnosticParser diagnosticsFromBuildLog:text workspaceRoot:root invocationDirectory:directory];
    NSUInteger errors=0U, warnings=0U;
    for (NSDictionary *d in diagnostics) { if ([[d objectForKey:@"severity"] isEqual:@"error"]) errors++; else if ([[d objectForKey:@"severity"] isEqual:@"warning"]) warnings++; }
    BOOL compiles=(!timedOut && status==0 && errors==0U);
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithObjectsAndKeys:relative,@"path",method,@"method",[NSNumber numberWithBool:compiles],@"compiles",
        [NSNumber numberWithInt:status],@"exit_status",[NSNumber numberWithBool:timedOut],@"timed_out",executable,@"compiler",
        diagnostics,@"diagnostics",[NSNumber numberWithUnsignedInteger:errors],@"error_count",[NSNumber numberWithUnsignedInteger:warnings],@"warning_count",
        [NSNumber numberWithDouble:-[started timeIntervalSinceNow]],@"seconds",nil];
    if (buildIdentifier!=nil) [payload setObject:buildIdentifier forKey:@"command_from_build"];
    if ([method isEqual:@"approximate"]) [payload setObject:@"No Pantheon build has compiled this file, so the project's own flags are unknown; this used the platform compiler with the workspace's header folders and prefix header. Errors about missing frameworks or settings may not apply to the real build." forKey:@"note"];
    if (!compiles && [diagnostics count]==0U) [payload setObject:([text length]>4000U ? [text substringToIndex:4000U] : text) forKey:@"compiler_output"];
    if (timedOut) [payload setObject:@"The check took longer than two minutes, or wrote more than 16 MB of output, and was stopped." forKey:@"note"];
    if (untrusted!=nil) [payload setObject:[NSString stringWithFormat:@"The last build compiled this file with %@, which is outside the system's developer folders, so it was not run; this check used the platform compiler instead. Errors about missing frameworks or settings may not apply to the real build.",untrusted] forKey:@"note"];
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"check_file",@"action",payload,@"result",nil];
}

/* The apply_patch arguments that add relative to the project, or a refusal in *refusal. */
- (NSDictionary *)developmentProjectPatchForArguments:(NSDictionary *)arguments refusal:(NSDictionary **)refusal
{
    NSString *relative=[arguments objectForKey:@"path"], *pathError=nil, *root=[_workspace rootPath], *discoveryError=nil;
    PCWorkspaceReadCause pathCause=PCWorkspaceReadUnknown, discoveryCause=PCWorkspaceReadUnknown;
    NSString *wantedTarget=([[arguments objectForKey:@"target"] isKindOfClass:[NSString class]] ? [arguments objectForKey:@"target"] : @"");
    *refusal=nil;
    if (!_codingTask) { *refusal=PCDevRefusal(@"add_file_to_project is a Development tool."); return nil; }
    NSString *canonical=([relative isKindOfClass:[NSString class]] ? [self canonicalExistingWorkspacePathForRelativePath:relative error:&pathError cause:&pathCause] : nil);
    if (canonical==nil) { *refusal=PCDevRefusal((pathError?:@"Name an existing workspace file; create it first with create_file.")); return nil; }
    NSString *extension=[[canonical pathExtension] lowercaseString];
    NSDictionary *types=[NSDictionary dictionaryWithObjectsAndKeys:@"sourcecode.c.objc",@"m",@"sourcecode.cpp.objcpp",@"mm",@"sourcecode.c.c",@"c",
        @"sourcecode.cpp.cpp",@"cpp",@"sourcecode.cpp.cpp",@"cc",@"sourcecode.cpp.cpp",@"cp",@"sourcecode.cpp.cpp",@"cxx",
        @"sourcecode.c.h",@"h",@"sourcecode.cpp.h",@"hh",@"sourcecode.cpp.h",@"hpp",nil];
    NSString *fileType=[types objectForKey:extension];
    BOOL compiled=(PCDevLanguageForExtension(extension)!=nil);
    if (fileType==nil) { *refusal=PCDevRefusal(@"add_file_to_project adds .c, .m, .mm, .cpp source files and .h headers."); return nil; }
    NSString *project=[PCBuildSystemDiscovery preferredXcodeProjectAtWorkspaceRoot:root error:&discoveryError cause:&discoveryCause];
    if (project==nil) { *refusal=PCDevRefusal((discoveryError?:@"This workspace has no Xcode project to add the file to.")); return nil; }
    NSString *projectFolder=[[[project stringByDeletingLastPathComponent] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *file=[[canonical stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *sourceRelative=nil, *fileName=[file lastPathComponent];
    {   /* relative to the project's folder; a file elsewhere in the workspace is reached with ../ */
        NSArray *from=[projectFolder pathComponents], *to=[file pathComponents];
        NSString *workspaceRoot=[[root stringByResolvingSymlinksInPath] stringByStandardizingPath];
        NSMutableArray *parts=[NSMutableArray array];
        NSUInteger common=0U, i;
        if (![file hasPrefix:[workspaceRoot stringByAppendingString:@"/"]]) { *refusal=PCDevRefusal(@"The file must be inside the workspace."); return nil; }
        while (common<[from count] && common<[to count] && [[from objectAtIndex:common] isEqual:[to objectAtIndex:common]]) common++;
        for (i=common;i<[from count];i++) [parts addObject:@".."];
        for (i=common;i<[to count];i++) [parts addObject:[to objectAtIndex:i]];
        sourceRelative=[parts componentsJoinedByString:@"/"];
    }
    if ([sourceRelative rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"\"\\\n\r\t"]].location!=NSNotFound) {
        *refusal=PCDevRefusal(@"The file's name or folder contains a quote, backslash or line break; rename it, or add it in Xcode."); return nil;
    }
    NSString *pbx=[project stringByAppendingPathComponent:@"project.pbxproj"];
    NSData *data=[NSData dataWithContentsOfFile:pbx];
    NSString *text=(data!=nil ? [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease] : nil);
    NSString *pbxRelative=nil;
    NSString *resolvedRoot=[[root stringByResolvingSymlinksInPath] stringByStandardizingPath], *resolvedPbx=[[pbx stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([resolvedPbx hasPrefix:[resolvedRoot stringByAppendingString:@"/"]]) pbxRelative=[resolvedPbx substringFromIndex:[resolvedRoot length]+1U];
    if (text==nil || pbxRelative==nil) { *refusal=PCDevRefusal(@"The project file could not be read as UTF-8 text inside the workspace."); return nil; }
    NSString *parseError=nil; NSPropertyListFormat format;
    NSDictionary *plist=[NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:&format errorDescription:&parseError];
    [parseError release];   /* -propertyListFromData:...errorDescription: returns an owned string (Leopard documentation) */
    NSDictionary *objects=([plist isKindOfClass:[NSDictionary class]] ? [plist objectForKey:@"objects"] : nil);
    NSDictionary *rootObject=([objects isKindOfClass:[NSDictionary class]] ? [objects objectForKey:[plist objectForKey:@"rootObject"]] : nil);
    NSString *mainGroup=[rootObject objectForKey:@"mainGroup"];
    if (![rootObject isKindOfClass:[NSDictionary class]] || ![mainGroup isKindOfClass:[NSString class]]) { *refusal=PCDevRefusal(@"The project file has an unexpected layout; add the file in Xcode instead."); return nil; }
    for (NSString *identifier in objects) {
        NSDictionary *object=[objects objectForKey:identifier];
        if (![object isKindOfClass:[NSDictionary class]] || ![[object objectForKey:@"isa"] isEqual:@"PBXFileReference"]) continue;
        NSString *path=[object objectForKey:@"path"];
        if ([path isKindOfClass:[NSString class]] && [[path lastPathComponent] isEqual:fileName]) { *refusal=PCDevRefusal([NSString stringWithFormat:@"A file named %@ is already in the project (%@). If this is a different file with the same name, add it in Xcode, which can show both.",fileName,path]); return nil; }
    }
    NSString *targetIdentifier=nil, *targetName=nil, *phase=nil;
    for (NSString *identifier in [rootObject objectForKey:@"targets"]) {
        NSDictionary *target=[objects objectForKey:identifier];
        if (![target isKindOfClass:[NSDictionary class]]) continue;
        if ([wantedTarget length]==0U || [[target objectForKey:@"name"] isEqual:wantedTarget]) { targetIdentifier=identifier; targetName=[target objectForKey:@"name"]; break; }
    }
    if (targetIdentifier==nil) { *refusal=PCDevRefusal([NSString stringWithFormat:@"The project has no target named %@.",wantedTarget]); return nil; }
    for (NSString *identifier in [[objects objectForKey:targetIdentifier] objectForKey:@"buildPhases"])
        if ([[[objects objectForKey:identifier] objectForKey:@"isa"] isEqual:@"PBXSourcesBuildPhase"]) { phase=identifier; break; }
    if (compiled && phase==nil) { *refusal=PCDevRefusal([NSString stringWithFormat:@"Target %@ has no Compile Sources phase.",targetName]); return nil; }

    NSString *reference=PCDevProjectIdentifier(text,[@"ref|" stringByAppendingString:sourceRelative]);
    NSString *build=PCDevProjectIdentifier(text,[@"build|" stringByAppendingString:sourceRelative]);
    NSMutableString *updated=[NSMutableString stringWithString:text];
    NSString *quotedPath=([sourceRelative rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./"] invertedSet]].location==NSNotFound ?
        sourceRelative : [NSString stringWithFormat:@"\"%@\"",sourceRelative]);
    NSString *quotedName=([fileName rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./"] invertedSet]].location==NSNotFound ?
        fileName : [NSString stringWithFormat:@"\"%@\"",fileName]);
    BOOL placed=(reference!=nil && build!=nil &&
        PCDevInsertBeforeMarker(updated,@"/* End PBXFileReference section */",[NSString stringWithFormat:@"\t\t%@ /* %@ */ = {isa = PBXFileReference; fileEncoding = 4; lastKnownFileType = %@; name = %@; path = %@; sourceTree = SOURCE_ROOT; };\n",reference,fileName,fileType,quotedName,quotedPath]) &&
        PCDevInsertIntoObjectList(updated,mainGroup,@"children",[NSString stringWithFormat:@"\t\t\t\t%@ /* %@ */,\n",reference,fileName]));
    if (placed && compiled)
        placed=(PCDevInsertBeforeMarker(updated,@"/* End PBXBuildFile section */",[NSString stringWithFormat:@"\t\t%@ /* %@ in Sources */ = {isa = PBXBuildFile; fileRef = %@ /* %@ */; };\n",build,fileName,reference,fileName]) &&
                PCDevInsertIntoObjectList(updated,phase,@"files",[NSString stringWithFormat:@"\t\t\t\t%@ /* %@ in Sources */,\n",build,fileName]));
    /* Verify by reading the result back: the new entries must be where Xcode looks for them. */
    NSString *verifyError=nil;
    NSDictionary *after=(placed ? [NSPropertyListSerialization propertyListFromData:[updated dataUsingEncoding:NSUTF8StringEncoding] mutabilityOption:NSPropertyListImmutable format:&format errorDescription:&verifyError] : nil);
    [verifyError release];
    NSDictionary *afterObjects=[after objectForKey:@"objects"];
    BOOL verified=([[[afterObjects objectForKey:reference] objectForKey:@"isa"] isEqual:@"PBXFileReference"] &&
                   [[[afterObjects objectForKey:reference] objectForKey:@"path"] isEqual:sourceRelative] &&
                   [[[afterObjects objectForKey:reference] objectForKey:@"name"] isEqual:fileName] &&
                   [[[afterObjects objectForKey:mainGroup] objectForKey:@"children"] containsObject:reference] &&
                   (!compiled || ([[[afterObjects objectForKey:build] objectForKey:@"fileRef"] isEqual:reference] && [[[afterObjects objectForKey:phase] objectForKey:@"files"] containsObject:build])));
    if (!verified) { *refusal=PCDevRefusal(@"The project file has an unexpected layout, so the change could not be placed and verified; add the file in Xcode instead."); return nil; }
    return [NSDictionary dictionaryWithObjectsAndKeys:pbxRelative,@"path",[PCFileTransaction sha256ForData:data],@"expected_sha256",text,@"old_text",updated,@"new_text",nil];
}


/* ---- 13 Dec (owner, agreed with Astra): report_problems.  The model's unfixed findings as data, not prose: each has an
 * ID, file, line range, kind, description and suggested change; a finding is closed only by naming its ID.  The whole
 * call is checked before anything is accepted; the accepted result, retained by the conductor, is the only record. ---- */

static BOOL PCDevPlainInteger(id value, unsigned long *out)
{
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    double d=[value doubleValue];
    if (d<1.0 || d>2147483647.0 || d!=(double)(unsigned long)d) return NO;
    if (out!=NULL) *out=(unsigned long)d;
    return YES;
}

static BOOL PCDevOnlyKeys(NSDictionary *object, NSArray *allowed)
{
    for (id key in object) if (![allowed containsObject:key]) return NO;
    return YES;
}

static NSUInteger PCDevUTF8Length(NSString *text) { return [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]; }

static NSDictionary *PCDevReportRefusal(NSString *message)
{
    return PCRefusalModel(@"DEVELOPMENT",@"PROBLEM_REPORT_REFUSED",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,message);
}

/* A local ID ("P1"), or a qualified one ("LINEAGE-<hex>/P1"). */
static BOOL PCDevFindingLocalID(NSString *text)
{
    NSUInteger i, n=[text length];
    if (n==0U || n>32U) return NO;
    for (i=0U;i<n;i++) { unichar c=[text characterAtIndex:i]; if (!(PCDevIdentifierCharacter(c) || c=='-')) return NO; }
    return [[NSCharacterSet letterCharacterSet] characterIsMember:[text characterAtIndex:0U]];
}

- (NSString *)developmentRelativeLocation:(id)path first:(id)first last:(id)last refusal:(NSString **)refusal lines:(NSMutableDictionary *)lineCounts
{
    NSString *pathError=nil, *root=[[[_workspace rootPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    PCWorkspaceReadCause cause=PCWorkspaceReadUnknown; unsigned long a=0UL, b=0UL;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) { *refusal=@"path must be a workspace-relative file path."; return nil; }
    if (!PCDevPlainInteger(first,&a) || !PCDevPlainInteger(last,&b)) { *refusal=[NSString stringWithFormat:@"%@: first_line and last_line must be whole numbers from 1.",path]; return nil; }
    if (b<a) { *refusal=[NSString stringWithFormat:@"%@: last_line is before first_line.",path]; return nil; }
    NSString *canonical=[self canonicalExistingWorkspacePathForRelativePath:path error:&pathError cause:&cause];
    if (canonical==nil || ![canonical hasPrefix:[root stringByAppendingString:@"/"]]) { *refusal=[NSString stringWithFormat:@"%@: %@",path,(pathError?:@"not an existing file in the workspace.")]; return nil; }
    NSString *relative=[canonical substringFromIndex:[root length]+1U];
    NSString *key=[NSString stringWithFormat:@"%@\n%lu",relative,b];
    if ([lineCounts objectForKey:key]==nil) {   /* the range's last line must be one read_file_range can show */
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init]; NSString *rangeError=nil; PCWorkspaceReadCause rangeCause=PCWorkspaceReadUnknown;
        BOOL exists=(b<=(unsigned long)UINT_MAX && [_workspace readFileRangeAtRelativePath:relative startLine:(unsigned int)b lineCount:1U fromEnd:NO corpus:nil error:&rangeError cause:&rangeCause]!=nil);
        [pool drain];
        [lineCounts setObject:[NSNumber numberWithBool:exists] forKey:key];
    }
    if (![[lineCounts objectForKey:key] boolValue]) { *refusal=[NSString stringWithFormat:@"%@: line %lu is past the end of the file, or the file cannot be read as text. Take line numbers from read_file_range.",relative,b]; return nil; }
    return relative;
}

- (NSDictionary *)developmentReportProblems:(NSDictionary *)arguments
{
    NSArray *problems=[arguments objectForKey:@"problems"], *closed=[arguments objectForKey:@"closed"];
    NSArray *kinds=[NSArray arrayWithObjects:@"build_error",@"bug",@"latent_bug",@"crash",@"memory",@"warning",@"style",@"performance",@"other",nil];
    NSMutableArray *outProblems=[NSMutableArray array], *outClosed=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set]; NSMutableDictionary *lineCounts=[NSMutableDictionary dictionary];
    NSString *lineage=_developmentFindingLineage, *why=nil, *encoded=nil;
    if (!_codingTask) return PCDevReportRefusal(@"report_problems is a Development tool.");
    if ([lineage length]==0U) return PCDevReportRefusal(@"This task has no identity to report findings under; reporting is unavailable.");
    if (![arguments isKindOfClass:[NSDictionary class]] || !PCDevOnlyKeys(arguments,[NSArray arrayWithObjects:@"problems",@"closed",nil]) || ![problems isKindOfClass:[NSArray class]] || ![closed isKindOfClass:[NSArray class]])
        return PCDevReportRefusal(@"report_problems takes exactly two arrays, problems and closed; use [] for either when it has nothing.");
    encoded=[PCJSON stringify:arguments];
    if (encoded==nil || PCDevUTF8Length(encoded)>65536U) return PCDevReportRefusal(@"This report is over 64 KB; split it into several report_problems calls.");
    if ([problems count]+[closed count]>32U) return PCDevReportRefusal(@"At most 32 entries (problems and closed together) per call; split the report.");
    for (NSUInteger index=0U;index<[problems count];index++) {
        NSDictionary *p=[problems objectAtIndex:index]; NSMutableArray *related=[NSMutableArray array];
        NSString *ident, *qualified, *relative, *kind, *description, *suggestion; NSArray *rel;
        NSString *where=[NSString stringWithFormat:@"problems[%lu]",(unsigned long)index];
        if (![p isKindOfClass:[NSDictionary class]] || !PCDevOnlyKeys(p,[NSArray arrayWithObjects:@"id",@"path",@"first_line",@"last_line",@"kind",@"description",@"suggestion",@"related",nil]))
            return PCDevReportRefusal([where stringByAppendingString:@": each problem has only id, path, first_line, last_line, kind, description, suggestion and related."]);
        ident=[p objectForKey:@"id"]; kind=[p objectForKey:@"kind"]; description=[p objectForKey:@"description"]; suggestion=[p objectForKey:@"suggestion"]; rel=[p objectForKey:@"related"];
        if (![ident isKindOfClass:[NSString class]]) return PCDevReportRefusal([where stringByAppendingString:@": id is required."]);
        if (PCDevFindingLocalID(ident)) qualified=[NSString stringWithFormat:@"%@/%@",lineage,ident];
        else if ([_developmentFixTargetIDs containsObject:ident] || [_developmentKnownFindingIDs containsObject:ident]) qualified=ident;
        else return PCDevReportRefusal([NSString stringWithFormat:@"%@: id %@ is not a short ID (letters, digits, _ or -, up to 32, starting with a letter) or a finding this task may update.",where,ident]);
        if ([seen containsObject:qualified]) return PCDevReportRefusal([NSString stringWithFormat:@"%@: id %@ appears twice in this call.",where,ident]);
        if (![kind isKindOfClass:[NSString class]] || ![kinds containsObject:kind]) return PCDevReportRefusal([where stringByAppendingString:@": kind must be one of build_error, bug, latent_bug, crash, memory, warning, style, performance, other."]);
        if (![description isKindOfClass:[NSString class]] || [[description stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U || PCDevUTF8Length(description)>4096U)
            return PCDevReportRefusal([where stringByAppendingString:@": description is required, up to 4 KB."]);
        if (![suggestion isKindOfClass:[NSString class]] || PCDevUTF8Length(suggestion)>8192U) return PCDevReportRefusal([where stringByAppendingString:@": suggestion is the proposed change, up to 8 KB; use \"\" when there is none."]);
        if (![rel isKindOfClass:[NSArray class]] || [rel count]>12U) return PCDevReportRefusal([where stringByAppendingString:@": related is an array of up to 12 {path, first_line, last_line}; use [] when there are none."]);
        relative=[self developmentRelativeLocation:[p objectForKey:@"path"] first:[p objectForKey:@"first_line"] last:[p objectForKey:@"last_line"] refusal:&why lines:lineCounts];
        if (relative==nil) return PCDevReportRefusal([NSString stringWithFormat:@"%@: %@",where,why]);
        for (NSDictionary *r in rel) {
            NSString *other;
            if (![r isKindOfClass:[NSDictionary class]] || !PCDevOnlyKeys(r,[NSArray arrayWithObjects:@"path",@"first_line",@"last_line",nil])) return PCDevReportRefusal([where stringByAppendingString:@": each related place is {path, first_line, last_line}."]);
            other=[self developmentRelativeLocation:[r objectForKey:@"path"] first:[r objectForKey:@"first_line"] last:[r objectForKey:@"last_line"] refusal:&why lines:lineCounts];
            if (other==nil) return PCDevReportRefusal([NSString stringWithFormat:@"%@ related: %@",where,why]);
            [related addObject:[NSDictionary dictionaryWithObjectsAndKeys:other,@"path",[r objectForKey:@"first_line"],@"first_line",[r objectForKey:@"last_line"],@"last_line",nil]];
        }
        [seen addObject:qualified];
        [outProblems addObject:[NSDictionary dictionaryWithObjectsAndKeys:qualified,@"id",relative,@"path",[p objectForKey:@"first_line"],@"first_line",[p objectForKey:@"last_line"],@"last_line",
            kind,@"kind",description,@"description",suggestion,@"suggestion",related,@"related",nil]];
    }
    for (NSUInteger index=0U;index<[closed count];index++) {
        NSDictionary *c=[closed objectAtIndex:index]; NSString *ident, *qualified, *disposition, *reason;
        NSString *where=[NSString stringWithFormat:@"closed[%lu]",(unsigned long)index];
        if (![c isKindOfClass:[NSDictionary class]] || !PCDevOnlyKeys(c,[NSArray arrayWithObjects:@"id",@"disposition",@"reason",nil])) return PCDevReportRefusal([where stringByAppendingString:@": each closed entry has only id, disposition and reason."]);
        ident=[c objectForKey:@"id"]; disposition=[c objectForKey:@"disposition"]; reason=[c objectForKey:@"reason"];
        if (![ident isKindOfClass:[NSString class]]) return PCDevReportRefusal([where stringByAppendingString:@": id is required."]);
        qualified=(PCDevFindingLocalID(ident) ? [NSString stringWithFormat:@"%@/%@",lineage,ident] : ident);
        if (![_developmentKnownFindingIDs containsObject:qualified] && ![_developmentFixTargetIDs containsObject:qualified] && ![seen containsObject:qualified])
            return PCDevReportRefusal([NSString stringWithFormat:@"%@: %@ is not a finding this task reported or was asked to fix.",where,ident]);
        if ([seen containsObject:qualified]) {
            BOOL reportedHere=NO; for (NSDictionary *p in outProblems) if ([[p objectForKey:@"id"] isEqual:qualified]) reportedHere=YES;
            if (reportedHere) return PCDevReportRefusal([NSString stringWithFormat:@"%@: %@ is both reported and closed in this call.",where,ident]);
            return PCDevReportRefusal([NSString stringWithFormat:@"%@: %@ is closed twice in this call.",where,ident]);
        }
        if (![disposition isKindOfClass:[NSString class]] || !([disposition isEqual:@"fixed"] || [disposition isEqual:@"withdrawn"])) return PCDevReportRefusal([where stringByAppendingString:@": disposition is fixed or withdrawn."]);
        if (![reason isKindOfClass:[NSString class]] || [[reason stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U || PCDevUTF8Length(reason)>4096U)
            return PCDevReportRefusal([where stringByAppendingString:@": reason is required, up to 4 KB."]);
        [seen addObject:qualified];
        [outClosed addObject:[NSDictionary dictionaryWithObjectsAndKeys:qualified,@"id",disposition,@"disposition",reason,@"reason",nil]];
    }
    for (NSDictionary *p in outProblems) [_developmentKnownFindingIDs addObject:[p objectForKey:@"id"]];
    {
        NSMutableArray *ids=[NSMutableArray array]; for (NSDictionary *p in outProblems) [ids addObject:[p objectForKey:@"id"]];
        NSMutableArray *closedIDs=[NSMutableArray array]; for (NSDictionary *c in outClosed) [closedIDs addObject:[c objectForKey:@"id"]];
        NSDictionary *payload=[NSDictionary dictionaryWithObjectsAndKeys:lineage,@"lineage",outProblems,@"problems",outClosed,@"closed",
            [NSString stringWithFormat:@"Recorded %lu finding(s) and %lu closure(s). Refer to a finding by its ID to update or close it.",(unsigned long)[outProblems count],(unsigned long)[outClosed count]],@"summary",
            ids,@"reported_ids",closedIDs,@"closed_ids",nil];
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"report_problems",@"action",payload,@"result",nil];
    }
}

@end
