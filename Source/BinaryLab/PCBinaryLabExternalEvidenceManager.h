#import <Cocoa/Cocoa.h>

@class PCBinaryLabExternalEvidenceManager;

/* G5C16 rule FR (amend-provenance §4.2 B-11, §4.4.3): why a descendant-sensitive frontier could not be bound.
 * The caller maps it to SEARCH_COVERAGE_ROOT_INVALID / _ROOT_NOT_DIRECTORY / _CORPUS_LIMIT_REACHED (MODEL_INPUT),
 * SEARCH_COVERAGE_FRONTIER_UNAVAILABLE (ENVIRONMENT, 3) or SEARCH_COVERAGE_FRONTIER_UNSTABLE (ENVIRONMENT, 3). */
typedef enum {
    PCBLEXFrontierFailureNone = 0,
    PCBLEXFrontierFailureRootInvalid = 1,
    PCBLEXFrontierFailureRootNotDirectory = 2,
    PCBLEXFrontierFailureEntryBoundExceeded = 3,
    PCBLEXFrontierFailureSubdirectoryUnreadable = 4,
    PCBLEXFrontierFailureRemoteMountBelowRoot = 5,
    PCBLEXFrontierFailureEntryVanished = 6
} PCBLEXFrontierFailure;

@protocol PCBinaryLabExternalEvidenceProgressDelegate <NSObject>
- (void)binaryLabExternalEvidenceManager:(PCBinaryLabExternalEvidenceManager *)manager
                       didUpdateProgress:(NSDictionary *)progress;
- (BOOL)binaryLabExternalEvidenceManagerShouldCancelExternalEvidenceOperation:
    (PCBinaryLabExternalEvidenceManager *)manager;
@end

@interface PCBinaryLabExternalEvidenceManager : NSObject
{
    NSString *_workspaceRoot;
    NSString *_taskIdentifier;
    NSString *_searchMemoryPath;
    NSMutableDictionary *_managedMounts;
    NSMutableDictionary *_managedMountWitnesses; /* live mount-root descriptors and revoke watches */
    NSMutableDictionary *_managedMountDevices; /* exact filesystem device, keyed by mount path */
    NSMutableDictionary *_managedMountImageIdentities; /* stat identity at the successful attach */
    /* Raw-image fallback mounts retain the hdiutil whole-disk device so the
       volume can be detached deterministically even though diskutil mounted
       the HFS slice. Keys are the same managed mount paths as _managedMounts. */
    NSMutableDictionary *_managedRawMountDevices;
    id<PCBinaryLabExternalEvidenceProgressDelegate> _progressDelegate;
    NSMutableArray *_findHistory;
    int _findHistoryLoadStatus; /* 0 unavailable, 1 absent, 2 loaded */
    NSString *_licenceLogMemory;                /* S4: this process's own copy of the licence receipt log (the durable file is the owner's record when a scope is bound) */
    unsigned long long _callTimeoutSeconds;    /* G5C14b R-G1: this call's requested timeout_s (0: defaults) */
    unsigned long long _callMaxOutputBytes;    /* G5C14b R-G1: this call's requested max_output_bytes (0: defaults) */
    /* PERF-4: observation only. Counts whole-image reads and elapsed time for one mount, inspection or import. */
    NSString *_meteredImage; unsigned int _meterDepth, _meteredImagePasses; NSTimeInterval _meterStartedAt;
    unsigned long long _meteredImageBytes; BOOL _meteredImageBytesOverflow;

}

/* G5C14b R-G1: the current call's resource override (both 0 = every default); bounded per subprocess by
   pc_ra_call_limit (time up to 4x, output up to 2x the default). */
- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes;
- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot taskIdentifier:(NSString *)taskIdentifier;
- (void)configureSearchMemoryForScopeIdentifier:(NSString *)searchScopeIdentifier;
/* No scope: no persistent search memory, empty find history.  Never a task-identifier scope. */
- (void)clearSearchMemoryScope;
- (void)setProgressDelegate:(id<PCBinaryLabExternalEvidenceProgressDelegate>)delegate;
- (NSDictionary *)status;
- (NSDictionary *)listAbsoluteDirectory:(NSString *)absolutePath
                             maxEntries:(unsigned int)maxEntries;
/* PERF-5: presentation only; see the implementation. */
- (NSDictionary *)resultWithManagedMountNote:(NSDictionary *)result forAbsolutePath:(NSString *)absolutePath;
- (NSDictionary *)findUnderAbsoluteRoot:(NSString *)absoluteRoot
                            namePattern:(NSString *)namePattern
                             maxResults:(unsigned int)maxResults
                           searchReason:(NSString *)searchReason
                         narrowingBasis:(NSString *)narrowingBasis
                                refresh:(BOOL)refresh;
- (NSDictionary *)searchMemoryForAbsoluteRoot:(NSString *)absoluteRoot;
/* G5C16 B-11: nil on failure with *failure set (failure may be NULL).  Replaces -frontierSignatureForAbsoluteRoot:. */
- (NSString *)frontierSignatureForAbsoluteRoot:(NSString *)absoluteRoot failure:(PCBLEXFrontierFailure *)failure;
/* The typed LICENCE receipt of the user-authority machinery for a disk image
 * (encoded line; subject = its SHA-256; nil = the latest decision). Read-only. */
- (NSString *)latestLicenceReceiptForSubject:(NSString *)subject;
- (NSDictionary *)inventoryMachOTreeAtAbsoluteRoot:(NSString *)absoluteRoot;
- (NSDictionary *)qualifySearchCoverageAtAbsoluteRoot:(NSString *)absoluteRoot
                                              question:(NSString *)question
                                        expectedPaths:(NSArray *)expectedPaths
                                               aliases:(NSArray *)aliases
                                        contentMarkers:(NSArray *)contentMarkers;
- (NSDictionary *)analyzeKextLinkClosureAtAbsolutePath:(NSString *)kextAbsolutePath
                                            kernelPath:(NSString *)kernelAbsolutePath
                                       repositoryPaths:(NSArray *)repositoryPaths
                                comparisonKernelPaths:(NSArray *)comparisonKernelPaths;
- (NSDictionary *)analyzeKextSymbolUsageAtAbsolutePath:(NSString *)kextAbsolutePath
                                            repositoryPaths:(NSArray *)repositoryPaths;
- (NSDictionary *)analyzeKextLoaderDecisionAtAbsolutePath:(NSString *)kextAbsolutePath
                                                kernelPath:(NSString *)kernelAbsolutePath
                                           repositoryPaths:(NSArray *)repositoryPaths
                                    comparisonKernelPaths:(NSArray *)comparisonKernelPaths
                                comparisonRepositoryPaths:(NSArray *)comparisonRepositoryPaths
                                      loaderDiagnosticPath:(NSString *)loaderDiagnosticAbsolutePath;
- (NSDictionary *)classifyKextUnsatisfiedSymbolsAtAbsolutePath:(NSString *)kextAbsolutePath
                                                  kernelPath:(NSString *)kernelAbsolutePath
                                             repositoryPaths:(NSArray *)repositoryPaths
                                      comparisonKernelPaths:(NSArray *)comparisonKernelPaths
                                  comparisonRepositoryPaths:(NSArray *)comparisonRepositoryPaths
                                        observedMissingCount:(NSNumber *)observedMissingCount
                                     corroboratingEvidenceID:(NSString *)corroboratingEvidenceID;
- (NSDictionary *)compareSymbolSetsForConsumerAtAbsolutePath:(NSString *)consumerAbsolutePath
                                           targetProviderPath:(NSString *)targetProviderAbsolutePath
                                      comparisonProviderPaths:(NSArray *)comparisonProviderPaths
                                              repositoryPaths:(NSArray *)repositoryPaths;
- (NSDictionary *)compareKextAtAbsolutePath:(NSString *)leftKextAbsolutePath
                       withKextAtAbsolutePath:(NSString *)rightKextAbsolutePath;
- (NSDictionary *)infoForAbsolutePath:(NSString *)absolutePath;
/* Read-only binding of a retained KEXT's two packet components.  Callers must
 * additionally establish that the bundle belongs to the cited evidence. */
- (NSDictionary *)pharosComponentsForRetainedKextAtPath:(NSString *)bundlePath;
- (NSDictionary *)reconstructDyldSharedCacheImageAtAbsolutePath:(NSString *)absolutePath
                                                   imagePath:(NSString *)imagePath;
- (NSDictionary *)materializeDyldSharedCacheStandaloneImageAtAbsolutePath:(NSString *)absolutePath
                                                             imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzeDyldSharedCacheLinkeditAtAbsolutePath:(NSString *)absolutePath
                                                        imagePath:(NSString *)imagePath;
- (NSDictionary *)planDyldSharedCacheStandaloneLinkeditAtAbsolutePath:(NSString *)absolutePath
                                                               imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzeDyldSharedCacheSymbolsAtAbsolutePath:(NSString *)absolutePath
                                                       imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzeDyldSharedCacheObjCUniquingAtAbsolutePath:(NSString *)absolutePath
                                                             imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzeDyldSharedCacheFixupsAtAbsolutePath:(NSString *)absolutePath
                                                      imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzePPCMetadataCorrespondenceTargetCacheAtAbsolutePath:(NSString *)targetCachePath
                                                            targetImagePath:(NSString *)targetImagePath
                                                 sourceCacheAtAbsolutePath:(NSString *)sourceCachePath
                                                            sourceImagePath:(NSString *)sourceImagePath;
- (NSDictionary *)analyzePPCStandaloneMetadataCorrespondenceTargetCacheAtAbsolutePath:(NSString *)targetCachePath
                                                                      targetImagePath:(NSString *)targetImagePath
                                                       sourceMachOAtAbsolutePath:(NSString *)sourceMachOPath;
- (NSDictionary *)inspectReadOnlyDiskImageAtAbsolutePath:(NSString *)absolutePath
                                             exactMember:(NSString *)exactMember
                                      maximumMemberBytes:(unsigned long)maximumMemberBytes
                                              maxEntries:(unsigned int)maxEntries;
- (NSDictionary *)mountReadOnlyImageAtAbsolutePath:(NSString *)absolutePath;
- (NSDictionary *)unmountManagedPath:(NSString *)mountPath;
/* Rev6 V1 (EX-01): the mount points binary_lab_mount_image created (read-only, in this process), for launch confinement. */
- (NSArray *)managedMountPoints;
- (NSDictionary *)importAbsolutePath:(NSString *)absolutePath
                                role:(NSString *)role;
- (NSDictionary *)importAbsolutePath:(NSString *)absolutePath role:(NSString *)role sourceIdentity:(NSDictionary **)identity;
/* C14-02: this owner's digest of the state an import/mount/unmount changes.  EXTERNAL_STORE is the durable external
 * evidence store; EXTERNAL_MOUNTS is the managed-mount registry, which this owner keeps in process memory only (it has
 * no durable representation: see PCBinaryLabMutationSemantics, durable = 0).  nil for any other scope. */
- (NSString *)ownerMutationFingerprintForScope:(NSString *)scope;

@end
