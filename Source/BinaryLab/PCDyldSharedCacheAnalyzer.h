#ifndef PCDYLD_SHARED_CACHE_ANALYZER_H
#define PCDYLD_SHARED_CACHE_ANALYZER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* G5C16 O-13 (amend-provenance §4.2, master §10 owner-routed "analyser allocation failure -> HOST"):
 * every failed analysis reports WHICH side failed, so the Objective-C wrapper can declare the provenance
 * of its refusal without reading prose.  0 is ABSENT: a failed result carrying 0 is a producer defect that
 * the wrapper reports as HOST REFUSAL_PROVENANCE_MISSING, never as a model refusal.
 *   PC_DYLD_FAIL_INPUT       the analyser rejected the model-chosen cache, image or donor
 *                            -> DYLD_<X>_FAILED, MODEL_INPUT, 3
 *   PC_DYLD_FAIL_OUTPUT_IO   creating, persisting or publishing the host-owned output failed (or the
 *                            host wrapper broke a path invariant) -> DYLD_<X>_PROVENANCE_FAILED, HOST, 2
 *   PC_DYLD_FAIL_ALLOCATION  a bounded allocation or a host descriptor resource failed
 *                            -> DYLD_ANALYSIS_HOST_RESOURCE_FAILED, HOST, 2
 *   PC_DYLD_FAIL_INPUT_IO    open/fstat/read of the source failed or the source changed under the read
 *                            -> EXTERNAL_SPECIMEN_UNSTABLE, ENVIRONMENT, 3
 * Append-only values. */
typedef enum {
    PC_DYLD_FAIL_ABSENT = 0,
    PC_DYLD_FAIL_INPUT = 1,
    PC_DYLD_FAIL_OUTPUT_IO = 2,
    PC_DYLD_FAIL_ALLOCATION = 3,
    PC_DYLD_FAIL_INPUT_IO = 4
} PCDyldFailureClass;

/* G5C16 rule NM (amend-provenance §4.3/§4.4.2): 1 when the file at `path` is a thin MH_MAGIC Mach-O whose cputype is
 * 32-bit PowerPC (18), or a fat file with a cputype-18 slice; 0 otherwise.  *error (optional) receives the errno of a
 * failed lstat/open/read (0 when the file was read and simply is not PPC).  Read-only; bounded reads only. */
int PCMachOFileHasPowerPCSlice(const char *path, int *error);

typedef struct PCDyldSharedCacheReconstructionResult {
    int structuralValid;
    int standaloneValidated;
    int cacheBigEndian;
    uint32_t mappingCount;
    uint32_t imageCount;
    uint32_t cpuType;
    uint32_t cpuSubtype;
    uint32_t fileType;
    uint32_t commandCount;
    uint32_t commandBytes;
    uint32_t segmentCount;
    uint32_t unresolvedOffsetCount;
    uint32_t unresolvedSectionOffsetCount; /* W2P6-03: section file offsets and relocation tables the standalone LINKEDIT plan does not own */
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    uint64_t outputSize;
    uint64_t outputDevice;      /* ephemeral identity of the produced structural file */
    uint64_t outputInode;
    char cacheMagic[17];
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheReconstructionResult;

/*
 * Reconstruct one 32-bit PowerPC image from a classic Mac OS X dyld shared
 * cache into a structural Mach-O suitable for Binary Lab analysis.
 *
 * The source cache is opened read-only.  The output is deliberately NOT
 * certified as a standalone/installable dylib: shared-cache LINKEDIT and
 * Objective-C optimisations can require semantic reconstruction beyond
 * segment recovery.  Callers must preserve that distinction.
 *
 * Returns 0 on successful structural reconstruction and non-zero on error.
 */
int PCDyldSharedCacheReconstructImage(
    const char *cachePath,
    const char *imagePath,
    const char *outputMachOPath,
    const char *reportPath,
    PCDyldSharedCacheReconstructionResult *result);

typedef struct PCDyldSharedCacheLinkeditAnalysisResult {
    int analysisValid;
    int cacheBigEndian;
    uint32_t mappingCount;
    uint32_t imageCount;
    uint32_t cpuType;
    uint32_t cpuSubtype;
    uint32_t fileType;
    uint32_t commandCount;
    uint32_t commandBytes;
    uint32_t segmentCount;
    uint32_t referenceCount;
    uint32_t resolvedReferenceCount;
    uint32_t unresolvedReferenceCount;
    uint32_t zeroReferenceCount;
    uint32_t closureRangeCount;
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    char cacheMagic[17];
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheLinkeditAnalysisResult;

/*
 * Analyse every supported LINKEDIT-bearing file-offset reference for one
 * exact 32-bit PowerPC image in a classic dyld shared cache.  The source
 * cache is opened read-only and no reconstructed image or candidate is
 * created.  The report is derived Binary Lab evidence only.
 *
 * Returns 0 on successful bounded analysis and non-zero on error.
 */
int PCDyldSharedCacheAnalyzeLinkedit(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheLinkeditAnalysisResult *result);


typedef struct PCDyldSharedCacheStandaloneLinkeditPlanResult {
    int planValid;
    int packingComplete;
    int cacheBigEndian;
    uint32_t packingAlignment;
    uint32_t sourceReferenceCount;
    uint32_t preservedRangeCount;
    uint32_t omittedRangeCount;
    uint32_t regeneratedRangeCount;
    uint32_t rewriteCount;
    uint32_t deferredRewriteCount;
    uint32_t unresolvedOtherCount;
    uint64_t linkeditOutputBase;
    uint64_t packedDataEnd;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheStandaloneLinkeditPlanResult;

/*
 * Build an evidence-only standalone LINKEDIT packing/rewrite plan for one
 * exact 32-bit PowerPC image in a classic dyld shared cache.  This function
 * never creates or modifies a Mach-O candidate.  It reuses the semantic
 * inventory, classifies split-segment-info/code-signature payload treatment,
 * and emits deterministic offsets only where the retained PPC evidence proves
 * them.
 *
 * Returns 0 when the bounded plan report was produced and non-zero on error.
 */
int PCDyldSharedCachePlanStandaloneLinkedit(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheStandaloneLinkeditPlanResult *result);


typedef struct PCDyldSharedCacheSymbolAnalysisResult {
    int analysisValid;
    int cacheBigEndian;
    uint32_t symbolCount;
    uint32_t validNameCount;
    uint32_t invalidNameCount;
    uint32_t localSymbolCount;
    uint32_t externalDefinedCount;
    uint32_t undefinedCount;
    uint32_t unpartitionedCount;
    uint32_t indirectSymbolCount;
    uint32_t indirectExternalCount;
    uint32_t indirectLocalCount;
    uint32_t indirectAbsoluteCount;
    uint32_t indirectInvalidCount;
    int cacheLocalSymbolsPresent;
    uint32_t cacheLocalSymbolsEntryCount;
    uint32_t cacheLocalSymbolsAttributedCount;
    uint32_t cacheLocalSymbolsValidNameCount;
    int indirectSymbolsComplete;
    int cacheLocalSymbolsComplete;
    char indirectSymbolsLimitation[128];
    char cacheLocalSymbolsLimitation[128];
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheSymbolAnalysisResult;

/*
 * Decode the exact 32-bit big-endian PowerPC Mach-O symbol structures and,
 * when present, classic dyld-cache local-symbol metadata for one cached image.
 * The cache is opened read-only and only a derived workspace report is emitted.
 */
int PCDyldSharedCacheAnalyzeSymbols(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheSymbolAnalysisResult *result);

typedef struct PCDyldSharedCacheObjCUniquingAnalysisResult {
    int analysisValid;
    int cacheBigEndian;
    uint32_t objcSectionCount;
    uint32_t pointerTableSectionCount;
    uint32_t pointerSlotCount;
    uint32_t zeroPointerCount;
    uint32_t imageOwnedPointerCount;
    uint32_t cacheExternalPointerCount;
    uint32_t outsideCachePointerCount;
    uint32_t provedUniquedPointerCount;
    uint32_t structuredCandidatePointerCount;
    uint32_t malformedSectionCount;
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheObjCUniquingAnalysisResult;

/*
 * Inventory Objective-C metadata sections and classify semantically known
 * pointer-table references by cache/image ownership.  Structured metadata is
 * kept distinct so pointer-looking words are never promoted to proved cache
 * uniquing without field semantics.
 */
int PCDyldSharedCacheAnalyzeObjCUniquing(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheObjCUniquingAnalysisResult *result);

typedef struct PCDyldSharedCacheFixupAnalysisResult {
    int analysisValid;
    int cacheBigEndian;
    uint32_t relocationRecordCount;
    uint32_t externalRelocationBindingCount;
    uint32_t localRelocationRebaseCount;
    uint64_t indirectSiteCount;
    uint64_t indirectExternalBindingCount;
    uint64_t indirectLocalCount;
    uint64_t indirectAbsoluteCount;
    uint64_t indirectInvalidCount;
    uint32_t dyldRebaseActionCount;
    uint32_t dyldBindActionCount;
    uint32_t dyldWeakBindActionCount;
    uint32_t dyldLazyBindActionCount;
    uint64_t unsupportedOrUnresolvedCount;
    int streamParseIncomplete;
    uint32_t abandonedStreamCount;
    uint64_t abandonedStreamByteCount;
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheFixupAnalysisResult;

/*
 * Decode retained PowerPC relocation, indirect-symbol, rebase-stream and bind-
 * stream evidence without applying any fixup.  Internal rebases and external
 * bindings remain separately accounted and provenance-bearing in the report.
 */
int PCDyldSharedCacheAnalyzeFixups(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheFixupAnalysisResult *result);



typedef struct PCDyldSharedCacheStandaloneMaterializationResult {
    int materializationValid;
    int standaloneValidated;
    int runtimeLoadValidated;
    int installable;
    int cacheBigEndian;
    uint32_t preservedRangeCount;
    uint32_t rewriteCount;
    uint32_t unresolvedLinkeditReferenceCount;
    uint64_t unsupportedFixupCount;
    uint64_t outputSize;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheStandaloneMaterializationResult;

/*
 * Materialize an exact classic 32-bit PowerPC dyld-cache image into a
 * self-contained analysis Mach-O.  LINKEDIT ranges are copied and rewritten
 * only when the evidence model proves every non-signature payload;
 * split-segment metadata and the cache-bound code signature are omitted for
 * the analysis image.  Fixups are inventoried but never applied.
 *
 * standaloneValidated means STANDALONE_ANALYSIS_VALIDATED: normal Mach-O
 * metadata consumers may analyse the image without consulting the source
 * cache.  It deliberately does NOT mean runtime-loadable, installable, signed,
 * or suitable as a repair candidate.
 */
int PCDyldSharedCacheMaterializeStandaloneImage(
    const char *cachePath,
    const char *imagePath,
    const char *outputMachOPath,
    const char *reportPath,
    PCDyldSharedCacheStandaloneMaterializationResult *result);

typedef struct PCDyldSharedCacheMetadataCorrespondenceResult {
    int analysisValid; /* Report was published; not every candidate pair was necessarily compared. */
    int implementationCorrespondenceEstablished;
    int heuristicCorrespondenceObserved;
    uint32_t pairedSectionCount;
    uint32_t correspondingExecutableSectionCount;
    uint32_t nonCorrespondingExecutableSectionCount;
    uint32_t exactAnchorCount;
    uint32_t recoveredDefinedSymbolCount;
    uint32_t recoveredCacheLocalSymbolCount;
    uint32_t recoveredIndirectBindingCount;
    uint32_t recoveredRelocationCount;
    uint32_t recoveredDyldRebaseCount;
    uint32_t recoveredDyldBindCount;
    uint32_t ambiguousOrUnsupportedCount;
    int streamParseIncomplete;
    uint32_t abandonedStreamCount;
    uint64_t abandonedStreamByteCount;
    uint64_t targetImageAddress;
    uint64_t sourceImageAddress;
    char errorMessage[256];
    int failureClass;           /* PCDyldFailureClass of a failed call; 0 (PC_DYLD_FAIL_ABSENT) on success */
} PCDyldSharedCacheMetadataCorrespondenceResult;

/*
 * Compare one exact target PPC image with a separately retained PPC
 * source image from classic dyld caches.  Metadata is exposed as target-
 * recovery evidence only after strict executable implementation-byte
 * correspondence is established.  The caches remain read-only and no
 * candidate, edit, fixup application or signing is performed.
 */
int PCDyldSharedCacheAnalyzeMetadataCorrespondence(
    const char *targetCachePath,
    const char *targetImagePath,
    const char *sourceCachePath,
    const char *sourceImagePath,
    const char *reportPath,
    PCDyldSharedCacheMetadataCorrespondenceResult *result);

/* standalone/KDK PPC donor correspondence.  This deliberately
 * preserves the result vocabulary while accepting a regular thin or
 * fat Mach-O donor instead of a second dyld cache. */
typedef PCDyldSharedCacheMetadataCorrespondenceResult PCDyldStandaloneMetadataCorrespondenceResult;

int PCDyldSharedCacheAnalyzeStandaloneMetadataCorrespondence(
    const char *targetCachePath,
    const char *targetImagePath,
    const char *sourceMachOPath,
    const char *reportPath,
    PCDyldStandaloneMetadataCorrespondenceResult *result);

#ifdef __cplusplus
}
#endif

#endif
