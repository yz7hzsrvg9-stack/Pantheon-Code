/* Host-internal reconstruction interfaces used for white-box qualification.
 * This is not a model-facing capability and carries no independent authority. */
#import "PCBinaryLabReconstructionManager.h"
#import "PCBinaryLabManager.h"

/* G5C16 rules RCX/RPL (amend-provenance §4.4.5): why the reconstruction lineage context could not be established. */
typedef enum {
    PCRCContextFailureNone = 0,
    PCRCContextFailureGapNotCurrent = 1,
    PCRCContextFailureInvestigationUnavailable = 2,
    PCRCContextFailureContinuationIdentityUnbound = 3,
    PCRCContextFailureUnknownKind = 4,
    PCRCContextFailureNoneHasIdentity = 5,
    PCRCContextFailureMissingLineage = 6,
    PCRCContextFailureMissingSegment = 7,
    PCRCContextFailureLineageNotBound = 8,
    PCRCContextFailureSegmentEqualsLineage = 9,
    PCRCContextFailureFirstHasPredecessor = 10,
    PCRCContextFailureContinuationMissingPredecessor = 11,
    PCRCContextFailurePredecessorEqualsSegment = 12,
    PCRCContextFailureContinuationMissingInvestigation = 13,
    PCRCContextFailureInvestigationMismatch = 14
} PCRCContextFailure;

/* G5C16 rules RDB/RDS/RMS/RMD (amend-provenance §4.4.5): why a dependency binding could not be computed. */
typedef enum {
    PCRCBindingFailureNone = 0,
    PCRCBindingFailureArgumentShape = 1,
    PCRCBindingFailureLedgerUnavailable = 2,
    PCRCBindingFailurePremiseNotCurrent = 3,
    PCRCBindingFailureCapabilityBuildUnhashable = 4
} PCRCBindingFailure;

@interface PCBinaryLabReconstructionManager (PCReconstructionHostInspection)
- (NSDictionary *)contextForGap:(NSString *)gapIdentifier failure:(PCRCContextFailure *)failure;
- (NSDictionary *)contextForGap:(NSString *)gapIdentifier failure:(PCRCContextFailure *)failure rejectedContext:(NSDictionary **)rejectedContext;
- (NSDictionary *)recordNamed:(NSString *)identifier inDirectory:(NSString *)directory;
- (BOOL)writeRecord:(NSDictionary *)record identifier:(NSString *)identifier directory:(NSString *)directory;
@end

/* Only the host reconstruction owner and its qualification fixture may perform
 * the scientific lookup without the segment authority projection.  Every
 * executable reconstruction entry uses the public authority context instead. */
@interface PCBinaryLabManager (PCReconstructionScientificLookupPrivate)
- (NSDictionary *)reconstructionScientificContextForGapIdentifier:(NSString *)gapIdentifier failure:(NSString **)failure;
@end
