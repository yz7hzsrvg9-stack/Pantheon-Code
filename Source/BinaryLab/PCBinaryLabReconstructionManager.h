#import <Cocoa/Cocoa.h>

@class PCBinaryLabManager;
@class PCEpistemicLedger;

/* Evidence-Bound Reconstruction V1.  This component is deliberately offline:
 * it may retain plans/specifications, materialise source, build in an isolated
 * directory and statically qualify an output.  It never installs, loads,
 * replaces protected files or promotes a candidate to runtime validity. */
@interface PCBinaryLabReconstructionManager : NSObject
{
    NSString *_workspaceRoot;
    NSString *_taskIdentifier;
    PCBinaryLabManager *_binaryLabManager;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
             taskIdentifier:(NSString *)taskIdentifier
           binaryLabManager:(PCBinaryLabManager *)binaryLabManager;

- (NSDictionary *)statusForGapIdentifier:(NSString *)gapIdentifier;
- (NSDictionary *)planReconstructionForGapIdentifier:(NSString *)gapIdentifier
                              targetEvidenceReferences:(NSArray *)targetEvidenceReferences
                                   referenceComponents:(NSArray *)referenceComponents
                                    interfaceDeltaRows:(NSArray *)interfaceDeltaRows
                                             rationale:(NSString *)rationale;
- (NSDictionary *)validateReconstructionSpecForPlanIdentifier:(NSString *)planIdentifier
                                           transformationUnits:(NSArray *)transformationUnits
                                                     rationale:(NSString *)rationale;
- (NSDictionary *)constructCandidateForSpecificationIdentifier:(NSString *)specificationIdentifier
                                                 candidateName:(NSString *)candidateName
                                                   sourceFiles:(NSArray *)sourceFiles;
- (NSDictionary *)qualifyCandidateIdentifier:(NSString *)candidateIdentifier
                             staticEvidenceReferences:(NSArray *)staticEvidenceReferences
                                          outputKind:(NSString *)outputKind
                                             sdkPath:(NSString *)sdkPath
                                    minimumOSVersion:(NSString *)minimumOSVersion
                                          frameworks:(NSArray *)frameworks
                                           libraries:(NSArray *)libraries;
@end

int PCBinaryLabReconstructionRuntimeNamePresence(PCBinaryLabManager *manager, NSString *candidateName);
NSDictionary *PCBinaryLabReconstructionRuntimeCandidateForName(PCBinaryLabManager *manager,
                                                               NSString *candidateName, NSDictionary **failure);
NSDictionary *PCBinaryLabReconstructionRecordRuntimeOutcome(PCBinaryLabManager *manager,
                                                            NSString *candidateIdentifier,
                                                            NSString *outcome,
                                                            NSString *userTestEvidenceIdentifier,
                                                            NSString *observedCandidateSHA256);
