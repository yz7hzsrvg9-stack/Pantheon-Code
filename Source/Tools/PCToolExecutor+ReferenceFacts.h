/* PCToolExecutor+ReferenceFacts.h -- the conductor's reach to the Binary Lab owner's read-only reference facts (see
 * PCBinaryLabManager+ReferenceFacts.h).  UNVERIFIED Objective-C.  A thin pass-through in its own file (PCToolExecutor.[hm] is not edited):
 * the same reach as -binaryLabOwnerOutstandingDependencies.  nil manager -> state UNAVAILABLE ("NO_BINARY_LAB_OWNER"), never "none". */
#import "PCToolExecutor.h"

@interface PCToolExecutor (PCReferenceFacts)
- (NSDictionary *)binaryLabReferenceProjectionFactsForKind:(NSString *)kind projected:(NSArray *)projected;
@end
