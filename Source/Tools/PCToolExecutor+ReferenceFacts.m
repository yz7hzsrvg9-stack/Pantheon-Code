/* PCToolExecutor+ReferenceFacts.m -- see the header.  UNVERIFIED Objective-C (never executed). */
#import "PCToolExecutor+ReferenceFacts.h"
#import "../BinaryLab/PCBinaryLabManager+ReferenceFacts.h"

@implementation PCToolExecutor (PCReferenceFacts)
- (NSDictionary *)binaryLabReferenceProjectionFactsForKind:(NSString *)kind projected:(NSArray *)projected
{
    if (_binaryLabManager == nil)
        return [NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE", @"state", @"NO_BINARY_LAB_OWNER", @"reason", @"", @"owner_ref", [NSArray array], @"facts", nil];
    return [_binaryLabManager referenceProjectionFactsForKind:kind projected:projected];
}
@end
