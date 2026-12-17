#import <Cocoa/Cocoa.h>

@class PCBinaryLabManager;

@interface PCBinaryLabAutonomyManager : NSObject
{
    NSString *_workspaceRoot;
    PCBinaryLabManager *_binaryLabManager;
    unsigned long long _callTimeoutSeconds;    /* G5C14b R-G1 */
    unsigned long long _callMaxOutputBytes;    /* G5C14b R-G1 */
}
/* G5C14b R-G1: the current call's resource override (0 = defaults). */
- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes;

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot binaryLabManager:(PCBinaryLabManager *)binaryLabManager;
- (NSDictionary *)authoringContainmentStatus;

@end
