#import <Cocoa/Cocoa.h>

@interface PCEnvironmentInspector : NSObject
{
    NSDictionary *_cachedInfo;
}

/* Class convenience calls always observe afresh. An instance owns one bounded
 * snapshot epoch; invalidate it to explicitly refresh within that epoch. */
+ (NSDictionary *)environmentInfo;
+ (void)invalidateEnvironmentInfo;
- (NSDictionary *)environmentInfo;
- (void)invalidateEnvironmentInfo;

@end
