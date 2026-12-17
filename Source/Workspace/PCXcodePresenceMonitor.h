#import <Cocoa/Cocoa.h>

@class PCXcodePresenceMonitor;

@protocol PCXcodePresenceMonitorDelegate <NSObject>
- (void)xcodePresenceMonitor:(PCXcodePresenceMonitor *)monitor
            didChangeRunning:(BOOL)running;
@end

@interface PCXcodePresenceMonitor : NSObject
{
    id <PCXcodePresenceMonitorDelegate> _delegate;
    BOOL _xcodeRunning;
}

- (id)initWithDelegate:(id <PCXcodePresenceMonitorDelegate>)delegate;

- (BOOL)isXcodeRunning;
- (void)refresh;

@end
