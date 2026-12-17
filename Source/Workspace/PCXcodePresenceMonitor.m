#import "PCXcodePresenceMonitor.h"

@interface PCXcodePresenceMonitor (Private)
- (BOOL)applicationDictionaryRepresentsXcode:(NSDictionary *)application;
- (void)workspaceApplicationChanged:(NSNotification *)notification;
@end

@implementation PCXcodePresenceMonitor

- (id)initWithDelegate:(id <PCXcodePresenceMonitorDelegate>)delegate
{
    self = [super init];

    if (self) {
        _delegate = delegate;
        _xcodeRunning = NO;

        NSNotificationCenter *center =
            [[NSWorkspace sharedWorkspace] notificationCenter];

        [center addObserver:self
                   selector:@selector(workspaceApplicationChanged:)
                       name:NSWorkspaceDidLaunchApplicationNotification
                     object:nil];

        [center addObserver:self
                   selector:@selector(workspaceApplicationChanged:)
                       name:NSWorkspaceDidTerminateApplicationNotification
                     object:nil];

        /*
         * Establish initial state without notifying the delegate while the
         * monitor itself is still being initialised.
         */
        NSArray *applications =
            [[NSWorkspace sharedWorkspace] launchedApplications];

        NSEnumerator *enumerator =
            [applications objectEnumerator];

        NSDictionary *application = nil;

        while ((application = [enumerator nextObject]) != nil) {
            if ([self applicationDictionaryRepresentsXcode:application]) {
                _xcodeRunning = YES;
                break;
            }
        }
    }

    return self;
}

- (BOOL)applicationDictionaryRepresentsXcode:(NSDictionary *)application
{
    if (![application isKindOfClass:[NSDictionary class]])
        return NO;

    NSString *bundleIdentifier =
        [application objectForKey:
            @"NSApplicationBundleIdentifier"];

    if ([bundleIdentifier isEqualToString:@"com.apple.Xcode"])
        return YES;

    NSString *name =
        [application objectForKey:@"NSApplicationName"];

    if ([name isEqualToString:@"Xcode"])
        return YES;

    NSString *path =
        [application objectForKey:@"NSApplicationPath"];

    if ([[path lastPathComponent]
            isEqualToString:@"Xcode.app"]) {
        return YES;
    }

    return NO;
}

- (BOOL)isXcodeRunning
{
    return _xcodeRunning;
}

- (void)refresh
{
    BOOL running = NO;

    NSArray *applications =
        [[NSWorkspace sharedWorkspace] launchedApplications];

    NSEnumerator *enumerator =
        [applications objectEnumerator];

    NSDictionary *application = nil;

    while ((application = [enumerator nextObject]) != nil) {
        if ([self applicationDictionaryRepresentsXcode:application]) {
            running = YES;
            break;
        }
    }

    if (running == _xcodeRunning)
        return;

    _xcodeRunning = running;

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(xcodePresenceMonitor:didChangeRunning:)]) {
        [_delegate xcodePresenceMonitor:self
                       didChangeRunning:_xcodeRunning];
    }
}

- (void)workspaceApplicationChanged:(NSNotification *)notification
{
    /*
     * Re-scan the authoritative Leopard application list. This avoids
     * depending on notification userInfo details and keeps launch and
     * termination handling identical.
     */
    [self refresh];
}

- (void)dealloc
{
    [[[NSWorkspace sharedWorkspace] notificationCenter]
        removeObserver:self];

    _delegate = nil;

    [super dealloc];
}

@end
