#import <Cocoa/Cocoa.h>
#import <CoreServices/CoreServices.h>

@class PCWorkspaceWatcher;

@protocol PCWorkspaceWatcherDelegate <NSObject>
- (void)workspaceWatcherDidObserveChange:(PCWorkspaceWatcher *)watcher;
@optional
/* 20 Dec (G5 Working-stage lag): the directories whose contents changed since the last delivery, standardized absolute paths.
 * nil when FSEvents could not say (events dropped, a subtree to rescan, the root itself moved): refresh everything. */
- (void)workspaceWatcher:(PCWorkspaceWatcher *)watcher didObserveChangesInDirectories:(NSArray *)directories;
@end

@interface PCWorkspaceWatcher : NSObject
{
    NSString *_rootPath;
    id<PCWorkspaceWatcherDelegate> _delegate;
    FSEventStreamRef _stream;
    NSMutableSet *_pendingDirectories;   /* gathered between deliveries (main thread only) */
    BOOL _pendingEverything;
    BOOL _deliveryScheduled;
}

- (id)initWithRootPath:(NSString *)rootPath delegate:(id<PCWorkspaceWatcherDelegate>)delegate;
- (BOOL)startWatching;
- (void)stopWatching;

@end
