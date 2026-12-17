#import <Cocoa/Cocoa.h>
#import <CoreServices/CoreServices.h>

@class PCWorkspaceWatcher;

@protocol PCWorkspaceWatcherDelegate <NSObject>
- (void)workspaceWatcherDidObserveChange:(PCWorkspaceWatcher *)watcher;
@end

@interface PCWorkspaceWatcher : NSObject
{
    NSString *_rootPath;
    id<PCWorkspaceWatcherDelegate> _delegate;
    FSEventStreamRef _stream;
}

- (id)initWithRootPath:(NSString *)rootPath delegate:(id<PCWorkspaceWatcherDelegate>)delegate;
- (BOOL)startWatching;
- (void)stopWatching;

@end
