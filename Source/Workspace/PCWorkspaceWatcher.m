#import "PCWorkspaceWatcher.h"

static void PCWorkspaceFSEventCallback(ConstFSEventStreamRef streamRef,
                                       void *clientCallBackInfo,
                                       size_t numEvents,
                                       void *eventPaths,
                                       const FSEventStreamEventFlags eventFlags[],
                                       const FSEventStreamEventId eventIds[])
{
    PCWorkspaceWatcher *watcher = (PCWorkspaceWatcher *)clientCallBackInfo;
    if (numEvents > 0) {
        [watcher performSelectorOnMainThread:@selector(deliverChangeNotification) withObject:nil waitUntilDone:NO];
    }
}

@interface PCWorkspaceWatcher ()
- (void)deliverChangeNotification;
@end

@implementation PCWorkspaceWatcher

- (id)initWithRootPath:(NSString *)rootPath delegate:(id<PCWorkspaceWatcherDelegate>)delegate
{
    self = [super init];
    if (self) {
        _rootPath = [rootPath copy];
        _delegate = delegate;
        _stream = NULL;
    }
    return self;
}

- (BOOL)startWatching
{
    if (_stream != NULL || [_rootPath length] == 0) return (_stream != NULL);

    NSArray *paths = [NSArray arrayWithObject:_rootPath];
    FSEventStreamContext context;
    context.version = 0;
    context.info = self;
    context.retain = NULL;
    context.release = NULL;
    context.copyDescription = NULL;

    _stream = FSEventStreamCreate(NULL,
                                  &PCWorkspaceFSEventCallback,
                                  &context,
                                  (CFArrayRef)paths,
                                  kFSEventStreamEventIdSinceNow,
                                  0.5,
                                  kFSEventStreamCreateFlagNone);
    if (_stream == NULL) return NO;

    FSEventStreamScheduleWithRunLoop(_stream, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    if (!FSEventStreamStart(_stream)) {
        FSEventStreamInvalidate(_stream);
        FSEventStreamRelease(_stream);
        _stream = NULL;
        return NO;
    }
    return YES;
}

- (void)stopWatching
{
    if (_stream == NULL) return;
    FSEventStreamStop(_stream);
    FSEventStreamInvalidate(_stream);
    FSEventStreamRelease(_stream);
    _stream = NULL;
}

- (void)deliverChangeNotification
{
    if (_delegate && [_delegate respondsToSelector:@selector(workspaceWatcherDidObserveChange:)]) {
        [_delegate workspaceWatcherDidObserveChange:self];
    }
}

- (void)dealloc
{
    [self stopWatching];
    [_rootPath release];
    [super dealloc];
}

@end
