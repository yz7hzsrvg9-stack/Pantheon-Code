#import "PCWorkspaceWatcher.h"

/* 20 Dec (G5 Working-stage lag): while the model works it writes into the workspace (99-Working) many times a minute.  Each
 * batch used to rebuild the whole navigator, with every listed entry examined again, on the main thread.  The changed
 * directories are now kept and delivered together at most once a second (PCWorkspaceWatcherDeliveryDelay). */
static const NSTimeInterval PCWorkspaceWatcherDeliveryDelay = 1.0;

@interface PCWorkspaceWatcher (PCWorkspaceWatcherEvents)
- (void)noteChangedDirectory:(NSString *)directory everything:(BOOL)everything;
@end

static void PCWorkspaceFSEventCallback(ConstFSEventStreamRef streamRef,
                                       void *clientCallBackInfo,
                                       size_t numEvents,
                                       void *eventPaths,
                                       const FSEventStreamEventFlags eventFlags[],
                                       const FSEventStreamEventId eventIds[])
{
    /* Scheduled on the main run loop (startWatching), so this runs on the main thread. */
    PCWorkspaceWatcher *watcher = (PCWorkspaceWatcher *)clientCallBackInfo;
    char **paths = (char **)eventPaths;
    size_t index;
    const FSEventStreamEventFlags rescan = kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagUserDropped |
        kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagRootChanged;
    (void)streamRef; (void)eventIds;
    for (index = 0; index < numEvents; index++) {
        NSString *path = nil;
        if (paths != NULL && paths[index] != NULL && paths[index][0] != '\0')
            path = [[NSFileManager defaultManager] stringWithFileSystemRepresentation:paths[index] length:strlen(paths[index])];
        [watcher noteChangedDirectory:path everything:(path == nil || (eventFlags[index] & rescan) != 0)];
    }
}

@interface PCWorkspaceWatcher ()
- (void)deliverChangeNotification;
@end

@implementation PCWorkspaceWatcher (PCWorkspaceWatcherEvents)
- (void)noteChangedDirectory:(NSString *)directory everything:(BOOL)everything
{
    if (everything) _pendingEverything = YES;
    else {
        if (_pendingDirectories == nil) _pendingDirectories = [[NSMutableSet alloc] init];
        [_pendingDirectories addObject:[directory stringByStandardizingPath]];
    }
    if (!_deliveryScheduled) {
        _deliveryScheduled = YES;
        [self performSelector:@selector(deliverChangeNotification) withObject:nil afterDelay:PCWorkspaceWatcherDeliveryDelay];
    }
}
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
    /* A scheduled delivery retains the watcher: cancel it, so an owner that stops and releases it is never called back. */
    if (_deliveryScheduled) {
        [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(deliverChangeNotification) object:nil];
        _deliveryScheduled = NO;
    }
    [_pendingDirectories removeAllObjects]; _pendingEverything = NO;
    if (_stream == NULL) return;
    FSEventStreamStop(_stream);
    FSEventStreamInvalidate(_stream);
    FSEventStreamRelease(_stream);
    _stream = NULL;
}

- (void)deliverChangeNotification
{
    NSArray *directories = (_pendingEverything ? nil : [[[_pendingDirectories allObjects] retain] autorelease]);
    _deliveryScheduled = NO; _pendingEverything = NO; [_pendingDirectories removeAllObjects];
    if (_delegate && directories != nil && [directories count] == 0U) return;
    if (_delegate && [_delegate respondsToSelector:@selector(workspaceWatcher:didObserveChangesInDirectories:)])
        [_delegate workspaceWatcher:self didObserveChangesInDirectories:directories];
    else if (_delegate && [_delegate respondsToSelector:@selector(workspaceWatcherDidObserveChange:)]) {
        [_delegate workspaceWatcherDidObserveChange:self];
    }
}

- (void)dealloc
{
    [self stopWatching];
    [_pendingDirectories release];
    [_rootPath release];
    [super dealloc];
}

@end
