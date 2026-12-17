#import "PCBuildOperation.h"

@implementation PCBuildOperation

- (id)initWithProjectPath:(NSString *)projectPath
                   target:(NSString *)target
            configuration:(NSString *)configuration
                  manager:(PCBuildManager *)manager
                 delegate:(id<PCBuildManagerDelegate>)delegate
{
    return [self initWithProjectPath:projectPath target:target configuration:configuration manager:manager delegate:delegate completionContext:nil];
}

- (id)initWithProjectPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration
                  manager:(PCBuildManager *)manager delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context
{
    self = [super init];
    if (self) {
        _projectPath = [projectPath copy];
        _target = [target copy];
        _configuration = [(configuration ? configuration : @"Debug") copy];
        _manager = manager;
        _enqueueCondition = [[NSCondition alloc] init];
        _enqueueState=0;
        _delegate = delegate;
        _completionContext = [context retain];
    }
    return self;
}

- (NSString *)projectPath { return _projectPath; }
- (void)setWorkspaceRoot:(NSString *)workspaceRoot { [_workspaceRoot release]; _workspaceRoot=[workspaceRoot copy]; }
- (PCBuildManager *)manager { return _manager; }
- (void)markOwnerCancelled { _ownerCancelRequested=YES; }
- (BOOL)ownerCancelled { BOOL cancelled; @synchronized([PCBuildManager class]) { cancelled=_ownerCancelRequested; } return cancelled; }
- (void)confirmEnqueue { [_enqueueCondition lock]; _enqueueState=1; [_enqueueCondition broadcast]; [_enqueueCondition unlock]; }
- (void)rejectEnqueue { [_enqueueCondition lock]; _enqueueState=2; [_enqueueCondition broadcast]; [_enqueueCondition unlock]; }
- (BOOL)awaitEnqueue {
    [_enqueueCondition lock];
    while (_enqueueState==0) [_enqueueCondition wait];
    BOOL confirmed=(_enqueueState==1);
    [_enqueueCondition unlock];
    return confirmed;
}

- (void)main
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];

    if ([self awaitEnqueue] && ![self ownerCancelled] && ![self isCancelled]) {
        NSDictionary *result=nil;
        [[[NSThread currentThread] threadDictionary] setObject:self forKey:@"PCBuildQueuedOperation"];
        @try {
            result=[[_manager runBuildProjectAtPath:_projectPath workspaceRoot:_workspaceRoot target:_target
                configuration:_configuration action:@"build" testCallContext:nil] retain];
        } @finally {
            [[[NSThread currentThread] threadDictionary] removeObjectForKey:@"PCBuildQueuedOperation"];
        }

        if (![[result objectForKey:@"build_queue_withdrawn"] boolValue] && ![self ownerCancelled] && ![self isCancelled] && _delegate != nil &&
            ([_delegate respondsToSelector:@selector(buildManager:didFinishWithResult:completionContext:)] ||
             [_delegate respondsToSelector:@selector(buildManager:didFinishWithResult:)])) {
            NSArray *payload = [NSArray arrayWithObjects:_delegate, result, nil];
            [self performSelectorOnMainThread:@selector(deliverResult:)
                                   withObject:payload
                                waitUntilDone:YES];
        }

        [result release];
    }

    [pool drain];
}

- (void)deliverResult:(NSArray *)payload
{
    id<PCBuildManagerDelegate> delegate = [payload objectAtIndex:0];
    NSDictionary *result = [payload objectAtIndex:1];
    if ([self ownerCancelled] || [self isCancelled]) return;
    if ([delegate respondsToSelector:@selector(buildManager:didFinishWithResult:completionContext:)])
        [delegate buildManager:_manager didFinishWithResult:result completionContext:_completionContext];
    else [delegate buildManager:_manager didFinishWithResult:result];
}

- (void)dealloc
{
    [_enqueueCondition release];
    [_projectPath release];
    [_workspaceRoot release];
    [_target release];
    [_configuration release];
    [_completionContext release];
    [super dealloc];
}

@end
