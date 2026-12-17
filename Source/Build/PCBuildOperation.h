#import <Cocoa/Cocoa.h>
#import "PCBuildManager.h"

@interface PCBuildOperation : NSOperation
{
    NSString *_projectPath;
    NSString *_workspaceRoot;
    NSString *_target;
    NSString *_configuration;
    id<PCBuildManagerDelegate> _delegate;
    PCBuildManager *_manager;
    id _completionContext;
    BOOL _ownerCancelRequested;
    NSCondition *_enqueueCondition;
    int _enqueueState;
}

- (NSString *)projectPath;
- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (PCBuildManager *)manager;
- (void)markOwnerCancelled;
- (BOOL)ownerCancelled;
- (void)confirmEnqueue;
- (void)rejectEnqueue;

- (id)initWithProjectPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration manager:(PCBuildManager *)manager delegate:(id<PCBuildManagerDelegate>)delegate;
- (id)initWithProjectPath:(NSString *)projectPath target:(NSString *)target configuration:(NSString *)configuration manager:(PCBuildManager *)manager delegate:(id<PCBuildManagerDelegate>)delegate completionContext:(id)context;

@end
