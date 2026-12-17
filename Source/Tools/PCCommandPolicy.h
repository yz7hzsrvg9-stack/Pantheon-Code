#import <Cocoa/Cocoa.h>

@interface PCCommandPolicy : NSObject
{
    NSString *_workspaceRoot;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (NSDictionary *)decisionForExecutable:(NSString *)executable
                              arguments:(NSArray *)arguments
                       currentDirectory:(NSString *)currentDirectory;
/* Rev6 V1 (EX-01): the per-argument path rule of -decisionForExecutable: alone (nil = admitted), for other launches of a
 * model-chosen program; currentDirectory is the directory the program runs in. */
- (NSDictionary *)pathDenialForArgument:(NSString *)argument currentDirectory:(NSString *)currentDirectory;

@end
