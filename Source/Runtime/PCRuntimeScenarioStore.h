#import <Cocoa/Cocoa.h>

@interface PCRuntimeScenarioStore : NSObject
{
}

+ (NSString *)scenarioRootForWorkspaceRoot:(NSString *)workspaceRoot error:(NSError **)error;
+ (BOOL)persistScenarioRecord:(NSDictionary *)record
                        error:(NSError **)error;
+ (NSArray *)scenariosForWorkspaceRoot:(NSString *)workspaceRoot;

@end
