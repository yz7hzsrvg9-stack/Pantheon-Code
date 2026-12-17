#import <Cocoa/Cocoa.h>
#import "../Workspace/PCWorkspace.h"

@interface PCBuildSystemDiscovery : NSObject
{
}

+ (NSDictionary *)discoverAtWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSDictionary *)discoverAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause;
+ (NSString *)preferredXcodeProjectAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause;
+ (NSArray *)xcodeTargetNamesAtXcodeProjectPath:(NSString *)projectPath;

/*
 * discover the project's own test mechanism rather than assuming XCTest.
 * The returned dictionary is descriptive and contains one of:
 *   xcode_target, shell_script, make_target
 * or nil when no conservative test mechanism can be identified.
 */
+ (NSDictionary *)preferredTestInvocationAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause;

@end
