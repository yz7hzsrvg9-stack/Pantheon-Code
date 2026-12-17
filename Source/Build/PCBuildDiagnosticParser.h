#import <Cocoa/Cocoa.h>

@interface PCBuildDiagnosticParser : NSObject

+ (NSArray *)diagnosticsFromBuildLog:(NSString *)log
                       workspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)diagnosticsFromBuildLog:(NSString *)log
                       workspaceRoot:(NSString *)workspaceRoot
                 invocationDirectory:(NSString *)invocationDirectory;

+ (NSDictionary *)summaryForDiagnostics:(NSArray *)diagnostics;

@end
