#import <Cocoa/Cocoa.h>

@interface PCDebuggerHistoryStore : NSObject
{
}

+ (NSString *)debuggerSupportRoot;
+ (NSString *)debuggerLogsRoot;
+ (NSString *)debuggerHistoryRoot;

+ (BOOL)persistDebuggerRecord:(NSDictionary *)record
                        error:(NSError **)error;

+ (BOOL)confirmedCrashAssociation:(NSDictionary *)association parent:(NSDictionary *)parent;

+ (NSArray *)debuggerHistoryForWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)debuggerHistoryForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;

+ (NSArray *)breakpointsForWorkspaceRoot:(NSString *)workspaceRoot;
+ (BOOL)isValidBreakpointRelativePath:(NSString *)path;
+ (BOOL)updateBreakpointForWorkspaceRoot:(NSString *)workspaceRoot relativePath:(NSString *)relativePath line:(unsigned int)line enabled:(BOOL)enabled toggle:(BOOL)toggle existed:(BOOL *)existed writtenRow:(NSDictionary **)writtenRow error:(NSError **)error;
+ (BOOL)rollbackBreakpointForWorkspaceRoot:(NSString *)workspaceRoot row:(NSDictionary *)row error:(NSError **)error;
/* RC584 WO-03: the exact path of the retained-breakpoint store (what a refusal that wrote it declares). */
+ (NSString *)breakpointPathForWorkspaceRoot:(NSString *)workspaceRoot;
+ (BOOL)setBreakpointForWorkspaceRoot:(NSString *)workspaceRoot
                         relativePath:(NSString *)relativePath
                                 line:(unsigned int)line
                              enabled:(BOOL)enabled
                                error:(NSError **)error;

@end
