#import <Cocoa/Cocoa.h>

@interface PCRuntimeHistoryStore : NSObject
{
}

+ (NSString *)runtimeSupportRoot;
+ (NSString *)runtimeLogsRoot;
+ (NSString *)runtimeHistoryRoot;

+ (BOOL)persistRuntimeRecord:(NSDictionary *)record
                       error:(NSError **)error;

+ (NSArray *)runtimeHistoryForWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)runtimeHistoryForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;   /* Rev5 P11-03: nil + failure when unreadable */

+ (NSDictionary *)runtimeRecordWithIdentifier:(NSString *)identifier;
+ (NSString *)logTextForRuntimeRecord:(NSDictionary *)record
                                  key:(NSString *)key
                             maxBytes:(unsigned long long)maxBytes;

@end
