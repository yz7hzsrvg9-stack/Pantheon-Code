#import <Cocoa/Cocoa.h>

@interface PCCrashEvidenceStore : NSObject

+ (NSString *)crashEvidenceRoot;
+ (BOOL)persistCrashEvidence:(NSDictionary *)evidence error:(NSError **)error;
/* A LIVE_GDB_STOP receipt names the actual, durably confirmed v2 payload.
 * Other evidence kinds retain the existing writer contract and return no receipt. */
+ (BOOL)persistCrashEvidence:(NSDictionary *)evidence publicationReceipt:(NSDictionary **)receipt error:(NSError **)error;
+ (NSDictionary *)crashEvidenceWithIdentifier:(NSString *)identifier workspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;
+ (NSArray *)crashEvidenceForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;

@end
