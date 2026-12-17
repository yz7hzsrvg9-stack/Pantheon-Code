#import <Cocoa/Cocoa.h>

@class PCCommandHistoryClaimPin;

@interface PCCommandHistoryStore : NSObject
{
}

+ (NSString *)historyRoot;
+ (NSDictionary *)reconcileInterruptedRecordsForWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSString *)logRoot;
/* Exact live COMMAND claim pin. A nil result is unavailable; missing is set
 * only for an absent legacy namespace/claim. The caller owns a non-nil pin. */
+ (PCCommandHistoryClaimPin *)newClaimPinForIdentifier:(NSString *)identifier missing:(BOOL *)missing;
+ (BOOL)claimPin:(PCCommandHistoryClaimPin *)pin validForIdentifier:(NSString *)identifier;
+ (BOOL)persistRecord:(NSDictionary *)record error:(NSError **)error;
+ (NSDictionary *)retainedRecordForIdentifier:(NSString *)identifier workspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)historyForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;   /* Rev5 P11-03: nil + failure when unreadable */
+ (NSString *)logTextForCommandRecord:(NSDictionary *)record
                                  key:(NSString *)key
                             maxBytes:(unsigned long long)maxBytes;   /* Existing wrapper; nil is unavailable. */
+ (NSString *)logTextForCommandRecord:(NSDictionary *)record key:(NSString *)key maxBytes:(unsigned long long)maxBytes available:(BOOL *)available truncated:(BOOL *)truncated;   /* LT2 W1-28-009: at most the last maxBytes */

@end
