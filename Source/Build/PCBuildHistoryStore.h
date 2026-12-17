#import <Cocoa/Cocoa.h>

@interface PCBuildHistoryStore : NSObject
{
    NSString *_workspaceRoot;
    NSString *_workspaceIdentifier;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
/* Mint in the durable Builds namespace; callers must propagate failure. */
- (NSString *)reserveBuildIdentifierWithError:(NSError **)error;
- (BOOL)recordBuildResult:(NSDictionary *)result error:(NSError **)error;
- (NSString *)publicationStateForRecord:(NSDictionary *)record;
+ (NSArray *)unresolvedReceiptsUnderWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;
- (NSArray *)unresolvedReceiptsWithFailure:(NSString **)failure;
/* For final diagnostic qualifications: 1 settled, 0 positively unresolved, -1 unavailable. */
+ (int)qualificationSettlementState:(NSDictionary *)record;
- (NSDictionary *)retainedRecordForIdentifier:(NSString *)buildIdentifier;
/* Exact recovery lookup; nil when inventory or any matching owner is unproved. */
- (NSDictionary *)settledRecordForHistoryRoot:(NSString *)history action:(NSString *)action lineage:(NSString *)lineage call:(NSString *)call turn:(unsigned int)turn argumentsHash:(NSString *)hash failure:(NSString **)failure;
- (NSArray *)recentBuildsWithLimit:(NSUInteger)limit failure:(NSString **)failure;   /* Rev5 P11-03: nil + failure when unreadable */
- (NSString *)logTextForBuildRecord:(NSDictionary *)record
                           maxBytes:(NSUInteger)maxBytes
                          truncated:(BOOL *)truncated;
- (NSString *)ownedLogPathForBuildRecord:(NSDictionary *)record;

/*
 * Authority-bearing build lookup.  These APIs admit only durable successful
 * build records that satisfy the current build-truth contract.  Passive
 * recent-build presentation remains intentionally separate above.
 */
- (NSDictionary *)authoritativeSuccessfulBuildRecordWithIdentifier:(NSString *)buildIdentifier
                                                               error:(NSError **)error;
/* Date-preferred initial product; an exact same-product current-byte witness may be selected without asserting commit order. */
- (NSDictionary *)latestAuthoritativeSuccessfulBuildRecordWithError:(NSError **)error;
/* G5C16 amend-contract §7.2 (VERIFIED_BUILD fact F): read-only; the newest record with action "build",
 * build_history_persisted typed true and cancelled typed false, whatever its outcome.  nil with an error when the history
 * is damaged or unlistable (G5C9 CD-26); nil with *error = nil when no completed build is recorded. */

/*
 * Build artifact authority is rebound at point of use.  Existing build paths
 * are accepted only when every governing directory component is a real
 * nofollow directory beneath the canonical workspace build root.
 */
+ (BOOL)preflightBuildRootForWorkspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error;
+ (NSString *)qualifiedBuildDirectoryPath:(NSString *)path
                             workspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error;
+ (NSString *)qualifiedBuildRegularFilePath:(NSString *)path
                               workspaceRoot:(NSString *)workspaceRoot
                                       error:(NSError **)error;
+ (NSDictionary *)revalidatedLaunchArtifactForBuildRecord:(NSDictionary *)record
                                             workspaceRoot:(NSString *)workspaceRoot
                                                     error:(NSError **)error;
@end
