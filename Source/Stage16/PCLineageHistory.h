/*
 * PCLineageHistory.h — the Objective-C route of whole-lineage history movement (RC1 PC-13, D-14, R-6).
 * A lineage lives in exactly one workspace history. "Use Previous History" MOVES the lineages: the source copy is
 * archived and non-continuable. All mechanics are PCLineageOrchestration.c; this class only adapts it.
 *
 * Objective-C 1.0, manual retain/release.
 */
#import <Foundation/Foundation.h>

@interface PCLineageHistory : NSObject

/* Completes every interrupted move out of `sourceRoot` (idempotent). Returns the number completed. */
+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot;

/* RC585 Rev5 (B7-001): completes the interrupted moves out of `sourceRoot` INTO `destinationRoot` only, finding a destination that was
 * relocated after the move was recorded.  Idempotent; returns the number completed (an unresolved move is logged, never dropped). */
+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot;

/* As above; `*reason` (when non-NULL) is set to a user-presentable sentence when a move is unresolved, else nil. */
+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot
                                   unresolvedReason:(NSString **)reason;

/* Rev6 V4b: as above; `*lost` (when non-NULL) is YES only when the unresolved status is PC_LO_UNRESOLVED (a lineage archived with no
 * copy anywhere: nothing can complete it), NO for every transient or mid-recovery status (lock, I/O, listing, verification). */
+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot
                                   unresolvedReason:(NSString **)reason lineageLost:(BOOL *)lost;

/* Moves every lineage of `sourceRoot` into `destinationRoot`, one at a time, each under both workspace leases.
 * On the first failure it stops: `*failedIdentifier` names the lineage, and `*reason` says from the stores where it now is (whole in
 * the source, in the destination but not confirmed durable, or archived with its move pending recovery: J-03). */
+ (BOOL)moveAllLineagesFromHistoryRoot:(NSString *)sourceRoot
                         toHistoryRoot:(NSString *)destinationRoot
                                 moved:(unsigned int *)moved
                      failedIdentifier:(NSString **)failedIdentifier
                                reason:(NSString **)reason;
/* Rev6 V4b: the workspace-open completion of an interrupted adoption: as moveAll, but a lost (UNRESOLVED) pending move does not stop
 * the remaining lineages from moving; it is reported with `*lost` = YES when it is the only failure. */
+ (BOOL)moveRemainingLineagesFromHistoryRoot:(NSString *)sourceRoot
                               toHistoryRoot:(NSString *)destinationRoot
                                       moved:(unsigned int *)moved
                                      reason:(NSString **)reason
                                 lineageLost:(BOOL *)lost;
@end
