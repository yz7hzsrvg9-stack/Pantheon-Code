/* PCLineageHistory.m — see PCLineageHistory.h. Objective-C 1.0, manual retain/release. */
#import "PCLineageHistory.h"
#import "PCLineageOrchestration.h"

@interface PCLineageHistory (Private)
+ (BOOL)moveLineagesFromHistoryRoot:(NSString *)sourceRoot
                      toHistoryRoot:(NSString *)destinationRoot
                              moved:(unsigned int *)moved
                   failedIdentifier:(NSString **)failedIdentifier
                             reason:(NSString **)reason
                             strict:(BOOL)strict
                        lineageLost:(BOOL *)lost;
@end

@implementation PCLineageHistory

+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot
{
    unsigned int completed = 0U;
    pc_lo_status status;
    if ([sourceRoot length] == 0U) return 0U;
    status = pc_lo_recover_pending_moves([sourceRoot fileSystemRepresentation], &completed);
    /* G5C9 CD-11: an archived lineage whose pending move cannot be explained is reported, never silently dropped. */
    if (status != PC_LO_OK)
        NSLog(@"Pantheon Code: lineage history recovery in %@ left an archived lineage unresolved (%s); it is executable in no history until reconciled.",
              sourceRoot, pc_lo_status_name(status));
    return completed;
}

+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot
{
    return [self completePendingMovesFromHistoryRoot:sourceRoot intoHistoryRoot:destinationRoot unresolvedReason:NULL];
}

+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot
                                   unresolvedReason:(NSString **)reason
{
    return [self completePendingMovesFromHistoryRoot:sourceRoot intoHistoryRoot:destinationRoot unresolvedReason:reason lineageLost:NULL];
}

+ (unsigned int)completePendingMovesFromHistoryRoot:(NSString *)sourceRoot intoHistoryRoot:(NSString *)destinationRoot
                                   unresolvedReason:(NSString **)reason lineageLost:(BOOL *)lost
{
    unsigned int completed = 0U;
    pc_lo_status status;
    char failed[PC_LN_ID_MAX+1U];
    failed[0]='\0';
    if (reason != NULL) *reason = nil;
    if (lost != NULL) *lost = NO;
    if ([sourceRoot length] == 0U || [destinationRoot length] == 0U) return 0U;
    status = pc_lo_recover_pending_moves_into([sourceRoot fileSystemRepresentation], [destinationRoot fileSystemRepresentation], &completed, failed, sizeof(failed));
    if (status != PC_LO_OK && status != PC_LO_INVALID_ARGUMENT) {
        NSLog(@"Pantheon Code: an interrupted lineage move from %@ into %@ is unresolved (%s); that lineage is executable in no history until reconciled.",
              sourceRoot, destinationRoot, pc_lo_status_name(status));
        /* Rev6 V4b: only UNRESOLVED (archived, no copy anywhere) is "lost"; every other status is transient or mid-recovery. */
        if (lost != NULL) *lost = (status == PC_LO_UNRESOLVED) ? YES : NO;
        /* Rev5 (W2-P7-1 / P7-02): the status is handed to the caller so it reaches the user, not only the log. */
        if (reason != NULL)
            *reason = [NSString stringWithFormat:@"An interrupted move from history %@ to %@ remains unresolved (%s) after %u completed lineage(s).%@%@",
                       [sourceRoot lastPathComponent], [destinationRoot lastPathComponent], pc_lo_status_name(status), completed,
                       (failed[0] ? @" Pending lineage: " : @""), (failed[0] ? [NSString stringWithUTF8String:failed] : @"")];
    }
    return completed;
}

+ (BOOL)moveAllLineagesFromHistoryRoot:(NSString *)sourceRoot
                         toHistoryRoot:(NSString *)destinationRoot
                                 moved:(unsigned int *)moved
                      failedIdentifier:(NSString **)failedIdentifier
                                reason:(NSString **)reason
{
    return [self moveLineagesFromHistoryRoot:sourceRoot toHistoryRoot:destinationRoot moved:moved failedIdentifier:failedIdentifier
                                      reason:reason strict:YES lineageLost:NULL];
}

+ (BOOL)moveRemainingLineagesFromHistoryRoot:(NSString *)sourceRoot
                               toHistoryRoot:(NSString *)destinationRoot
                                       moved:(unsigned int *)moved
                                      reason:(NSString **)reason
                                 lineageLost:(BOOL *)lost
{
    return [self moveLineagesFromHistoryRoot:sourceRoot toHistoryRoot:destinationRoot moved:moved failedIdentifier:NULL
                                      reason:reason strict:NO lineageLost:lost];
}

+ (BOOL)moveLineagesFromHistoryRoot:(NSString *)sourceRoot
                      toHistoryRoot:(NSString *)destinationRoot
                              moved:(unsigned int *)moved
                   failedIdentifier:(NSString **)failedIdentifier
                             reason:(NSString **)reason
                             strict:(BOOL)strict
                        lineageLost:(BOOL *)lost
{
    char failed[64];
    unsigned int count = 0U;
    pc_lo_status status;
    failed[0] = '\0';
    if (failedIdentifier != NULL) *failedIdentifier = nil;
    if ([sourceRoot length] == 0U || [destinationRoot length] == 0U) {
        if (reason != NULL) *reason = @"The lineage move needs a source and a destination history.";
        if (moved != NULL) *moved = 0U;
        return NO;
    }
    if (lost != NULL) *lost = NO;
    status = (strict ? pc_lo_history_move_all : pc_lo_history_move_remaining)([sourceRoot fileSystemRepresentation],
                                    [destinationRoot fileSystemRepresentation], &count, failed, sizeof(failed));
    if (moved != NULL) *moved = count;
    if (status == PC_LO_OK) return YES;
    if (lost != NULL) *lost = (status == PC_LO_UNRESOLVED) ? YES : NO;   /* V4b: archived with no copy anywhere; nothing else */
    if (failed[0] != '\0' && failedIdentifier != NULL) *failedIdentifier = [NSString stringWithUTF8String:failed];
    if (reason != NULL) {
        /* J-03: a failure after the archiving rename (or after the destination rename) does not leave the lineage whole in the
         * retained history.  Say where it is from the stores themselves, never assume the pre-rename state. */
        NSString *where = @"";
        if (failed[0] != '\0') {
            NSFileManager *fm = [NSFileManager defaultManager];
            NSString *id_ = [NSString stringWithUTF8String:failed];
            NSString *inSource = [[[sourceRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:id_];
            NSString *inDestination = [[[destinationRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:id_];
            if ([fm fileExistsAtPath:inSource])
                where = [NSString stringWithFormat:@"; lineage %s remains whole in the retained history", failed];
            else if ([fm fileExistsAtPath:inDestination])
                where = [NSString stringWithFormat:@"; lineage %s was moved into the new history but the move could not be confirmed durable", failed];
            else
                where = [NSString stringWithFormat:@"; lineage %s was archived out of the retained history and its move into the new history is not complete, so it is executable in no history until the interrupted move is recovered", failed];
        }
        *reason = [NSString stringWithFormat:@"Moving the retained history's lineages stopped (%s) after %u lineage(s)%@.",
            pc_lo_status_name(status), count, where];
    }
    return NO;
}

@end
