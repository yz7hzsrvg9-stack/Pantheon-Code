#import <Cocoa/Cocoa.h>

typedef enum {
    PCWorkspaceHistoryConflictNone = 0,
    PCWorkspaceHistoryConflictPreviousIncarnation
} PCWorkspaceHistoryConflict;

/* Rev5 closure S5 (W1-29-008): a retained task's state for presentation - the lineage's own recorded execution state (RUNNING,
 * WAITING, PAUSED, INTERRUPTED, ENDED) or UNRESOLVED; never the task.plist mirror.  Used by the Tasks pane and the history chooser. */
NSString *PCWorkspaceLineageStateName(NSString *historyRoot, NSString *lineageIdentifier);
/* Rev5 closure S5 (B7-005): the one ownership rule for records in path-keyed stores outside the history (see the .m). */
BOOL PCWorkspaceIdentityRecordRootMatches(NSString *canonicalWorkspaceRoot, NSArray *previousRoots,
                                          NSString *recordCanonicalRoot, NSDate *recordDate);

/* Rev6 V4b: error code of the lost-lineage notice of +completeInterruptedAdoptionsForWorkspaceRoot:error: (the workspace opens). */
enum { PCWorkspaceIdentityLostLineageNoticeCode = 32 };

/* Narrow operations on an already-owned retained-storage parent. The caller owns
 * root selection; these do not establish ownership of an arbitrary root. */
NSString *PCWorkspaceIdentityResolvedDirectory(NSString *parent, NSString *name, BOOL createIfMissing);
NSString *PCWorkspaceIdentityRegularChild(NSString *root, id name, BOOL allowMissing);
NSString *PCWorkspaceIdentityExistingRegularDescendant(NSString *root, id value);

@interface PCWorkspaceIdentity : NSObject

+ (NSString *)canonicalWorkspaceRoot:(NSString *)workspaceRoot;

+ (NSString *)locationIdentifierForWorkspaceRoot:(NSString *)workspaceRoot;

+ (NSString *)incarnationIdentifierForWorkspaceRoot:(NSString *)workspaceRoot
                                               error:(NSError **)error;

/* READ-ONLY (G5C16 B2): resolves the existing current-incarnation history root and validates its identity manifest.  Never creates a
 * directory, never writes identity.plist; a missing or unreadable manifest or root fails closed with the typed error. */
+ (NSString *)historyRootForWorkspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error;

/* HOST-OWNED (G5C16 B2): creates the incarnation root if absent and creates / refreshes identity.plist (identity fields, lastOpenedAt).
 * Only the workspace-open entry and the explicit history-resolution entries may call this; model and read scopes use the read-only resolver. */
+ (NSString *)refreshHistoryRootForWorkspaceRoot:(NSString *)workspaceRoot
                                           error:(NSError **)error;

/*
 * Resolve a direct retained-history child through the same nofollow/type/
 * containment authority fence as the incarnation root.  Existing symlinks
 * and special entries are never accepted as owned history storage.
 */
+ (NSString *)ownedHistoryDirectoryForWorkspaceRoot:(NSString *)workspaceRoot
                                          childName:(NSString *)childName
                                     createIfMissing:(BOOL)createIfMissing
                                              error:(NSError **)error;

+ (NSString *)ownedHistoryFilePathForWorkspaceRoot:(NSString *)workspaceRoot
                                         childName:(NSString *)childName
                                      allowMissing:(BOOL)allowMissing
                                             error:(NSError **)error;

/*
 * Enumerate every retained history for this workspace location, newest
 * retained task activity first.  Each entry is read-only metadata and carries
 * historyIdentifier, activityDate, taskCount, latestTaskPrompt,
 * latestTaskState, isCurrent and isLatest where available.  Retained task
 * identifiers are exposed as taskIdentifiers.  Binary Lab associations are
 * exposed as binaryLabInvestigationIdentifiers and binaryLabInvestigationCount;
 * binaryLabInvestigationIdentifier is present only when that association is
 * unambiguous.
 */
+ (NSArray *)retainedHistoryChoicesForWorkspaceRoot:(NSString *)workspaceRoot
                                                error:(NSError **)error;

/*
 * Explicitly adopt one retained history into the current filesystem
 * incarnation.  The retained payload (tasks, builds, change history) is copied
 * and the source payload is left in place; its LINEAGES are moved, never copied
 * (RC1 PC-13): a lineage lives in exactly one history and the
 * source's copy is archived and non-continuable.  The current history is
 * archived first and restored if activation cannot complete.
 */
+ (BOOL)adoptRetainedHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                           historyIdentifier:(NSString *)historyIdentifier
                                     receipt:(NSDictionary **)receipt
                                       error:(NSError **)error;

/*
 * Archive the complete current history, then create a clean current history
 * for the same filesystem incarnation.  The archived history remains
 * selectable through retainedHistoryChoicesForWorkspaceRoot:.
 */
+ (BOOL)startFreshHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                                    error:(NSError **)error;

+ (PCWorkspaceHistoryConflict)historyConflictForWorkspaceRoot:
    (NSString *)workspaceRoot;

/*
 * B7-009 (owner decision): READ-ONLY.  On the first open at this location (no retained history here yet), the earlier canonical
 * workspace roots of retained histories that may belong to this workspace but cannot be reached from it: another location, a
 * different filesystem identity (so relocation does not adopt them), the same folder name, and a recorded root that no longer
 * exists.  The caller tells the user; nothing is adopted, moved or discarded.  Empty when none (or after the first open).
 */
+ (NSArray *)unreachablePreviousHistoryRootsForWorkspaceRoot:(NSString *)workspaceRoot;

/*
 * Resolve history before the workspace's Agent/Changes/Build stores are
 * constructed.
 *
 * usePreviousHistory == NO
 *     Keep earlier history separate and start a clean incarnation.
 *
 * usePreviousHistory == YES
 *     Copy the latest compatible earlier history into the new incarnation.
 *
 * Existing history is never deleted merely because a workspace was replaced.
 */
+ (BOOL)resolveHistoryForWorkspaceRoot:(NSString *)workspaceRoot
                   usePreviousHistory:(BOOL)usePreviousHistory
                              receipt:(NSDictionary **)receipt
                                error:(NSError **)error;

/* Rev5 P10-1: complete interrupted adoptions into the current history; NO with error 31 when one cannot be completed (nothing changed). */
/* Rev6 V4b: NO with error code PCWorkspaceIdentityLostLineageNoticeCode (32) is an informational notice: a task's lineage is archived
 * with no copy anywhere; the caller shows it and OPENS the workspace.  NO with any other code (31) refuses the open. */
+ (BOOL)completeInterruptedAdoptionsForWorkspaceRoot:(NSString *)workspaceRoot receipts:(NSArray **)receipts error:(NSError **)error;

/* Rev5 closure S5 (B7-005): earlier canonical roots of this incarnation ({canonicalWorkspaceRoot, until}); read-only. */
+ (NSArray *)previousWorkspaceRootsForWorkspaceRoot:(NSString *)workspaceRoot;
+ (NSArray *)previousWorkspaceRootsForWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure;
@end
