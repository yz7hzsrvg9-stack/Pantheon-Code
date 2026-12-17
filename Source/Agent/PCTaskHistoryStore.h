#import <Cocoa/Cocoa.h>

@interface PCTaskHistoryStore : NSObject
{
    NSString *_workspaceRoot;
    NSString *_workspaceIdentifier;
    id _exportOwner;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
/* Transient owner receiver; does not acquire an investigation lease. */
- (void)setExportOwner:(id)owner;
/* Rev5 closure S5 (F8-002/W1-29-005): the same list, but nil with a reason when the retained AgentTasks directory exists and
 * cannot be resolved or listed - an unreadable history is not "no tasks".  A workspace with no retained history lists empty. */
- (NSArray *)recentTasksWithLimit:(NSUInteger)limit failure:(NSString **)failure;
- (NSString *)ownedRetainedTaskDirectoryForIdentifier:(NSString *)taskIdentifier;

/* D18-14: the one task-archive export.  It packages the retained task
 * directory this store owns (including whatever Binary Lab projected into it
 * through its own interface); it reads, never decides or rewrites, task state.
 * Writes a zip only at an absent destinationPath and returns YES,
 * or NO with a reason. */
- (BOOL)exportRetainedTaskWithIdentifier:(NSString *)taskIdentifier
                          toArchivePath:(NSString *)destinationPath
                                 status:(NSDictionary **)status
                                  error:(NSString **)errorText;

/* RC582 X2: the investigation-wide export.  Read-only: it gathers the retained task directories that share the given task's
 * lineageIdentifier (oldest first; the given task alone when it has none), through the same owned-path checks as the single-task
 * export, copies each into a staging directory (task.plist first, then its history files, then the rest; symlinks and foreign
 * entries are refused), and adds INDEX.json (per task: identity, start/end, state, completeness) and EXPORT-STATUS.txt.  The
 * status is computed from the copied files only and never asserts completeness from a successful copy: a task not at rest, a
 * missing sequence number, a counted drop or a torn line makes it incomplete.  Diagnostic only; nothing in Pantheon reads it.
 * stage... creates stagingDirectory (which must not exist); export... stages into a temporary folder and zips it (ditto). */
- (BOOL)stageInvestigationExportForTaskIdentifier:(NSString *)taskIdentifier
                                    intoDirectory:(NSString *)stagingDirectory
                                           status:(NSDictionary **)status
                                            error:(NSString **)errorText;
- (BOOL)exportInvestigationForTaskIdentifier:(NSString *)taskIdentifier
                               toArchivePath:(NSString *)destinationPath
                                      status:(NSDictionary **)status
                                       error:(NSString **)errorText;

@end
