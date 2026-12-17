#import <Cocoa/Cocoa.h>

@class PCTasksPane;

@protocol PCTasksPaneHistorySelectionDelegate <NSObject>
@optional
- (NSDictionary *)tasksPaneCurrentPresentation:(PCTasksPane *)pane;
- (BOOL)tasksPaneCanSelectTask:(PCTasksPane *)pane;
- (void)tasksPaneDidReload:(PCTasksPane *)pane;   /* the task list finished loading */
@required
- (void)tasksPane:(PCTasksPane *)pane
    didRequestHistoryIdentifier:(NSString *)historyIdentifier;
- (void)tasksPane:(PCTasksPane *)pane didRequestInvestigationIdentifier:(NSString *)identifier;
@end

@interface PCTasksPane : NSView
{
    NSTableView *_tableView;
    NSButton *_exportButton;
    NSButton *_selectTaskButton;
    NSTextView *_detailTextView;
    NSTextField *_exportStatusField;
    NSButton *_exportRevealButton;
    NSDictionary *_lastExportResult;
    NSArray *_tasks;
    NSArray *_rootTasks;
    NSMutableSet *_collapsedLineages;   /* owner, 15 Dec: runs show unless the owner folds them away */
    NSString *_workspaceRoot;
    id _historyStore;
    id <PCTasksPaneHistorySelectionDelegate> _historySelectionDelegate;
    BOOL _reloadInFlight;
    BOOL _reloadPending;
    BOOL _tasksLoaded;   /* the current workspace's task list has been read successfully at least once */
    int _w16Scope;       /* owner, 16 Dec: 0 every kind (until the window says), 1 investigations only, 2 development tasks only */
}

- (id)initWithFrame:(NSRect)frame;

- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)setHistorySelectionDelegate:(id <PCTasksPaneHistorySelectionDelegate>)delegate;
- (void)reloadTasks;
- (NSUInteger)taskCount;   /* tasks recorded for this workspace, as last loaded */
- (BOOL)hasLoadedTasks;    /* NO until a successful read: a count of 0 then means "none", not "unknown" */
- (void)chooseHistory:(id)sender;
- (void)refreshActionAvailability;
- (NSDictionary *)taskRecordForLineage:(NSString *)lineage;
- (BOOL)selectTaskRecordForLineage:(NSString *)lineage;
+ (NSDictionary *)w33RunSummaryForTask:(NSDictionary *)task;
+ (NSString *)w39CostTextForResources:(NSDictionary *)resources;
+ (NSArray *)w33RunIntervalsForTask:(NSDictionary *)task;
+ (NSArray *)w15DisplayRunsForTask:(NSDictionary *)task;   /* finished runs, then the one in progress */
+ (NSString *)w15DurationText:(double)seconds;
+ (NSString *)w15StoppedText:(id)state;
+ (BOOL)w33FilterStagedRecordAtPath:(NSString *)staging error:(NSString **)error;
+ (NSString *)w33ProgressReportForStagedRecord:(NSString *)staging error:(NSString **)error;
+ (BOOL)w33ExportProduct:(NSString *)product taskIdentifier:(NSString *)identifier workspaceRoot:(NSString *)root owner:(id)owner toPath:(NSString *)path status:(NSDictionary **)status error:(NSString **)error;
- (void)exportProduct:(NSString *)product;
/* Owner, 16 Dec: the investigation is the journey, its runs are the legs.  The window says which view it shows; the list then holds
 * only that view's kind, worded for it.  Runs come from the conductor's own committed records: each turn's supervisor record names
 * the run generation it was committed under (bumped at every run start), so a turn belongs to exactly one run. */
- (void)setInvestigationScope:(BOOL)investigation;
+ (NSDictionary *)w16JourneyForLineageDirectory:(NSString *)directory;
+ (NSDictionary *)w16PlacementForTask:(NSDictionary *)task;
+ (NSString *)w16TextForTask:(NSDictionary *)task run:(NSDictionary *)run;   /* plain text: the whole journey (run nil) or one run */
+ (NSString *)w16KindForTask:(NSDictionary *)task;                            /* @"CODING", @"INVESTIGATION" or nil when not recorded */

@end
