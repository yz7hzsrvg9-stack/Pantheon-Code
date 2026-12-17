#import <Cocoa/Cocoa.h>

@class PCChangesPane;

@protocol PCChangesPaneDelegate
- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertLastEditForTask:(NSString *)taskIdentifier;
- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertFile:(NSString *)relativePath
       taskIdentifier:(NSString *)taskIdentifier;
- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertCheckpoint:(NSString *)checkpointIdentifier
       taskIdentifier:(NSString *)taskIdentifier;
- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertTask:(NSString *)taskIdentifier;
@end


@interface PCChangesPane : NSView
{
    NSTextField *_summaryField;
    NSTableView *_tableView;
    NSTextView *_diffTextView;

    NSButton *_revertLastButton;
    NSButton *_revertFileButton;
    NSButton *_revertCheckpointButton;
    NSButton *_revertTaskButton;

    NSArray *_edits;
    NSArray *_checkpoints;
    NSArray *_entries;
    NSDictionary *_taskManifest;
    NSArray *_histories;
    id _delegate;
    BOOL _workspaceHeldByAgent;
}

- (id)initWithFrame:(NSRect)frame;
- (void)setDelegate:(id)delegate;
- (void)setWorkspaceHeldByAgent:(BOOL)held;

/* qualification correction: workspace-wide retained history. */
- (void)setChangeHistories:(NSArray *)histories;
- (void)setChangeHistories:(NSArray *)histories failure:(NSString *)failure;

- (BOOL)selectEditIdentifier:(NSString *)editIdentifier taskIdentifier:(NSString *)taskIdentifier;
- (void)clearChanges;
/* Rev5 closure S5 (W1-18-007): no histories are shown and the reason is - an unreadable or damaged retained task store is
 * not "No retained agent changes". */
- (void)showChangesUnavailable:(NSString *)reason;

@end
