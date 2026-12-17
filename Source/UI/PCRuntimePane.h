#import <Cocoa/Cocoa.h>

@protocol PCRuntimePaneDelegate <NSObject>
- (void)runtimePaneDidRequestLaunch:(id)pane;
- (void)runtimePaneDidRequestStop:(id)pane;
- (void)runtimePaneDidRequestToggleExpansion:(id)pane;
@end

@interface PCRuntimePane : NSView
{
    id<PCRuntimePaneDelegate> _delegate;

    NSString *_workspaceRoot;
    NSArray *_history;
    NSArray *_liveRuntimeRecords;

    NSButton *_launchButton;
    NSButton *_stopButton;
    NSButton *_expandButton;
    NSTextField *_statusLabel;
    NSTableView *_tableView;
    NSScrollView *_historyScrollView;
    NSScrollView *_detailScrollView;
    NSTextView *_detailTextView;
    BOOL _running;
    BOOL _hasEligibleProduct;
}

- (void)setDelegate:(id<PCRuntimePaneDelegate>)delegate;
- (void)setExpanded:(BOOL)expanded;
- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)reloadHistory;
- (void)setLiveRuntimeRecords:(NSArray *)records;
- (void)setRunning:(BOOL)running;
- (void)setHasEligibleProduct:(BOOL)eligible;
- (void)setStatusText:(NSString *)statusText;

@end
