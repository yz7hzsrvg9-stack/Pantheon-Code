#import <Cocoa/Cocoa.h>

@class PCDebuggerManager;

@interface PCDebuggerPane : NSView
{
    NSString *_workspaceRoot;
    PCDebuggerManager *_debuggerManager;
    NSArray *_records;

    NSTextField *_stateLabel;
    NSTextField *_identityLabel;
    NSTableView *_tableView;
    NSScrollView *_tableScrollView;
    NSTextView *_detailTextView;
    NSScrollView *_detailScrollView;
    NSButton *_terminateButton;
    BOOL _terminateInFlight;
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)setDebuggerManager:(PCDebuggerManager *)manager;
- (void)reloadData;
- (void)showCurrentDebugger;

@end
