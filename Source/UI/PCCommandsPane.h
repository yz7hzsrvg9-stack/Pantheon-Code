#import <Cocoa/Cocoa.h>
#import "../Terminal/PCCommandRunner.h"

@protocol PCCommandsPaneDelegate <NSObject>
- (void)commandsPaneDidRequestToggleExpansion:(id)pane;
@end

@interface PCCommandsPane : NSView <PCCommandRunnerDelegate>
{
    id<PCCommandsPaneDelegate> _delegate;
    NSString *_workspaceRoot;
    PCCommandRunner *_runner;
    NSArray *_history;
    NSTextField *_commandField;
    NSButton *_runButton;
    NSButton *_stopButton;
    NSButton *_expandButton;
    NSTextField *_statusLabel;
    NSTableView *_tableView;
    NSScrollView *_historyScrollView;
    NSScrollView *_outputScrollView;
    NSTextView *_outputTextView;
}

- (void)setDelegate:(id<PCCommandsPaneDelegate>)delegate;
- (void)setExpanded:(BOOL)expanded;
- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)reloadHistory;
- (void)runCommand:(NSString *)command;
/* D18-01: application shutdown cancels a running human command. */
- (void)cancelActiveCommandForShutdown;

@end
