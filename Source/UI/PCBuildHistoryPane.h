#import <Cocoa/Cocoa.h>
@interface PCBuildHistoryPane : NSView
{
    NSTableView *_tableView;
    NSTextView *_logTextView;
    NSArray *_builds;
    NSString *_workspaceRoot;
    id _historyStore;
}
- (id)initWithFrame:(NSRect)frame;
- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)reloadHistory;
- (BOOL)selectBuildIdentifier:(NSString *)identifier;
- (void)appendTranscriptText:(NSString *)text;
- (void)showBuildResult:(NSDictionary *)result;
@end
