#import <Cocoa/Cocoa.h>

@class PCProblemsPane;

@protocol PCProblemsPaneDelegate
- (void)problemsPane:(PCProblemsPane *)pane
  didActivateProblem:(NSDictionary *)problem;
@end

/* Optional: Fix and Fix All. The delegate sends the request to Pantheon; a reason greys the buttons out and says why. */
@interface NSObject (PCProblemsPaneFixing)
- (void)problemsPane:(PCProblemsPane *)pane fixProblems:(NSArray *)problems;
- (NSString *)problemsPaneFixUnavailableReason:(PCProblemsPane *)pane;
@end

@interface PCProblemsPane : NSView
{
    NSTextField *_summaryField;
    NSTableView *_tableView;
    NSButton *_fixButton;
    NSButton *_fixAllButton;
    NSScrollView *_suggestionScroll;   /* 13 Dec (owner): the review's suggested fix for the selected finding */
    NSTextView *_suggestionView;
    NSArray *_problems;
    NSString *_workspaceRoot;
    NSString *_note;                   /* 13 Dec: what the task's reported findings say about this list (nil = nothing) */
    BOOL _listIncomplete;              /* component audit C13-02: an empty list is not "No problems." */
    id _delegate;
}

- (id)initWithFrame:(NSRect)frame;

- (void)setDelegate:(id)delegate;

- (void)setProblems:(NSArray *)problems
      workspaceRoot:(NSString *)workspaceRoot;

- (NSArray *)problems;
/* 13 Dec (owner): a short note shown after the summary from the next setProblems:workspaceRoot: (nil for none). */
- (void)setNote:(NSString *)note;
- (void)setNote:(NSString *)note listIncomplete:(BOOL)incomplete;
- (void)refreshFixControls;
- (void)selectProblemForFile:(NSString *)path line:(NSUInteger)line;

@end
