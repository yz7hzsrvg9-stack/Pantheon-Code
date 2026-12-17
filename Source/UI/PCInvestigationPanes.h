#import <Cocoa/Cocoa.h>

/* 14 Dec (owner, agreed with Astra): the Investigation view's knowledge panes.  Development is source-centric,
 * Investigation knowledge-centric; the window layout is the same.  Everything here only DISPLAYS records Pantheon
 * has already written: it never opens the Ledger, the record store, a Binary Lab manager or the conductor, takes
 * no locks and writes nothing.  See Gate 1/INVESTIGATION-VIEW-WORK-ORDER-14-12.md. */

/* Reads one investigation's records into a plain snapshot dictionary (display strings plus private link keys).
 * Safe to call on a background thread.  investigationPath: <lineage>/BinaryLab/Investigations/<id>;
 * notebookPath: <lineage>/conductor/notebook (either may be nil). */
NSDictionary *PCInvestigationReadSnapshot(NSString *investigationPath, NSString *notebookPath);

/* Any thread: finds the investigation to show for a workspace and, when known, the current task's lineage.
 * Returns {investigationPath, notebookPath, title, identity} or nil when there is none.  Read-only. */
NSDictionary *PCInvestigationLocate(NSString *workspaceRoot, NSString *lineageIdentifier);

/* 16 Dec (owner): the Conclusion pane and investigation report.  Read-only, any thread.
 * PCInvestigationReadConclusion: nil when no terminal conclusion is recorded; otherwise {state: "concluded" or
 * "unreadable", outcome, outcomeText, recordedAt, summary, findings, evidenceCount, questions, notes, objective,
 * reportAvailable, report, conclusionIdentifier, investigationPath}.  PCInvestigationReadSnapshot includes it as
 * "conclusion".  report is the report's state, as below.
 * PCInvestigationConclusionReport: the report the model sent with exactly that conclusion (named by the terminal
 * receipt), or nil.  *state (optional) says which: "available"; "none" (the model sent no report, or an empty one);
 * "tooLarge" (over 16 MiB, or its decision record over 40 MiB); "unreadable" (the records do not establish either).
 * PCInvestigationReportDocument: the exported Markdown: a short header Pantheon writes, the model's report unchanged,
 * and the original request as an appendix. */
NSDictionary *PCInvestigationReadConclusion(NSString *investigationPath);
NSString *PCInvestigationConclusionReport(NSString *investigationPath, NSString *conclusionIdentifier, NSString **state);
NSString *PCInvestigationReportDocument(NSDictionary *conclusion, NSString *report, NSString *title);

@class PCInvestigationListPane;

@interface NSObject (PCInvestigationPaneDelegate)
- (void)investigationPaneOpenLink:(NSString *)link;     /* "hypotheses", "evidence/<key>", … */
- (void)investigationPaneExportReport;                   /* the Conclusion pane's Export Report… */
@end

@interface PCInvestigationOverviewPane : NSView
{
    NSTextField *_headerField;
    NSTextView *_textView;
    NSDictionary *_snapshot;
    NSString *_state;
    NSString *_waiting;
    NSString *_status;
    NSMutableSet *_expanded;
    id _delegate;
    NSScrollView *_boardScroll;   /* owner, 15 Dec: titled boxes, not a text page */
    NSView *_board;
    CGFloat _boardWidth;
}
- (void)setDelegate:(id)delegate;
/* snapshot nil = nothing read yet.  state: "Working" etc.; waiting: the action banner's text or nil;
 * status: nil, or a short note such as "Refreshing…" (before the first read) / "Not available right now". */
- (void)setSnapshot:(NSDictionary *)snapshot state:(NSString *)state waiting:(NSString *)waiting status:(NSString *)status;
@end

/* kind: @"hypotheses", @"findings" or @"evidence". */
@interface PCInvestigationListPane : NSView
{
    NSString *_kind;
    NSTextField *_headerField;
    NSSplitView *_split;
    NSTableView *_tableView;
    NSTextView *_detailView;
    NSArray *_rows;
    NSArray *_notes;
    NSDictionary *_snapshot;
    NSString *_status;
    NSString *_selectedKey;
    BOOL _positioned;
    id _delegate;
}
- (id)initWithFrame:(NSRect)frame kind:(NSString *)kind;
- (void)setDelegate:(id)delegate;
- (void)setSnapshot:(NSDictionary *)snapshot status:(NSString *)status;
- (void)selectItemWithKey:(NSString *)key;
@end

/* 16 Dec (owner): the Conclusion pane.  state: the header line; ended: the task has ended (shown when there is no
 * conclusion); status: as for the Overview. */
@interface PCInvestigationConclusionPane : NSView
{
    NSTextField *_headerField;
    NSScrollView *_boardScroll;
    NSView *_board;
    NSDictionary *_conclusion;
    NSString *_state;
    NSString *_status;
    NSMutableSet *_expanded;
    BOOL _haveSnapshot;
    BOOL _ended;
    CGFloat _boardWidth;
    id _delegate;
}
- (void)setDelegate:(id)delegate;
- (void)setSnapshot:(NSDictionary *)snapshot state:(NSString *)state ended:(BOOL)ended status:(NSString *)status;
- (BOOL)reportAvailable;
- (NSDictionary *)conclusion;
@end
