#import <Cocoa/Cocoa.h>

@interface PCProjectSearchPane : NSView
{
    NSSearchField *_searchField;
    NSButton *_matchCaseButton;
    NSButton *_wholeWordButton;
    NSTextField *_statusField;
    NSTableView *_tableView;
    NSArray *_results;
    NSUInteger _skippedFileCount;   /* Rev5 P-02: shown with the next setResults:, then cleared */
    id _delegate;
}

- (void)setDelegate:(id)delegate;
- (void)setSearching:(BOOL)searching;

- (void)setResults:(NSArray *)results
             query:(NSString *)query
         truncated:(BOOL)truncated
             error:(NSString *)errorMessage;

- (void)setSkippedFileCount:(NSUInteger)count;
- (void)clearResults;
- (NSString *)currentQuery;
- (BOOL)matchCase;
- (BOOL)wholeWord;
- (void)focusSearchField;

@end
