#import "PCW33TableSizing.h"
#import "PCProjectSearchPane.h"

@interface NSObject (PCProjectSearchPaneDelegate)
- (void)projectSearchPane:(PCProjectSearchPane *)pane
         didRequestSearch:(NSString *)query;
- (void)projectSearchPane:(PCProjectSearchPane *)pane
        didActivateResult:(NSDictionary *)result;
@end

@interface PCProjectSearchPane (Private)
- (void)performSearch:(id)sender;
- (void)searchOptionChanged:(id)sender;
- (void)activateSelectedResult:(id)sender;
@end

@implementation PCProjectSearchPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _delegate = nil;
        _results = [[NSArray alloc] init];

        _searchField =
            [[NSSearchField alloc]
                initWithFrame:NSMakeRect(8,
                                         NSHeight(frame) - 25,
                                         MIN((CGFloat)320.0,
                                             NSWidth(frame) - 150.0),
                                         22)];

        [_searchField setAutoresizingMask:
            NSViewWidthSizable | NSViewMinYMargin];
        [_searchField setDelegate:self];
        [_searchField setTarget:self];
        [_searchField setAction:@selector(performSearch:)];
        [self addSubview:_searchField];

        _statusField =
            [[NSTextField alloc]
                initWithFrame:NSMakeRect(NSWidth(frame) - 132,
                                         NSHeight(frame) - 23,
                                         124,
                                         18)];

        [_statusField setEditable:NO];
        [_statusField setSelectable:NO];
        [_statusField setBordered:NO];
        [_statusField setDrawsBackground:NO];
        [_statusField setAlignment:NSRightTextAlignment];
        [_statusField setFont:
            [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [_statusField setStringValue:@"No search yet."];
        [_statusField setAutoresizingMask:
            NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_statusField];

        _matchCaseButton =
            [[NSButton alloc]
                initWithFrame:NSMakeRect(8,
                                         NSHeight(frame) - 49,
                                         104,
                                         20)];
        [_matchCaseButton setButtonType:NSSwitchButton];
        [[_matchCaseButton cell] setControlSize:NSSmallControlSize];
        [_matchCaseButton setFont:
            [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [_matchCaseButton setTitle:@"Match Case"];
        [_matchCaseButton setTarget:self];
        [_matchCaseButton setAction:@selector(searchOptionChanged:)];
        [_matchCaseButton setAutoresizingMask:NSViewMinYMargin];
        [self addSubview:_matchCaseButton];

        _wholeWordButton =
            [[NSButton alloc]
                initWithFrame:NSMakeRect(116,
                                         NSHeight(frame) - 49,
                                         112,
                                         20)];
        [_wholeWordButton setButtonType:NSSwitchButton];
        [[_wholeWordButton cell] setControlSize:NSSmallControlSize];
        [_wholeWordButton setFont:
            [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [_wholeWordButton setTitle:@"Whole Word"];
        [_wholeWordButton setTarget:self];
        [_wholeWordButton setAction:@selector(searchOptionChanged:)];
        [_wholeWordButton setAutoresizingMask:NSViewMinYMargin];
        [self addSubview:_wholeWordButton];

        NSScrollView *scroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(0,
                                         0,
                                         NSWidth(frame),
                                         MAX((CGFloat)1.0,
                                             NSHeight(frame) - 53.0))]
                autorelease];

        [scroll setHasVerticalScroller:YES];
        [scroll setHasHorizontalScroller:NO];
        [scroll setAutohidesScrollers:YES];
        [scroll setBorderType:NSBezelBorder];
        [scroll setAutoresizingMask:
            NSViewWidthSizable | NSViewHeightSizable];

        _tableView =
            [[NSTableView alloc]
                initWithFrame:[[scroll contentView] bounds]];

        [_tableView setRowHeight:20.0];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];
        [_tableView setTarget:self];
        [_tableView setDoubleAction:
            @selector(activateSelectedResult:)];

        NSTableColumn *file =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"file"] autorelease];

        [file setWidth:190.0];
        [[file headerCell] setStringValue:@"File"];
        [_tableView addTableColumn:file];

        NSTableColumn *line =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"line"] autorelease];

        [line setWidth:48.0];
        [[line headerCell] setStringValue:@"Line"];
        [_tableView addTableColumn:line];

        NSTableColumn *match =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"match"] autorelease];

        [match setWidth:420.0];
        [[match headerCell] setStringValue:@"Match"];
        [_tableView addTableColumn:match];

        [scroll setDocumentView:_tableView]; PCW33ConfigureTable(_tableView,scroll,@"PantheonCode.Table.Search",@"match");
        [self addSubview:scroll];
    }

    return self;
}

- (void)setDelegate:(id)delegate
{
    _delegate = delegate;
}

- (void)setSearching:(BOOL)searching
{
    /*
     * Do not disable NSSearchField while an asynchronous search is in
     * flight. Leopard otherwise removes it as first responder after the
     * first character, forcing the user to click back into it.
     */
    [_searchField setEnabled:YES];

    if (searching) {
        [_results release]; _results=[[NSArray alloc] init];
        [_tableView reloadData];
        [_statusField setStringValue:@"Searching…"];
    }
}

- (void)setSkippedFileCount:(NSUInteger)count
{
    _skippedFileCount = count;
}

- (void)setResults:(NSArray *)results
             query:(NSString *)query
         truncated:(BOOL)truncated
             error:(NSString *)errorMessage
{
    [_results release];
    _results =
        [(results != nil ? results : [NSArray array]) copy];

    if ([errorMessage length] > 0) {
        /* Rev5 closure S5 (W1-28-016): the reason is shown, not discarded. */
        [_statusField setStringValue:[NSString stringWithFormat:@"Search failed: %@", errorMessage]];
    }
    else {
        [_statusField setStringValue:
            [NSString stringWithFormat:
                @"%lu match%@%@",
                (unsigned long)[_results count],
                ([_results count] == 1 ? @"" : @"es"),
                (truncated ? @" (limit reached; more results may exist)" : @"")]];
        /* Rev5 P-02: a search that skipped files says so; "0 matches" alone would read as a complete answer. */
        if (_skippedFileCount > 0)
            [_statusField setStringValue:[NSString stringWithFormat:
                @"%@ (%lu file%@ skipped: too large, unreadable, unsupported text, binary or not a regular file)",
                [_statusField stringValue], (unsigned long)_skippedFileCount, (_skippedFileCount == 1 ? @"" : @"s")]];
    }
    _skippedFileCount = 0;

    [_tableView reloadData];
}

- (void)clearResults
{
    [_results release];
    _results = [[NSArray alloc] init];

    [_statusField setStringValue:@"No search yet."];
    [_tableView reloadData];
}

- (NSString *)currentQuery
{
    return [_searchField stringValue];
}

- (BOOL)matchCase
{
    return ([_matchCaseButton state] == NSOnState);
}

- (BOOL)wholeWord
{
    return ([_wholeWordButton state] == NSOnState);
}

- (void)focusSearchField
{
    [[self window] makeFirstResponder:_searchField];
    [_searchField selectText:self];
}

- (void)controlTextDidChange:(NSNotification *)notification
{
    if ([notification object] != _searchField) return;
    [self clearResults];
    if (_delegate != nil &&
        [_delegate respondsToSelector:@selector(projectSearchPane:didRequestSearch:)])
        [_delegate projectSearchPane:self didRequestSearch:@""];
}

- (void)searchOptionChanged:(id)sender
{
    [self performSearch:sender];
}

- (void)performSearch:(id)sender
{
    NSString *query =
        [[_searchField stringValue]
            stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([query length] == 0) {
        [self clearResults];

        if (_delegate != nil &&
            [_delegate respondsToSelector:
                @selector(projectSearchPane:didRequestSearch:)]) {
            [_delegate projectSearchPane:self
                        didRequestSearch:@""];
        }

        return;
    }

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(projectSearchPane:didRequestSearch:)]) {
        [_delegate projectSearchPane:self
                    didRequestSearch:query];
    }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_results count];
}

- (id)tableView:(NSTableView *)tableView
    objectValueForTableColumn:(NSTableColumn *)tableColumn
                          row:(NSInteger)row
{
    if (row < 0 ||
        (NSUInteger)row >= [_results count]) {
        return @"";
    }

    NSDictionary *result =
        [_results objectAtIndex:(NSUInteger)row];

    NSString *identifier = [tableColumn identifier];

    if ([identifier isEqualToString:@"file"]) {
        NSString *path = [result objectForKey:@"path"];
        return (path != nil ? path : @"");
    }

    if ([identifier isEqualToString:@"line"]) {
        NSNumber *line = [result objectForKey:@"line"];
        return (line != nil ? [line stringValue] : @"");
    }

    if ([identifier isEqualToString:@"match"]) {
        NSString *text = [result objectForKey:@"text"];
        return (text != nil ? text : @"");
    }

    return @"";
}

- (void)activateSelectedResult:(id)sender
{
    NSInteger row = [_tableView clickedRow];

    if (row < 0)
        row = [_tableView selectedRow];

    if (row < 0 ||
        (NSUInteger)row >= [_results count]) {
        return;
    }

    NSDictionary *result =
        [_results objectAtIndex:(NSUInteger)row];

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(projectSearchPane:didActivateResult:)]) {
        [_delegate projectSearchPane:self
                   didActivateResult:result];
    }
}

- (void)dealloc
{
    [_searchField release];
    [_matchCaseButton release];
    [_wholeWordButton release];
    [_statusField release];
    [_tableView release];
    [_results release];

    [super dealloc];
}

@end
