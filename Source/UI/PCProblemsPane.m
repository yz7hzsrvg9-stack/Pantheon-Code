#import "PCProblemsPane.h"

static BOOL PCProblemIsFixable(NSDictionary *problem)
{
    NSString *severity=[[problem objectForKey:@"severity"] lowercaseString];
    return ([[problem objectForKey:@"file"] length]>0U && ([severity isEqual:@"finding"] || [severity isEqual:@"error"] || [severity isEqual:@"warning"]));
}

@interface PCProblemsPane (Private)
- (void)activateSelectedProblem:(id)sender;
- (void)fixSelectedProblem:(id)sender;
- (void)fixAllProblems:(id)sender;
- (void)openClickedProblem:(id)sender;
- (NSInteger)problemRowForAction;
- (NSString *)displayPathForProblem:(NSDictionary *)problem;
- (void)showSuggestionForSelection;
- (void)layoutSuggestion;
@end

@implementation PCProblemsPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _problems = [[NSArray alloc] init];
        _workspaceRoot = nil;
        _delegate = nil;

        _summaryField =
            [[NSTextField alloc]
                initWithFrame:NSMakeRect(8,
                                         NSHeight(frame) - 22,
                                         MAX(40.0, NSWidth(frame) - 176.0),
                                         18)];

        [_summaryField setEditable:NO];
        [_summaryField setSelectable:NO];
        [_summaryField setBordered:NO];
        [_summaryField setDrawsBackground:NO];
        [_summaryField setFont:
            [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [_summaryField setStringValue:@"No problems."];
        [_summaryField setAutoresizingMask:
            NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_summaryField];

        /* Fix sends the selected problem to Pantheon in the current Development task; Fix All sends every open one. */
        _fixAllButton=[[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-82.0,NSHeight(frame)-24.0,76.0,20.0)];
        _fixButton=[[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-162.0,NSHeight(frame)-24.0,76.0,20.0)];
        {
            NSButton *button; NSEnumerator *buttons=[[NSArray arrayWithObjects:_fixButton,_fixAllButton,nil] objectEnumerator];
            while ((button=[buttons nextObject])!=nil) {
                [button setBezelStyle:NSRoundRectBezelStyle]; [[button cell] setControlSize:NSSmallControlSize];
                [button setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
                [button setTarget:self]; [button setAutoresizingMask:NSViewMinXMargin|NSViewMinYMargin]; [button setEnabled:NO];
                [self addSubview:button];
            }
        }
        [_fixButton setTitle:@"Fix"]; [_fixButton setAction:@selector(fixSelectedProblem:)];
        [_fixAllButton setTitle:@"Fix All"]; [_fixAllButton setAction:@selector(fixAllProblems:)];

        NSScrollView *scroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(0,
                                         0,
                                         NSWidth(frame),
                                         MAX((CGFloat)1.0,
                                             NSHeight(frame) - 26.0))]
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
            @selector(activateSelectedProblem:)];
        [_tableView setAction:@selector(activateSelectedProblem:)];   /* one click goes to the code */
        {
            NSMenu *menu=[[[NSMenu alloc] initWithTitle:@"Problem"] autorelease];
            [[menu addItemWithTitle:@"Fix This Problem" action:@selector(fixSelectedProblem:) keyEquivalent:@""] setTarget:self];
            [[menu addItemWithTitle:@"Open in Editor" action:@selector(openClickedProblem:) keyEquivalent:@""] setTarget:self];
            [menu addItem:[NSMenuItem separatorItem]];
            [[menu addItemWithTitle:@"Fix All Problems" action:@selector(fixAllProblems:) keyEquivalent:@""] setTarget:self];
            [_tableView setMenu:menu];
        }

        /* 13 Dec (owner): the fix the review already wrote for the selected finding, shown under the list; hidden when
         * the selection has none.  Selectable, so it can be copied into the editor. */
        _suggestionScroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),0)];
        [_suggestionScroll setHasVerticalScroller:YES]; [_suggestionScroll setAutohidesScrollers:YES]; [_suggestionScroll setBorderType:NSBezelBorder];
        [_suggestionScroll setAutoresizingMask:NSViewWidthSizable|NSViewMaxYMargin];
        _suggestionView=[[NSTextView alloc] initWithFrame:[[_suggestionScroll contentView] bounds]];
        [_suggestionView setEditable:NO]; [_suggestionView setSelectable:YES]; [_suggestionView setRichText:YES];
        [_suggestionView setTextContainerInset:NSMakeSize(4.0,4.0)]; [_suggestionView setAutoresizingMask:NSViewWidthSizable];
        [_suggestionScroll setDocumentView:_suggestionView]; [_suggestionScroll setHidden:YES];
        [self addSubview:_suggestionScroll];
        NSTableColumn *marker =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"marker"] autorelease];

        [marker setWidth:24.0];
        [marker setMinWidth:24.0];
        [marker setMaxWidth:24.0];
        [[marker headerCell] setStringValue:@""];
        [_tableView addTableColumn:marker];

        NSTableColumn *severity =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"severity"] autorelease];

        [severity setWidth:74.0];   /* 13 Dec: room for "Build error", "Latent bug" */
        [[severity headerCell] setStringValue:@"Severity"];
        [_tableView addTableColumn:severity];

        NSTableColumn *file =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"file"] autorelease];

        [file setWidth:165.0];
        [[file headerCell] setStringValue:@"File"];
        [_tableView addTableColumn:file];

        NSTableColumn *line =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"line"] autorelease];

        [line setWidth:58.0];   /* "158–164" */
        [[line headerCell] setStringValue:@"Line"];
        [_tableView addTableColumn:line];

        /* 13 Dec (owner): which findings come with a suggested fix, before clicking */
        NSTableColumn *fix=[[[NSTableColumn alloc] initWithIdentifier:@"fix"] autorelease];
        [fix setWidth:30.0]; [fix setMinWidth:30.0]; [fix setMaxWidth:30.0];
        [[fix headerCell] setStringValue:@"Fix"]; [[fix headerCell] setAlignment:NSCenterTextAlignment]; [[fix dataCell] setAlignment:NSCenterTextAlignment];
        [fix setHeaderToolTip:@"A tick means the review wrote a suggested fix: select the row to see it"];
        [_tableView addTableColumn:fix];

        NSTableColumn *message =
            [[[NSTableColumn alloc]
                initWithIdentifier:@"message"] autorelease];

        [message setWidth:360.0];
        [[message headerCell] setStringValue:@"Message"];
        [_tableView addTableColumn:message];

        [scroll setDocumentView:_tableView];
        [self addSubview:scroll];
    }

    return self;
}

- (void)setDelegate:(id)delegate
{
    _delegate = delegate;
}

- (void)setNote:(NSString *)note
{
    [self setNote:note listIncomplete:NO];
}

- (void)setNote:(NSString *)note listIncomplete:(BOOL)incomplete
{
    if (note!=_note) { [_note release]; _note=[note copy]; }
    _listIncomplete=(incomplete && [_note length]>0U);
}

- (void)setProblems:(NSArray *)problems
      workspaceRoot:(NSString *)workspaceRoot
{
    NSArray *oldProblems = _problems;   /* copy first: the caller may pass the list shown now */
    NSString *oldRoot = _workspaceRoot;
    _problems =
        [(problems != nil ? problems : [NSArray array]) copy];
    _workspaceRoot = [workspaceRoot copy];
    [oldProblems release];
    [oldRoot release];

    NSUInteger errors = 0;
    NSUInteger warnings = 0;
    NSUInteger other = 0;
    NSUInteger findings = 0;
    NSUInteger fixed = 0;

    NSEnumerator *enumerator = [_problems objectEnumerator];
    NSDictionary *problem = nil;

    while ((problem = [enumerator nextObject]) != nil) {
        NSString *severity =
            [[problem objectForKey:@"severity"] lowercaseString];

        if ([severity isEqualToString:@"error"])
            errors++;
        else if ([severity isEqualToString:@"warning"])
            warnings++;
        else if ([severity isEqualToString:@"finding"])
            findings++;
        else if ([severity isEqualToString:@"fixed"])
            fixed++;
        else
            other++;
    }

    if ([_problems count] == 0) {
        [_summaryField setStringValue:(_listIncomplete ? _note : ([_note length]>0U ? [@"No problems. " stringByAppendingString:_note] : @"No problems."))];
    } else {
        NSMutableString *summary =
            [NSMutableString stringWithFormat:
                @"%lu error%@ • %lu warning%@",
                (unsigned long)errors,
                (errors == 1 ? @"" : @"s"),
                (unsigned long)warnings,
                (warnings == 1 ? @"" : @"s")];

        if (other > 0) {
            [summary appendFormat:@" • %lu diagnostic%@",
                (unsigned long)other,
                (other == 1 ? @"" : @"s")];
        }

        if (findings > 0) {
            /* Review findings from Pantheon's answer; double-click opens the code. */
            if (errors == 0 && warnings == 0 && other == 0) [summary setString:@""]; else [summary appendString:@" • "];
            [summary appendFormat:@"%lu finding%@ reported by Pantheon — click one to open the code", (unsigned long)findings, (findings == 1 ? @"" : @"s")];
        }
        if (fixed > 0) {
            if (errors == 0 && warnings == 0 && other == 0 && findings == 0) [summary setString:@""]; else [summary appendString:@" • "];
            [summary appendFormat:@"%lu fixed", (unsigned long)fixed];
        }
        if ([_note length]>0U) [summary appendFormat:@" • %@",_note];
        [_summaryField setStringValue:summary];
    }

    [_tableView reloadData];
    [self refreshFixControls];
    [self showSuggestionForSelection];
}

- (void)showSuggestionForSelection
{
    NSInteger row=[_tableView selectedRow];
    NSDictionary *problem=((row>=0 && (NSUInteger)row<[_problems count]) ? [_problems objectAtIndex:(NSUInteger)row] : nil);
    NSString *suggestion=[problem objectForKey:@"suggestion"];
    CGFloat height=0.0;
    NSArray *related=[problem objectForKey:@"related"];
    BOOL hasRelated=([related isKindOfClass:[NSArray class]] && [related count]>0U);
    BOOL hasSuggestion=([suggestion isKindOfClass:[NSString class]] && [suggestion length]>0U);
    BOOL reported=[[problem objectForKey:@"source"] isEqual:@"review"] && [[problem objectForKey:@"message"] isKindOfClass:[NSString class]];
    BOOL longOrClosed=reported && ([[problem objectForKey:@"message"] length]>100U || [[problem objectForKey:@"message"] rangeOfCharacterFromSet:[NSCharacterSet newlineCharacterSet]].location!=NSNotFound || [[problem objectForKey:@"reason"] length]>0U);
    if (hasSuggestion || hasRelated || longOrClosed) {   /* (Sol review 8) related places show even when there is no suggested fix */
        NSMutableAttributedString *text=[[[NSMutableAttributedString alloc] init] autorelease];
        NSFont *code=[NSFont fontWithName:@"Monaco" size:10.0];
        if (reported) {   /* 13 Dec (owner): the reported finding in full, and why it was closed */
            NSString *reason=[problem objectForKey:@"reason"];
            [text appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"%@%@%@",[problem objectForKey:@"message"],
                ([reason isKindOfClass:[NSString class]] && [reason length]>0U ? [@"\nReported fixed: " stringByAppendingString:reason] : @""),(hasSuggestion || hasRelated ? @"\n\n" : @"")]
                attributes:[NSDictionary dictionaryWithObject:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]] forKey:NSFontAttributeName]] autorelease]];
        }
        if (hasSuggestion) {
        [text appendAttributedString:[[[NSAttributedString alloc] initWithString:@"Suggested fix from the review (select to copy; Fix sends it to Pantheon):\n"
            attributes:[NSDictionary dictionaryWithObject:[NSFont boldSystemFontOfSize:[NSFont smallSystemFontSize]] forKey:NSFontAttributeName]] autorelease]];
        [text appendAttributedString:[[[NSAttributedString alloc] initWithString:suggestion
            attributes:[NSDictionary dictionaryWithObject:(code!=nil ? code : [NSFont userFixedPitchFontOfSize:10.0]) forKey:NSFontAttributeName]] autorelease]];
        }
        {   /* 13 Dec (owner): the other places the review tied to this problem */
            if (hasRelated)
                [text appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"%@Also involves: %@",(hasSuggestion ? @"\n\n" : @""),[related componentsJoinedByString:@", "]]
                    attributes:[NSDictionary dictionaryWithObject:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]] forKey:NSFontAttributeName]] autorelease]];
        }
        [[_suggestionView textStorage] setAttributedString:text];
        height=1.0;
    }
    [_suggestionScroll setHidden:(height<=0.0)];
    [self layoutSuggestion];
}

/* (Sol review 6) the split between the list and the fix follows the pane's size, not only the selection. */
- (void)resizeSubviewsWithOldSize:(NSSize)oldSize
{
    [super resizeSubviewsWithOldSize:oldSize];
    [self layoutSuggestion];
}

- (void)layoutSuggestion
{
    NSScrollView *list=[_tableView enclosingScrollView];
    CGFloat top=MAX((CGFloat)1.0,NSHeight([self bounds])-26.0), height=([_suggestionScroll isHidden] ? 0.0 : floor(MIN(160.0,top*0.5)));
    if (list==nil || _suggestionScroll==nil) return;
    [_suggestionScroll setFrame:NSMakeRect(0,0,NSWidth([self bounds]),height)];
    [_suggestionView setFrame:NSMakeRect(0,0,[_suggestionScroll contentSize].width,NSHeight([_suggestionView frame]))];
    [list setFrame:NSMakeRect(0,height,NSWidth([self bounds]),MAX((CGFloat)1.0,top-height))];
    [self setNeedsDisplay:YES];
}

- (void)refreshFixControls
{
    NSString *reason=([_delegate respondsToSelector:@selector(problemsPaneFixUnavailableReason:)] ? [_delegate problemsPaneFixUnavailableReason:self] : @"");
    NSUInteger fixable=0U; NSEnumerator *e=[_problems objectEnumerator]; NSDictionary *problem;
    while ((problem=[e nextObject])!=nil) if (PCProblemIsFixable(problem)) fixable++;
    NSInteger row=[_tableView selectedRow];
    BOOL rowFixable=(row>=0 && (NSUInteger)row<[_problems count] && PCProblemIsFixable([_problems objectAtIndex:(NSUInteger)row]));
    [_fixButton setEnabled:(reason==nil && rowFixable)];
    [_fixAllButton setEnabled:(reason==nil && fixable>0U)];
    NSString *tip=(reason!=nil && [reason length]>0U ? reason : nil);
    [_fixButton setToolTip:(tip!=nil ? tip : @"Ask Pantheon to fix the selected problem")];
    [_fixAllButton setToolTip:(tip!=nil ? tip : @"Ask Pantheon to fix every open problem")];
}

- (BOOL)validateMenuItem:(NSMenuItem *)item
{
    NSString *reason=([_delegate respondsToSelector:@selector(problemsPaneFixUnavailableReason:)] ? [_delegate problemsPaneFixUnavailableReason:self] : @"");
    NSInteger row=[self problemRowForAction];
    if ([item action]==@selector(openClickedProblem:)) return (row>=0);
    if ([item action]==@selector(fixSelectedProblem:)) return (reason==nil && row>=0 && PCProblemIsFixable([_problems objectAtIndex:(NSUInteger)row]));
    if ([item action]==@selector(fixAllProblems:)) return (reason==nil && [_fixAllButton isEnabled]);
    return YES;
}

- (NSInteger)problemRowForAction
{
    NSInteger row=[_tableView clickedRow];
    if (row<0) row=[_tableView selectedRow];
    return ((row>=0 && (NSUInteger)row<[_problems count]) ? row : -1);
}

- (void)fixSelectedProblem:(id)sender
{
    NSInteger row=[self problemRowForAction]; if (row<0) return;
    NSDictionary *problem=[_problems objectAtIndex:(NSUInteger)row];
    if (PCProblemIsFixable(problem) && [_delegate respondsToSelector:@selector(problemsPane:fixProblems:)])
        [_delegate problemsPane:self fixProblems:[NSArray arrayWithObject:problem]];
}

- (void)fixAllProblems:(id)sender
{
    NSMutableArray *open=[NSMutableArray array]; NSEnumerator *e=[_problems objectEnumerator]; NSDictionary *problem;
    while ((problem=[e nextObject])!=nil) if (PCProblemIsFixable(problem)) [open addObject:problem];
    if ([open count]>0U && [_delegate respondsToSelector:@selector(problemsPane:fixProblems:)]) [_delegate problemsPane:self fixProblems:open];
}

- (void)openClickedProblem:(id)sender
{
    NSInteger row=[self problemRowForAction]; if (row<0) return;
    if ([_delegate respondsToSelector:@selector(problemsPane:didActivateProblem:)]) [_delegate problemsPane:self didActivateProblem:[_problems objectAtIndex:(NSUInteger)row]];
}

- (void)selectProblemForFile:(NSString *)path line:(NSUInteger)line
{
    NSUInteger i;
    for (i=0U; i<[_problems count]; i++) {
        NSDictionary *problem=[_problems objectAtIndex:i];
        if ([[problem objectForKey:@"file"] isEqual:path] && [[problem objectForKey:@"line"] unsignedIntegerValue]==line) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO]; [_tableView scrollRowToVisible:(NSInteger)i];
            [self refreshFixControls]; return;
        }
    }
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification
{
    [self refreshFixControls];
    [self showSuggestionForSelection];
}

- (BOOL)tableView:(NSTableView *)tableView shouldEditTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row
{
    return NO;   /* the list is read-only: clicking a cell opens the code, it never starts editing */
}

- (NSArray *)problems
{
    return _problems;
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_problems count];
}

- (NSString *)displayPathForProblem:(NSDictionary *)problem
{
    NSString *path = [problem objectForKey:@"file"];

    if ([path length] == 0)
        return @"—";

    if (_workspaceRoot != nil &&
        [path hasPrefix:
            [_workspaceRoot stringByAppendingString:@"/"]]) {
        return [path substringFromIndex:
            [_workspaceRoot length] + 1];
    }

    return path;
}

- (id)tableView:(NSTableView *)tableView
    objectValueForTableColumn:(NSTableColumn *)tableColumn
                          row:(NSInteger)row
{
    if (row < 0 ||
        (NSUInteger)row >= [_problems count]) {
        return @"";
    }

    NSDictionary *problem =
        [_problems objectAtIndex:(NSUInteger)row];

    NSString *identifier = [tableColumn identifier];
    NSString *severity =
        [[problem objectForKey:@"severity"] lowercaseString];

    if ([identifier isEqualToString:@"marker"]) {
        if ([severity isEqualToString:@"error"])
            return @"●";

        if ([severity isEqualToString:@"warning"])
            return @"▲";

        if ([severity isEqualToString:@"finding"])
            return @"◆";

        if ([severity isEqualToString:@"fixed"])
            return @"✓";

        return @"•";
    }

    if ([identifier isEqualToString:@"severity"]) {
        if ([severity isEqualToString:@"error"])
            return @"Error";

        if ([severity isEqualToString:@"warning"])
            return @"Warning";

        if ([severity isEqualToString:@"finding"])   /* 13 Dec (owner): the kind the review gave, when it gave one */
            return ([[problem objectForKey:@"kind"] isKindOfClass:[NSString class]] ? [problem objectForKey:@"kind"] : @"Finding");

        if ([severity isEqualToString:@"fixed"])
            return ([[problem objectForKey:@"source"] isEqual:@"review"] ? @"Reported fixed" : @"Fixed");

        return @"Diagnostic";
    }

    if ([identifier isEqualToString:@"file"])
        return [self displayPathForProblem:problem];

    if ([identifier isEqualToString:@"line"]) {
        NSNumber *line = [problem objectForKey:@"line"];
        id last=[problem objectForKey:@"end_line"];
        if (line!=nil && [last respondsToSelector:@selector(integerValue)] && [last integerValue]>[line integerValue])
            return [NSString stringWithFormat:@"%@%C%@",[line stringValue],(unichar)0x2013,[last description]];
        return (line != nil ? [line stringValue] : @"—");
    }

    if ([identifier isEqualToString:@"fix"])
        return ([[problem objectForKey:@"suggestion"] isKindOfClass:[NSString class]] && [[problem objectForKey:@"suggestion"] length]>0U ? [NSString stringWithFormat:@"%C",(unichar)0x2713] : @"");

    if ([identifier isEqualToString:@"message"]) {
        NSString *message = [problem objectForKey:@"message"];
        return (message != nil ? message : @"");
    }

    return @"";
}

- (void)tableView:(NSTableView *)tableView
  willDisplayCell:(id)cell
   forTableColumn:(NSTableColumn *)tableColumn
              row:(NSInteger)row
{
    if (![[tableColumn identifier] isEqualToString:@"marker"])
        return;

    if (![cell respondsToSelector:@selector(setTextColor:)])
        return;   /* Xcode's icon cell: nothing to colour */

    if (row < 0 ||
        (NSUInteger)row >= [_problems count]) {
        return;
    }

    NSDictionary *problem =
        [_problems objectAtIndex:(NSUInteger)row];

    NSString *severity =
        [[problem objectForKey:@"severity"] lowercaseString];

    if ([severity isEqualToString:@"error"]) {
        [cell setTextColor:
            [NSColor colorWithCalibratedRed:0.55
                                      green:0.00
                                       blue:0.00
                                      alpha:1.0]];
    }
    else if ([severity isEqualToString:@"warning"]) {
        [cell setTextColor:
            [NSColor colorWithCalibratedRed:0.55
                                      green:0.30
                                       blue:0.00
                                      alpha:1.0]];
    }
    else {
        [cell setTextColor:[NSColor darkGrayColor]];
    }

    [cell setAlignment:NSCenterTextAlignment];
}

- (void)activateSelectedProblem:(id)sender
{
    NSInteger row = [_tableView clickedRow];

    if (row < 0)
        row = [_tableView selectedRow];

    if (row < 0 ||
        (NSUInteger)row >= [_problems count]) {
        return;
    }

    NSDictionary *problem =
        [_problems objectAtIndex:(NSUInteger)row];

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(problemsPane:didActivateProblem:)]) {
        [_delegate problemsPane:self
             didActivateProblem:problem];
    }
}

- (void)dealloc
{
    [_summaryField release];
    [_fixButton release];
    [_fixAllButton release];
    [_suggestionView release];
    [_suggestionScroll release];
    [_tableView release];
    [_problems release];
    [_note release];
    [_workspaceRoot release];

    [super dealloc];
}

@end
