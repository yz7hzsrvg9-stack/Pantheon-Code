#import "../UI/PCRegionalDate.h"
#import "PCW33TableSizing.h"
#import "PCBuildHistoryPane.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Build/PCBuildHistoryStore.h"

@interface PCBuildHistoryPane (Private)
- (void)showSelectedBuild;
- (NSString *)displayDateForDate:(NSDate *)date;
- (NSString *)displayTimeForDate:(NSDate *)date;
- (void)historyDisplayPreferencesChanged:(NSNotification *)notification;
@end

static NSString *PCBuildDisplayTruth(NSDictionary *result)
{
    id truth=[result objectForKey:@"build_truth_state"];
    if ([[result objectForKey:@"cancelled"] boolValue]) return @"STOPPED";
    if ([truth isKindOfClass:[NSString class]] && [truth length]>0U) return truth;
    id success=[result objectForKey:@"build_succeeded"];
    return ([success isKindOfClass:[NSNumber class]] ? ([success boolValue] ? @"SUCCEEDED" : @"FAILED") : @"UNKNOWN");
}

@implementation PCBuildHistoryPane
- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _builds = [[NSArray alloc] init];
        NSSplitView *split = [[[NSSplitView alloc] initWithFrame:[self bounds]] autorelease];
        [split setVertical:YES];
        [split setDividerStyle:NSSplitViewDividerStyleThin];
        [split setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];

        NSScrollView *historyScroll = [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0,0,255,NSHeight(frame))] autorelease];
        [historyScroll setHasVerticalScroller:YES];
        [historyScroll setHasHorizontalScroller:NO];
        [historyScroll setAutohidesScrollers:YES];
        [historyScroll setBorderType:NSBezelBorder];

        _tableView = [[NSTableView alloc] initWithFrame:[[historyScroll contentView] bounds]];
        [_tableView setRowHeight:20.0];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];

        NSArray *defs = [NSArray arrayWithObjects:
            [NSArray arrayWithObjects:@"result",@"Result",[NSNumber numberWithFloat:68.0],nil],
            [NSArray arrayWithObjects:@"date",@"Date",[NSNumber numberWithFloat:88.0],nil],
            [NSArray arrayWithObjects:@"time",@"Time",[NSNumber numberWithFloat:62.0],nil],
            [NSArray arrayWithObjects:@"errors",@"Err",[NSNumber numberWithFloat:42.0],nil],
            [NSArray arrayWithObjects:@"warnings",@"Warn",[NSNumber numberWithFloat:42.0],nil], nil];
        NSEnumerator *de = [defs objectEnumerator]; NSArray *d=nil;
        while ((d=[de nextObject]) != nil) {
            NSTableColumn *c=[[[NSTableColumn alloc] initWithIdentifier:[d objectAtIndex:0]] autorelease];
            [c setWidth:[[d objectAtIndex:2] floatValue]]; [[c headerCell] setStringValue:[d objectAtIndex:1]];
            [_tableView addTableColumn:c];
        }
        [historyScroll setDocumentView:_tableView]; PCW33ConfigureTable(_tableView,historyScroll,@"PantheonCode.Table.Build",@"result"); [split addSubview:historyScroll];

        NSScrollView *logScroll=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,395,NSHeight(frame))] autorelease];
        [logScroll setHasVerticalScroller:YES]; [logScroll setHasHorizontalScroller:YES];
        [logScroll setAutohidesScrollers:YES]; [logScroll setBorderType:NSBezelBorder];
        _logTextView=[[NSTextView alloc] initWithFrame:[[logScroll contentView] bounds]];
        [_logTextView setEditable:NO]; [_logTextView setSelectable:YES]; [_logTextView setRichText:NO];
        [_logTextView setFont:[NSFont userFixedPitchFontOfSize:10.0]];
        [_logTextView setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
        [_logTextView setString:@"No build has been run yet."];
        [logScroll setDocumentView:_logTextView]; [split addSubview:logScroll];
        [self addSubview:split]; [split adjustSubviews];
        if (NSWidth([split bounds]) > 620.0) [split setPosition:340.0 ofDividerAtIndex:0];
        else if (NSWidth([split bounds]) > 500.0) [split setPosition:300.0 ofDividerAtIndex:0];
        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(historyDisplayPreferencesChanged:)
                   name:PCPreferencesDidChangeNotification
                 object:nil];
    }
    return self;
}
- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    [_workspaceRoot release];
    _workspaceRoot=[[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath] copy];
    [_historyStore release];
    _historyStore=[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:_workspaceRoot];
    [self reloadHistory];
}
- (NSString *)displayDateForDate:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalDate(date);
}
- (NSString *)displayTimeForDate:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalTime(date);
}
- (void)historyDisplayPreferencesChanged:(NSNotification *)notification
{
    [_tableView reloadData];
}
- (void)reloadHistory
{
    NSString *failure=nil;
    NSArray *r=(_historyStore!=nil ? [_historyStore recentBuildsWithLimit:50 failure:&failure] : [NSArray array]);
    [_builds release]; _builds=[(r!=nil ? r : [NSArray array]) copy]; [_tableView reloadData];
    if (r==nil) {   /* Rev5 P11-03 (as the Tasks pane, W1-29-005): an unreadable history is reported, never shown as "no build" */
        [_logTextView setString:[NSString stringWithFormat:@"Build history could not be read: %@.",
            (failure!=nil ? failure : @"the retained build history could not be read")]];
        return;
    }
    if ([_builds count]>0) {
        [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
        [self showSelectedBuild];
    } else [_logTextView setString:@"No build has been run yet."];
}
- (void)showBuildResult:(NSDictionary *)result
{
    id root=[result objectForKey:@"workspace_root"], ident=[result objectForKey:@"build_identifier"];
    NSInteger oldRow; NSString *oldIdentifier;
    if (![root isKindOfClass:[NSString class]] || ![ident isKindOfClass:[NSString class]] || [ident length]==0U) return;
    if (![[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:_workspaceRoot])
        [self setWorkspaceRoot:root];
    oldRow=[_tableView selectedRow];
    oldIdentifier=(oldRow>=0 && (NSUInteger)oldRow<[_builds count] ? [[_builds objectAtIndex:(NSUInteger)oldRow] objectForKey:@"build_identifier"] : nil);
    NSString *failure=nil;
    NSArray *history=[_historyStore recentBuildsWithLimit:50 failure:&failure];
    NSMutableArray *merged=[NSMutableArray arrayWithArray:(history ?: [NSArray array])];
    NSUInteger selected=NSNotFound;
    for (NSUInteger i=0U;i<[merged count];i++) if ([[[merged objectAtIndex:i] objectForKey:@"build_identifier"] isEqual:ident]) { selected=i; break; }
    BOOL receiptFound=(selected!=NSNotFound);
    NSMutableDictionary *display=[NSMutableDictionary dictionaryWithDictionary:result];
    NSString *qualifier=([[result objectForKey:@"build_history_historical"] boolValue] ? @"This Build finished in its admitted historical workspace history." :
        (history==nil ? [NSString stringWithFormat:@"History read unavailable: %@",(failure ?: @"unknown error")] : (!receiptFound ? @"This build receipt was not found in the current history read." : (![[result objectForKey:@"build_history_persisted"] boolValue] ? @"History publication is not confirmed durable." : nil))));
    if(qualifier!=nil) [display setObject:qualifier forKey:@"_ui_history_diagnostic"];
    if (!receiptFound) { [merged insertObject:display atIndex:0U]; selected=0U; } else [merged replaceObjectAtIndex:selected withObject:display];
    if ([merged count]>50U) [merged removeObjectsInRange:NSMakeRange(50U,[merged count]-50U)];
    if ([oldIdentifier isKindOfClass:[NSString class]]) {
        for (NSUInteger i=0U;i<[merged count];i++) if ([[[merged objectAtIndex:i] objectForKey:@"build_identifier"] isEqual:oldIdentifier]) { selected=i; break; }
    }
    [_builds release]; _builds=[merged copy]; [_tableView reloadData];
    [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:selected] byExtendingSelection:NO];
    [self showSelectedBuild];

}
- (void)appendTranscriptText:(NSString *)text
{
    if (text==nil || [text length]==0U) return;
    NSTextStorage *s=[_logTextView textStorage];
    /* 13 Dec (owner): notes ran together ("…run yet.Opened workspace…") in a different font.  Each note starts on
     * its own line, in the log's own font, and the "no build" line is set apart from them. */
    NSString *old=[s string];
    if ([old isEqual:@"No build has been run yet."]) text=[@"\n\n" stringByAppendingString:text];
    else if ([old length]>0U && ![old hasSuffix:@"\n"]) text=[@"\n" stringByAppendingString:text];
    if (![text hasSuffix:@"\n"]) text=[text stringByAppendingString:@"\n"];
    NSDictionary *attributes=[NSDictionary dictionaryWithObject:[NSFont userFixedPitchFontOfSize:10.0] forKey:NSFontAttributeName];
    [s appendAttributedString:[[[NSAttributedString alloc] initWithString:text attributes:attributes] autorelease]];
    [_logTextView scrollRangeToVisible:NSMakeRange([[s string] length],0)];
}
- (BOOL)selectBuildIdentifier:(NSString *)identifier
{
    NSUInteger i; for (i=0;i<[_builds count];i++) {
        if ([[[_builds objectAtIndex:i] objectForKey:@"build_identifier"] isEqual:identifier]) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO]; [_tableView scrollRowToVisible:(NSInteger)i]; return YES;
        }
    }
    return NO;
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView { return (NSInteger)[_builds count]; }
- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row
{
    if (row<0 || (NSUInteger)row>=[_builds count]) return @"";
    NSDictionary *r=[_builds objectAtIndex:(NSUInteger)row]; NSString *i=[column identifier];
    if ([i isEqualToString:@"result"]) return [NSString stringWithFormat:@"%@%@",PCBuildDisplayTruth(r),([[r objectForKey:@"build_history_persisted"] boolValue] ? @"" : @" *")];
    if ([i isEqualToString:@"date"]) return [self displayDateForDate:[r objectForKey:@"recorded_at"]];
    if ([i isEqualToString:@"time"]) return [self displayTimeForDate:[r objectForKey:@"recorded_at"]];
    if ([i isEqualToString:@"errors"]) { NSNumber *v=[r objectForKey:@"error_count"]; return ([v isKindOfClass:[NSNumber class]]?[v stringValue]:@"—"); }
    if ([i isEqualToString:@"warnings"]) { NSNumber *v=[r objectForKey:@"warning_count"]; return ([v isKindOfClass:[NSNumber class]]?[v stringValue]:@"—"); }
    return @"";
}
- (void)tableView:(NSTableView *)tableView willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)column row:(NSInteger)row
{
    if (![[column identifier] isEqualToString:@"result"] || row<0 || (NSUInteger)row>=[_builds count]) return;
    NSDictionary *r=[_builds objectAtIndex:(NSUInteger)row];
    if ([[r objectForKey:@"cancelled"] boolValue] || ![[r objectForKey:@"build_succeeded"] isKindOfClass:[NSNumber class]])
        [cell setTextColor:[NSColor colorWithCalibratedWhite:(63.0/255.0) alpha:1.0]];
    else if ([[r objectForKey:@"build_succeeded"] boolValue]) [cell setTextColor:[NSColor colorWithCalibratedRed:0 green:(85.0/255.0) blue:0 alpha:1.0]];
    else [cell setTextColor:[NSColor colorWithCalibratedRed:(122.0/255.0) green:(31.0/255.0) blue:(31.0/255.0) alpha:1.0]];
}
- (void)tableViewSelectionDidChange:(NSNotification *)notification { [self showSelectedBuild]; }
- (void)showSelectedBuild
{
    NSInteger row=[_tableView selectedRow];
    NSDictionary *r; BOOL truncated=NO, logUnavailable; NSString *log;
    if (row<0 || (NSUInteger)row>=[_builds count]) return;
    r=[_builds objectAtIndex:(NSUInteger)row];
    log=[_historyStore logTextForBuildRecord:r maxBytes:131072 truncated:&truncated];
    logUnavailable=(log==nil);
    if (logUnavailable) {
        NSString *project = [r objectForKey:@"project"];
        NSString *configuration = [r objectForKey:@"configuration"];
        /* Rev5 P11-01 (reopens W1-28-013): the same three-way result the table shows (Stopped / Unknown / Passed / Failed). */
        NSString *resultText = PCBuildDisplayTruth(r);
        log=[NSString stringWithFormat:@"Build log is no longer available.\n\nProject: %@\nConfiguration: %@\nResult: %@\n",
            (project != nil ? project : @"—"),
            (configuration != nil ? configuration : @"—"),
            resultText];
    }
    else if (truncated) log=[NSString stringWithFormat:@"[Showing final 128 KB of retained build log]\n\n%@",log];
    if (logUnavailable && [[r objectForKey:@"_ui_admitted_transcript"] isKindOfClass:[NSString class]]) log=[NSString stringWithFormat:@"%@\n%@",log,[r objectForKey:@"_ui_admitted_transcript"]];
    id persisted=[r objectForKey:@"build_history_persisted"];
    NSString *history=([persisted isKindOfClass:[NSNumber class]] && [persisted boolValue] ? @"confirmed durable" : @"not confirmed durable");
    if ([[r objectForKey:@"_ui_history_diagnostic"] isKindOfClass:[NSString class]]) log=[NSString stringWithFormat:@"%@\n%@",[r objectForKey:@"_ui_history_diagnostic"],log];
    { id complete=[r objectForKey:@"diagnostic_capture_complete"]; NSString *source=[r objectForKey:@"diagnostic_capture_source"];
      id truncated=[r objectForKey:@"diagnostics_truncated"];   /* component audit C13-02: a bounded excerpt is not complete diagnostics */
      BOOL excerpt=([truncated isKindOfClass:[NSNumber class]] && [truncated boolValue]);
      NSString *capture=(![complete isKindOfClass:[NSNumber class]] || [source isEqual:@"none"] ? @"unavailable" : ([complete boolValue] && !excerpt ? @"complete" : @"partial"));
      log=[NSString stringWithFormat:@"Project scope: %@\nBuild: %@\nTruth: %@\nHistory: %@\nDiagnostics: %@\n\n%@",(_workspaceRoot ?: @"unknown"),([r objectForKey:@"build_identifier"] ?: @"unknown"),PCBuildDisplayTruth(r),history,capture,log]; }
    [_logTextView setString:log]; [_logTextView scrollRangeToVisible:NSMakeRange(0,0)];
}
- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_tableView release]; [_logTextView release]; [_builds release]; [_workspaceRoot release]; [_historyStore release];
    [super dealloc];
}
@end
