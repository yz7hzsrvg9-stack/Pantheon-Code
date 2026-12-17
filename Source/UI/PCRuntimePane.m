#import "../UI/PCRegionalDate.h"
#import "PCRuntimePane.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Runtime/PCRuntimeHistoryStore.h"
#include <limits.h>

@interface NSObject (PCRuntimePaneDelegateInformal)
- (void)runtimePaneDidRequestLaunch:(id)pane;
- (void)runtimePaneDidRequestStop:(id)pane;
- (void)runtimePaneDidRequestToggleExpansion:(id)pane;
@end

@interface PCRuntimePane (Private)
- (void)launchPressed:(id)sender;
- (void)stopPressed:(id)sender;
- (void)expandPressed:(id)sender;
- (void)tableSelectionChanged:(NSNotification *)notification;
- (void)showRecord:(NSDictionary *)record;
- (NSString *)displayDateForDate:(NSDate *)date;
- (NSString *)displayTimeForDate:(NSDate *)date;
- (void)layoutContentViews;
@end

static BOOL PCRuntimePaneWaitObserved(NSDictionary *record)
{
    id launched=[record objectForKey:@"launched"], lost=[record objectForKey:@"wait_status_lost"];
    return ([launched isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)launched)==CFBooleanGetTypeID() && [launched boolValue] &&
        [lost isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)lost)==CFBooleanGetTypeID() && ![lost boolValue]);
}

static NSNumber *PCRuntimePaneObservedExit(NSDictionary *record)
{
    id status=[record objectForKey:@"termination_status"], signal=[record objectForKey:@"termination_signal"];
    if ([signal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signal)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)signal) && [signal longLongValue]>0 && [signal longLongValue]<=127) return nil;
    if (!PCRuntimePaneWaitObserved(record) || ![status isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)status)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)status) ||
        [status longLongValue]<0 || [status longLongValue]>INT_MAX) return nil;
    return status;
}

@implementation PCRuntimePane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];

    if (self) {
        _delegate = nil;
        _workspaceRoot = nil;
        _history = [[NSArray alloc] init];

        _launchButton =
            [[NSButton alloc]
                initWithFrame:NSMakeRect(8, NSHeight(frame)-32, 68, 24)];

        [_launchButton setTitle:@"Launch"];
        [_launchButton setEnabled:NO];
        [_launchButton setBezelStyle:NSRoundedBezelStyle];
        [_launchButton setTarget:self];
        [_launchButton setAction:@selector(launchPressed:)];
        [_launchButton setAutoresizingMask:
            NSViewMaxXMargin | NSViewMinYMargin];
        [self addSubview:_launchButton];

        _stopButton =
            [[NSButton alloc]
                initWithFrame:NSMakeRect(82, NSHeight(frame)-32, 58, 24)];

        [_stopButton setTitle:@"Stop"];
        [_stopButton setBezelStyle:NSRoundedBezelStyle];
        [_stopButton setTarget:self];
        [_stopButton setAction:@selector(stopPressed:)];
        [_stopButton setEnabled:NO];
        [_stopButton setAutoresizingMask:
            NSViewMaxXMargin | NSViewMinYMargin];
        [self addSubview:_stopButton];

        _expandButton =
            [[NSButton alloc]
                initWithFrame:NSMakeRect(NSWidth(frame)-90, NSHeight(frame)-32, 78, 24)];
        [_expandButton setTitle:@"Expand"];
        [_expandButton setBezelStyle:NSRoundedBezelStyle];
        [_expandButton setTarget:self];
        [_expandButton setAction:@selector(expandPressed:)];
        [_expandButton setToolTip:@"Expand or restore the lower workspace pane. The split divider can also be dragged."];
        [_expandButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_expandButton];

        _statusLabel =
            [[NSTextField alloc]
                initWithFrame:NSMakeRect(
                    150,
                    NSHeight(frame)-29,
                    MAX((CGFloat)100.0, NSWidth(frame)-246),
                    18)];

        [_statusLabel setEditable:NO];
        [_statusLabel setSelectable:NO];
        [_statusLabel setBordered:NO];
        [_statusLabel setDrawsBackground:NO];
        [_statusLabel setFont:[NSFont systemFontOfSize:10.0]];
        [_statusLabel setTextColor:[NSColor darkGrayColor]];
        [_statusLabel setStringValue:@"No runtime has been launched."];
        [_statusLabel setAutoresizingMask:
            NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_statusLabel];

        NSScrollView *tableScroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(
                    0,
                    NSHeight(frame)-97,
                    NSWidth(frame),
                    61)] autorelease];
        _historyScrollView = [tableScroll retain];

        [tableScroll setHasVerticalScroller:YES];
        [tableScroll setBorderType:NSBezelBorder];
        [tableScroll setAutoresizingMask:
            NSViewWidthSizable | NSViewMinYMargin];

        _tableView =
            [[NSTableView alloc]
                initWithFrame:[[tableScroll contentView] bounds]];

        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];

        NSArray *columns =
            [NSArray arrayWithObjects:
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"date", @"id", @"Date", @"title",
                    [NSNumber numberWithFloat:82.0], @"width", nil],
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"time", @"id", @"Time", @"title",
                    [NSNumber numberWithFloat:54.0], @"width", nil],
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"application", @"id", @"Application", @"title",
                    [NSNumber numberWithFloat:150.0], @"width", nil],
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"state", @"id", @"State", @"title",
                    [NSNumber numberWithFloat:90.0], @"width", nil],
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"exit", @"id", @"Exit", @"title",
                    [NSNumber numberWithFloat:45.0], @"width", nil],
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"duration", @"id", @"Duration", @"title",
                    [NSNumber numberWithFloat:72.0], @"width", nil],
                nil];

        NSEnumerator *columnEnumerator =
            [columns objectEnumerator];

        NSDictionary *columnInfo = nil;

        while ((columnInfo = [columnEnumerator nextObject]) != nil) {
            NSTableColumn *column =
                [[[NSTableColumn alloc]
                    initWithIdentifier:
                        [columnInfo objectForKey:@"id"]] autorelease];

            [[column headerCell]
                setStringValue:
                    [columnInfo objectForKey:@"title"]];

            [column setWidth:
                [[columnInfo objectForKey:@"width"] floatValue]];

            [_tableView addTableColumn:column];
        }

        [_tableView setDataSource:self];
        [_tableView setDelegate:self];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(tableSelectionChanged:)
                   name:NSTableViewSelectionDidChangeNotification
                 object:_tableView];

        [tableScroll setDocumentView:_tableView];
        [self addSubview:tableScroll];

        NSScrollView *detailScroll =
            [[[NSScrollView alloc]
                initWithFrame:NSMakeRect(
                    0,
                    0,
                    NSWidth(frame),
                    MAX((CGFloat)1.0, NSHeight(frame)-101))] autorelease];
        _detailScrollView = [detailScroll retain];

        [detailScroll setHasVerticalScroller:YES];
        [detailScroll setHasHorizontalScroller:YES];
        [detailScroll setBorderType:NSBezelBorder];
        [detailScroll setAutoresizingMask:
            NSViewWidthSizable | NSViewHeightSizable];

        _detailTextView =
            [[NSTextView alloc]
                initWithFrame:[[detailScroll contentView] bounds]];

        [_detailTextView setEditable:NO];
        [_detailTextView setSelectable:YES];
        [_detailTextView setRichText:NO];
        [_detailTextView setFont:
            [NSFont userFixedPitchFontOfSize:10.0]];
        [_detailTextView setString:
            @"Runtime output and retained evidence will appear here."];

        [detailScroll setDocumentView:_detailTextView];
        [self addSubview:detailScroll];
        [self layoutContentViews];
    }

    return self;
}

- (void)layoutContentViews
{
    CGFloat width = NSWidth([self bounds]);
    CGFloat height = NSHeight([self bounds]);
    CGFloat available = MAX((CGFloat)1.0, height - 36.0);
    CGFloat historyHeight = 61.0;

    if (available > 90.0)
        historyHeight = MIN((CGFloat)220.0, MAX((CGFloat)61.0, available * 0.40));

    CGFloat historyY = height - 36.0 - historyHeight;
    CGFloat detailHeight = MAX((CGFloat)1.0, historyY - 4.0);

    [_historyScrollView setFrame:NSMakeRect(0, historyY, width, historyHeight)];
    [_detailScrollView setFrame:NSMakeRect(0, 0, width, detailHeight)];
}

- (void)setFrameSize:(NSSize)newSize
{
    [super setFrameSize:newSize];
    [self layoutContentViews];
}

- (void)setExpanded:(BOOL)expanded
{
    [_expandButton setTitle:(expanded ? @"Restore" : @"Expand")];
}

- (void)expandPressed:(id)sender
{
    if (_delegate != nil && [_delegate respondsToSelector:@selector(runtimePaneDidRequestToggleExpansion:)])
        [_delegate runtimePaneDidRequestToggleExpansion:self];
}

- (void)setDelegate:(id<PCRuntimePaneDelegate>)delegate
{
    _delegate = delegate;
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    if (_workspaceRoot == workspaceRoot)
        return;

    [_workspaceRoot release];
    _workspaceRoot = [workspaceRoot copy];
    [self setHasEligibleProduct:NO];
    [_liveRuntimeRecords release]; _liveRuntimeRecords=nil;

    [self reloadHistory];
}

- (void)setRunning:(BOOL)running
{
    _running = running;
    [_launchButton setEnabled:(!running && _hasEligibleProduct && [_workspaceRoot length] > 0)];
    [_stopButton setEnabled:running];
}

- (void)setHasEligibleProduct:(BOOL)eligible
{
    _hasEligibleProduct = eligible;
    [_launchButton setEnabled:(!_running && eligible && [_workspaceRoot length] > 0)];
}

- (void)setStatusText:(NSString *)statusText
{
    [_statusLabel setStringValue:
        ([statusText length] > 0
            ? statusText
            : @"No runtime has been launched.")];
}

- (NSString *)displayDateForDate:(NSDate *)date
{
    if (date == nil) return @"";
    return PCRegionalDate(date);
}

- (NSString *)displayTimeForDate:(NSDate *)date
{
    if (date == nil) return @"";
    return PCRegionalTime(date);
}

/* Overlay only the existing owner's exact selected or live Runtime view. */
- (void)setLiveRuntimeRecords:(NSArray *)records
{
    NSMutableArray *accepted=[NSMutableArray array];
    for (id record in records) {
        if (![record isKindOfClass:[NSDictionary class]]) continue;
        NSString *workspace=[record objectForKey:@"workspace_root"], *identifier=[record objectForKey:@"runtime_identifier"], *state=[record objectForKey:@"state"];
        id persisted=[record objectForKey:@"runtime_history_persisted"];
        BOOL same=([workspace isKindOfClass:[NSString class]] && [_workspaceRoot isKindOfClass:[NSString class]] &&
            [[[workspace stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:[[_workspaceRoot stringByResolvingSymlinksInPath] stringByStandardizingPath]]);
        if (same && [state isKindOfClass:[NSString class]] && [identifier isKindOfClass:[NSString class]] && [identifier length]>0U &&
            (persisted==nil || ([persisted isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID()))) [accepted addObject:record];
    }
    {
        NSInteger row=[_tableView selectedRow];
        NSString *selected=(row>=0 && (NSUInteger)row<[_history count] ? [[_history objectAtIndex:(NSUInteger)row] objectForKey:@"runtime_identifier"] : nil);
        NSString *oldID=([_liveRuntimeRecords count]>0U ? [[_liveRuntimeRecords objectAtIndex:0] objectForKey:@"runtime_identifier"] : nil);
        NSString *newID=([accepted count]>0U ? [[accepted objectAtIndex:0] objectForKey:@"runtime_identifier"] : nil);
        if ([selected isKindOfClass:[NSString class]] && [selected isEqual:oldID] && ![selected isEqual:newID]) [_tableView deselectAll:nil];
    }
    [_liveRuntimeRecords release]; _liveRuntimeRecords=[accepted copy];
}

- (void)reloadHistory
{
    NSInteger previousRow=[_tableView selectedRow];
    NSString *selectedIdentifier=(previousRow>=0 && (NSUInteger)previousRow<[_history count] ? [[[_history objectAtIndex:(NSUInteger)previousRow] objectForKey:@"runtime_identifier"] copy] : nil);
    [_history release];

    NSString *historyFailure = nil;
    if ([_workspaceRoot length] > 0) {
        NSArray *listed = [PCRuntimeHistoryStore
            runtimeHistoryForWorkspaceRoot:_workspaceRoot failure:&historyFailure];
        _history = [(listed != nil ? listed : [NSArray array]) retain];
    }
    else {
        _history = [[NSArray alloc] init];
    }

    if ([_liveRuntimeRecords count]>0U) {
        NSMutableArray *projected=[NSMutableArray arrayWithArray:_history];
        for (NSDictionary *liveRecord in _liveRuntimeRecords) {
            NSString *liveID=[liveRecord objectForKey:@"runtime_identifier"];
            NSUInteger i; BOOL replaced=NO;
            for (i=0U;i<[projected count];i++) {
                NSDictionary *item=[projected objectAtIndex:i];
                NSString *itemWorkspace=[item objectForKey:@"workspace_root"];
                if ([[item objectForKey:@"runtime_identifier"] isEqual:liveID] && [itemWorkspace isKindOfClass:[NSString class]] &&
                    [[[itemWorkspace stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:[[_workspaceRoot stringByResolvingSymlinksInPath] stringByStandardizingPath]]) {
                    [projected replaceObjectAtIndex:i withObject:liveRecord]; replaced=YES; break;
                }
            }
            if (!replaced) [projected insertObject:liveRecord atIndex:0U];
        }
        [_history release]; _history=[projected copy];
    }
    [_tableView reloadData];
    if (selectedIdentifier!=nil) {
        BOOL found=NO;
        for (NSUInteger i=0U;i<[_history count];i++) if ([[[_history objectAtIndex:i] objectForKey:@"runtime_identifier"] isEqual:selectedIdentifier]) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];
            [self showRecord:[_history objectAtIndex:i]]; found=YES;
            break;
        }
        if (!found) { [_tableView deselectAll:nil]; [_detailTextView setString:@"Selected runtime history is unavailable."]; }
    } else if ([_liveRuntimeRecords count]>0U && [_history count]>0U) {
        NSString *liveID=[[_liveRuntimeRecords objectAtIndex:0] objectForKey:@"runtime_identifier"];
        for (NSUInteger i=0U;i<[_history count];i++) if ([[[_history objectAtIndex:i] objectForKey:@"runtime_identifier"] isEqual:liveID]) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];
            [self showRecord:[_history objectAtIndex:i]];
            break;
        }
    }
    [selectedIdentifier release];

    if (historyFailure != nil) {   /* Retain selected detail and independently qualify the census. */
        NSString *warning=[NSString stringWithFormat:([_history count]>0U ? @"Runtime history is incomplete: %@." : @"Runtime history could not be read: %@."), historyFailure];
        if ([_tableView selectedRow]>=0 && (NSUInteger)[_tableView selectedRow]<[_history count])
            [_detailTextView setString:[NSString stringWithFormat:@"%@\n%@",[_detailTextView string],warning]];
        else [_detailTextView setString:warning];
    }
    else if ([_history count] == 0) {
        [_detailTextView setString:
            @"No runtime history.\n"
             "Build the workspace, then choose Launch to run the newest built application."];
    }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_history count];
}

- (id)tableView:(NSTableView *)tableView
 objectValueForTableColumn:(NSTableColumn *)tableColumn
            row:(NSInteger)row
{
    if (row < 0 || (NSUInteger)row >= [_history count])
        return @"";

    NSDictionary *record =
        [_history objectAtIndex:(NSUInteger)row];

    NSString *identifier = [tableColumn identifier];

    if ([identifier isEqualToString:@"date"])
        return [self displayDateForDate:[record objectForKey:@"started_at"]];

    if ([identifier isEqualToString:@"time"])
        return [self displayTimeForDate:[record objectForKey:@"started_at"]];

    if ([identifier isEqualToString:@"application"]) {
        id value=[record objectForKey:@"application"];
        NSString *application=([value isKindOfClass:[NSString class]] ? value : @"");
        return ((_liveRuntimeRecords!=nil && [_liveRuntimeRecords indexOfObjectIdenticalTo:record]!=NSNotFound) ? application : [@"Unverified: " stringByAppendingString:application]);
    }

    if ([identifier isEqualToString:@"state"]) {
        NSString *state=([record objectForKey:@"state"] != nil ? [record objectForKey:@"state"] : @"");
        id persisted=[record objectForKey:@"runtime_history_persisted"];
        if ([[record objectForKey:@"recorded_state"] isEqual:state] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
            return [state stringByAppendingString:@" (current state unavailable)"];
        if ([_liveRuntimeRecords containsObject:record] && [persisted isKindOfClass:[NSNumber class]] &&
            CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID() && ![persisted boolValue])
            return [state stringByAppendingString:@" (history not confirmed durable)"];
        return state;
    }

    if ([identifier isEqualToString:@"exit"]) {
        NSNumber *status = PCRuntimePaneObservedExit(record);

        return (status != nil ? [status stringValue] : @"—");
    }

    if ([identifier isEqualToString:@"duration"]) {
        NSNumber *duration =
            [record objectForKey:@"duration_seconds"];

        return (duration != nil
            ? [NSString stringWithFormat:@"%.1fs", [duration doubleValue]]
            : @"—");
    }

    return @"";
}

- (void)tableSelectionChanged:(NSNotification *)notification
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_history count])
        return;

    [self showRecord:[_history objectAtIndex:(NSUInteger)row]];
}

- (void)showRecord:(NSDictionary *)record
{
    id persisted=[record objectForKey:@"runtime_history_persisted"];
    if (record == nil)
        return;

    NSMutableString *text = [NSMutableString string];
    if (_liveRuntimeRecords==nil || [_liveRuntimeRecords indexOfObjectIdenticalTo:record]==NSNotFound)
        [text appendString:@"This retained record was selected by workspace path. Workspace ownership is unverified.\n\n"];

    [text appendFormat:@"Application: %@\n",
        ([record objectForKey:@"application"] != nil
            ? [record objectForKey:@"application"] : @"")];

    [text appendFormat:@"State: %@\n",
        ([record objectForKey:@"state"] != nil
            ? [record objectForKey:@"state"] : @"")];
    if (([record objectForKey:@"recorded_state"] == nil || [[record objectForKey:@"recorded_state"] isEqual:[record objectForKey:@"state"]]) && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
        [text appendFormat:@"%@\n",[record objectForKey:@"message"]];
    if ([_liveRuntimeRecords containsObject:record] && [persisted isKindOfClass:[NSNumber class]] &&
        CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID() && ![persisted boolValue]) {
        [text appendString:@"Runtime outcome observed in this process; history retention was not confirmed durable.\n"];
        if ([[record objectForKey:@"runtime_history_persistence_error"] isKindOfClass:[NSString class]])
            [text appendFormat:@"History error: %@\n",[record objectForKey:@"runtime_history_persistence_error"]];
    }

    if ([record objectForKey:@"pid"] != nil)
        [text appendFormat:@"PID: %@\n", [record objectForKey:@"pid"]];

    if ([record objectForKey:@"task_identifier"] != nil)
        [text appendFormat:@"Task: %@\n",
            [record objectForKey:@"task_identifier"]];

    if ([record objectForKey:@"build_log_path"] != nil)
        [text appendFormat:@"Build log: %@\n",
            [record objectForKey:@"build_log_path"]];

    if ([record objectForKey:@"crash_log_path"] != nil) {
        [text appendFormat:@"Crash log candidate for Runtime %@: %@\nFilename, PID and time do not establish the exact process incarnation.\n",
            [record objectForKey:@"runtime_identifier"], [record objectForKey:@"crash_log_path"]];
    }
    if ([[record objectForKey:@"build_output_executable_sha256"] isKindOfClass:[NSString class]])
        [text appendString:@"Executable path and hash were checked before launch; executed-image identity is not established.\n"];

    NSDictionary *compatibility = [record objectForKey:@"target_compatibility"];
    if ([compatibility isKindOfClass:[NSDictionary class]]) {
        [text appendFormat:@"Target compatibility: %@\n",
            ([compatibility objectForKey:@"state"] != nil
                ? [compatibility objectForKey:@"state"] : @"INCONCLUSIVE")];
        if ([compatibility objectForKey:@"architectures"] != nil)
            [text appendFormat:@"Architectures: %@\n",
                [[compatibility objectForKey:@"architectures"] componentsJoinedByString:@", "]];
        if ([compatibility objectForKey:@"reason"] != nil)
            [text appendFormat:@"Compatibility evidence: %@\n",
                [compatibility objectForKey:@"reason"]];
    }

    if ([record objectForKey:@"system_log_evidence_path"] != nil)
        [text appendFormat:@"System log evidence: %@\n",
            [record objectForKey:@"system_log_evidence_path"]];

    if ([record objectForKey:@"application_log_evidence_path"] != nil)
        [text appendFormat:@"Application log evidence: %@\n",
            [record objectForKey:@"application_log_evidence_path"]];

    {
        NSNumber *status=PCRuntimePaneObservedExit(record);
        id signal=[record objectForKey:@"termination_signal"];
        [text appendFormat:@"Exit: %@\n",(status!=nil ? [status stringValue] : @"unavailable")];
        if (PCRuntimePaneWaitObserved(record) && [signal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signal)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)signal) && [signal longLongValue]>0 && [signal longLongValue]<=127)
            [text appendFormat:@"Termination signal: %@\n",signal];
        if ([[record objectForKey:@"wait_status_error"] isKindOfClass:[NSString class]])
            [text appendFormat:@"Wait status: %@\n",[record objectForKey:@"wait_status_error"]];
    }
    NSString *stdoutPath = [record objectForKey:@"stdout_log_path"];
    NSString *stderrPath = [record objectForKey:@"stderr_log_path"];

    [text appendFormat:@"\nstdout log:\n%@\n",
        (stdoutPath != nil ? stdoutPath : @"<not retained>")];

    [text appendFormat:@"\nstderr log:\n%@\n",
        (stderrPath != nil ? stderrPath : @"<not retained>")];

    /*
     * Keep UI inspection bounded even when a product produced a very large
     * retained log. Exact complete evidence remains on disk.
     */
    NSString *stdoutText =
        [PCRuntimeHistoryStore logTextForRuntimeRecord:record
                                                  key:@"stdout_log_path"
                                             maxBytes:(128ULL * 1024ULL)];

    NSString *stderrText =
        [PCRuntimeHistoryStore logTextForRuntimeRecord:record
                                                  key:@"stderr_log_path"
                                             maxBytes:(128ULL * 1024ULL)];

    {
        NSArray *texts=[NSArray arrayWithObjects:((id)stdoutText?:[NSNull null]),((id)stderrText?:[NSNull null]),nil];
        NSArray *streams=[NSArray arrayWithObjects:@"stdout",@"stderr",nil];
        NSArray *completeKeys=[NSArray arrayWithObjects:@"stdout_log_complete",@"stderr_log_complete",nil];
        NSArray *countKeys=[NSArray arrayWithObjects:@"stdout_bytes",@"stderr_bytes",nil];
        NSUInteger i;
        for (i=0U;i<2U;i++) {
            id value=[texts objectAtIndex:i], complete=[record objectForKey:[completeKeys objectAtIndex:i]], count=[record objectForKey:[countKeys objectAtIndex:i]];
            BOOL captureKnown=([complete isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)complete)==CFBooleanGetTypeID());
            BOOL countKnown=([count isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)count)!=CFBooleanGetTypeID() && !CFNumberIsFloatType((CFNumberRef)count) && [count longLongValue]>=0);
            [text appendFormat:@"\n--- %@ ---\n",[streams objectAtIndex:i]];
            [text appendFormat:@"Capture: %@. ",(!captureKnown ? @"unavailable" : ([complete boolValue] ? @"complete" : @"incomplete"))];
            if (value==[NSNull null]) { [text appendString:@"Output unavailable.\n"]; continue; }
            if (captureKnown && [complete boolValue] && countKnown)
                [text appendString:([count unsignedLongLongValue]>128ULL*1024ULL ? @"Earlier output omitted from bounded preview.\n" : @"Bounded preview includes the retained stream.\n")];
            else [text appendString:@"Bounded preview; exact truncation unavailable.\n"];
            [text appendString:([value length]>0U ? value : @"<empty output>\n")];
        }
    }

    [_detailTextView setString:text];
}

- (void)launchPressed:(id)sender
{
    if (_delegate != nil &&
        [_delegate respondsToSelector:@selector(runtimePaneDidRequestLaunch:)]) {
        [_delegate runtimePaneDidRequestLaunch:self];
    }
}

- (void)stopPressed:(id)sender
{
    if (_delegate != nil &&
        [_delegate respondsToSelector:@selector(runtimePaneDidRequestStop:)]) {
        [_delegate runtimePaneDidRequestStop:self];
    }
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];

    [_workspaceRoot release];
    [_history release];
    [_liveRuntimeRecords release];
    [_launchButton release];
    [_stopButton release];
    [_expandButton release];
    [_statusLabel release];
    [_tableView release];
    [_historyScrollView release];
    [_detailScrollView release];
    [_detailTextView release];

    [super dealloc];
}

@end
