#import "../UI/PCRegionalDate.h"
#import "PCCommandsPane.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Terminal/PCCommandHistoryStore.h"

/* LT2 W1-28-009: the same 1 MiB as PCCommandRunner's PCCommandMaximumPresentedBytes, which sets *_presentation_truncated */
static const unsigned long long PCCommandsPaneMaximumShownLogBytes = (1024ULL * 1024ULL);
/* Only panes whose workspace was reopened while their command owner remained
 * live need this process-local presentation qualification. */
static NSMutableSet *PCCommandsPaneReopenedOwners = nil;

@interface PCCommandRunner (PCCommandsPaneCustody)
- (BOOL)ownerCustodySettled;
@end

static BOOL PCCommandsPaneOwnerUnsettled(PCCommandRunner *runner)
{
    if (runner==nil) return NO;
    if ([runner respondsToSelector:@selector(ownerCustodySettled)]) return ![runner ownerCustodySettled];
    return [runner isRunning];
}

static NSString *PCCommandDisplayedStatus(NSDictionary *record)
{
    id effective = [record objectForKey:@"execution_effective_status"];
    id state = [record objectForKey:@"state"];
    if ([effective isKindOfClass:[NSString class]] && [effective length] > 0) {
        if ([[record objectForKey:@"recorded_state"] isEqual:@"RUNNING"] && [state isEqual:@"RUNNING"] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
            return [NSString stringWithFormat:@"%@ — %@",effective,[record objectForKey:@"message"]];
        return effective;
    }
    return [NSString stringWithFormat:@"Legacy %@ (effective outcome unestablished)%@",
        ([state isKindOfClass:[NSString class]] && [state length] > 0 ? state : @"state unknown"),
        ([[record objectForKey:@"recorded_state"] isEqual:@"RUNNING"] && [state isEqual:@"RUNNING"] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]] ? [@" — " stringByAppendingString:[record objectForKey:@"message"]] : @"")];
}


@interface PCCommandsPane (Private)
- (void)runPressed:(id)sender;
- (void)stopPressed:(id)sender;
- (void)expandPressed:(id)sender;
- (void)tableSelectionChanged:(NSNotification *)notification;
- (void)showRecord:(NSDictionary *)record;
- (void)reloadHistoryPreservingStatus:(BOOL)preserveStatus;
- (NSString *)displayDate:(NSDate *)date;
- (NSString *)displayTime:(NSDate *)date;
- (void)layoutContentViews;
@end

@implementation PCCommandsPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _delegate = nil;
        _history = [[NSArray alloc] init];

        _commandField = [[NSTextField alloc]
            initWithFrame:NSMakeRect(8, NSHeight(frame)-31, MAX((CGFloat)140.0, NSWidth(frame)-274), 22)];
        [_commandField setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
        [_commandField setTarget:self];
        [_commandField setAction:@selector(runPressed:)];
        [self addSubview:_commandField];

        _runButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(NSWidth(frame)-258, NSHeight(frame)-33, 74, 24)];
        [_runButton setTitle:@"Run"];
        [_runButton setBezelStyle:NSRoundedBezelStyle];
        [_runButton setTarget:self];
        [_runButton setAction:@selector(runPressed:)];
        [_runButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_runButton];

        _stopButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(NSWidth(frame)-178, NSHeight(frame)-33, 74, 24)];
        [_stopButton setTitle:@"Stop"];
        [_stopButton setBezelStyle:NSRoundedBezelStyle];
        [_stopButton setTarget:self];
        [_stopButton setAction:@selector(stopPressed:)];
        [_stopButton setEnabled:NO];
        [_stopButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_stopButton];

        _expandButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(NSWidth(frame)-98, NSHeight(frame)-33, 78, 24)];
        [_expandButton setTitle:@"Expand"];
        [_expandButton setBezelStyle:NSRoundedBezelStyle];
        [_expandButton setTarget:self];
        [_expandButton setAction:@selector(expandPressed:)];
        [_expandButton setToolTip:@"Expand or restore the lower workspace pane. The split divider can also be dragged."];
        [_expandButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_expandButton];

        _statusLabel = [[NSTextField alloc]
            initWithFrame:NSMakeRect(8, NSHeight(frame)-52, NSWidth(frame)-16, 16)];
        [_statusLabel setEditable:NO];
        [_statusLabel setSelectable:NO];
        [_statusLabel setBordered:NO];
        [_statusLabel setDrawsBackground:NO];
        [_statusLabel setFont:[NSFont systemFontOfSize:10.0]];
        [_statusLabel setTextColor:[NSColor darkGrayColor]];
        [_statusLabel setStringValue:@"No commands yet. Run a local toolchain command to create the first record."];
        [_statusLabel setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_statusLabel];

        NSScrollView *tableScroll = [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, NSHeight(frame)-118, NSWidth(frame), 62)] autorelease];
        _historyScrollView = [tableScroll retain];
        [tableScroll setHasVerticalScroller:YES];
        [tableScroll setHasHorizontalScroller:YES];
        [tableScroll setBorderType:NSBezelBorder];
        [tableScroll setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];

        _tableView = [[NSTableView alloc] initWithFrame:[[tableScroll contentView] bounds]];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];

        NSArray *columns = [NSArray arrayWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"workspace_owner",@"id",@"Workspace owner",@"title",[NSNumber numberWithFloat:120],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"date",@"id",@"Date",@"title",[NSNumber numberWithFloat:82],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"time",@"id",@"Time",@"title",[NSNumber numberWithFloat:52],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"origin",@"id",@"Origin",@"title",[NSNumber numberWithFloat:55],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"command",@"id",@"Command",@"title",[NSNumber numberWithFloat:250],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"status",@"id",@"Result",@"title",[NSNumber numberWithFloat:190],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"exit",@"id",@"Exit",@"title",[NSNumber numberWithFloat:42],@"width",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"duration",@"id",@"Duration",@"title",[NSNumber numberWithFloat:65],@"width",nil], nil];
        NSEnumerator *enumerator = [columns objectEnumerator];
        NSDictionary *info = nil;
        while ((info = [enumerator nextObject]) != nil) {
            NSTableColumn *column = [[[NSTableColumn alloc]
                initWithIdentifier:[info objectForKey:@"id"]] autorelease];
            [[column headerCell] setStringValue:[info objectForKey:@"title"]];
            [column setWidth:[[info objectForKey:@"width"] floatValue]];
            [_tableView addTableColumn:column];
        }
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];
        [[NSNotificationCenter defaultCenter] addObserver:self
            selector:@selector(tableSelectionChanged:)
            name:NSTableViewSelectionDidChangeNotification object:_tableView];
        [tableScroll setDocumentView:_tableView];
        [self addSubview:tableScroll];

        NSScrollView *outputScroll = [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 0, NSWidth(frame), MAX((CGFloat)1.0, NSHeight(frame)-122))] autorelease];
        _outputScrollView = [outputScroll retain];
        [outputScroll setHasVerticalScroller:YES];
        [outputScroll setHasHorizontalScroller:YES];
        [outputScroll setBorderType:NSBezelBorder];
        [outputScroll setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
        _outputTextView = [[NSTextView alloc] initWithFrame:[[outputScroll contentView] bounds]];
        [_outputTextView setEditable:NO];
        [_outputTextView setSelectable:YES];
        [_outputTextView setRichText:NO];
        [_outputTextView setFont:[NSFont userFixedPitchFontOfSize:10.0]];
        [_outputTextView setString:@"No command output.\n"];
        [outputScroll setDocumentView:_outputTextView];
        [self addSubview:outputScroll];
        [self layoutContentViews];
    }
    return self;
}

- (void)layoutContentViews
{
    CGFloat width = NSWidth([self bounds]);
    CGFloat height = NSHeight([self bounds]);
    CGFloat available = MAX((CGFloat)1.0, height - 56.0);
    CGFloat historyHeight = 62.0;

    if (available > 90.0)
        historyHeight = MIN((CGFloat)220.0, MAX((CGFloat)62.0, available * 0.40));

    CGFloat historyY = height - 56.0 - historyHeight;
    CGFloat outputHeight = MAX((CGFloat)1.0, historyY - 4.0);

    [_historyScrollView setFrame:NSMakeRect(0, historyY, width, historyHeight)];
    [_outputScrollView setFrame:NSMakeRect(0, 0, width, outputHeight)];
}

- (void)setFrameSize:(NSSize)newSize
{
    [super setFrameSize:newSize];
    [self layoutContentViews];
}

- (void)setDelegate:(id<PCCommandsPaneDelegate>)delegate
{
    _delegate = delegate;
}

- (void)setExpanded:(BOOL)expanded
{
    [_expandButton setTitle:(expanded ? @"Restore" : @"Expand")];
}

- (void)expandPressed:(id)sender
{
    if (_delegate != nil && [_delegate respondsToSelector:@selector(commandsPaneDidRequestToggleExpansion:)])
        [_delegate commandsPaneDidRequestToggleExpansion:self];
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    if (PCCommandsPaneOwnerUnsettled(_runner)) {
        if (PCCommandsPaneReopenedOwners==nil) PCCommandsPaneReopenedOwners=[[NSMutableSet alloc] init];
        [PCCommandsPaneReopenedOwners addObject:[NSValue valueWithPointer:self]];
        if (_workspaceRoot!=workspaceRoot) { [_workspaceRoot release]; _workspaceRoot=[workspaceRoot copy]; }
        [_runButton setEnabled:NO]; [_stopButton setEnabled:YES];
        [_statusLabel setStringValue:@"A prior command remains unsettled; Stop remains available."];
        [_outputTextView setString:@"The prior command remains under its existing owner.\n"];
        [self reloadHistory];
        return;
    }
    [PCCommandsPaneReopenedOwners removeObject:[NSValue valueWithPointer:self]];
    if (_runner != nil) {
        [_runner setDelegate:nil];
        [_runner cancel];
    }

    [_workspaceRoot release];
    _workspaceRoot = [workspaceRoot copy];
    [_runner release];
    _runner = nil;
    if ([_workspaceRoot length] > 0) {
        _runner = [[PCCommandRunner alloc] initWithWorkspaceRoot:_workspaceRoot taskIdentifier:nil];
        [_runner setDelegate:self];
    }
    [_runButton setEnabled:(_runner!=nil && !PCCommandsPaneOwnerUnsettled(_runner))];
    [_stopButton setEnabled:(_runner!=nil && PCCommandsPaneOwnerUnsettled(_runner))];
    [_statusLabel setStringValue:@"Retained command history is available; current command identity is unavailable."];
    [_outputTextView setString:@"Select a retained command to view its output.\n"];
    [self reloadHistory];
    if ([_history count]>0U) [_tableView deselectAll:nil];
}


- (void)runCommand:(NSString *)command
{
    if ([PCCommandsPaneReopenedOwners containsObject:[NSValue valueWithPointer:self]] && !PCCommandsPaneOwnerUnsettled(_runner)) {
        [_runner setDelegate:nil]; [_runner release];
        _runner=([_workspaceRoot length]>0U ? [[PCCommandRunner alloc] initWithWorkspaceRoot:_workspaceRoot taskIdentifier:nil] : nil);
        [_runner setDelegate:self];
        [PCCommandsPaneReopenedOwners removeObject:[NSValue valueWithPointer:self]];
        [_runButton setEnabled:([_workspaceRoot length]>0U)]; [_stopButton setEnabled:NO];
        [_statusLabel setStringValue:@"The prior command has settled; retained history remains available."];
    }
    if ([_workspaceRoot length] == 0 || PCCommandsPaneOwnerUnsettled(_runner) || [command length] == 0) {
        NSBeep();
        return;
    }
    [_commandField setStringValue:command];
    [_runner runHumanShellCommand:command currentDirectory:_workspaceRoot];
}

- (void)runPressed:(id)sender
{
    [self runCommand:[_commandField stringValue]];
}

- (void)stopPressed:(id)sender
{
    [_runner cancel];
}

- (void)cancelActiveCommandForShutdown
{
    [_runner cancel];
}

/* Used by the existing application exit admission while this pane owns the
 * human command. It is the runner's custody, not a presentation flag. */
- (BOOL)hasUnsettledCommandOperation
{
    return PCCommandsPaneOwnerUnsettled(_runner);
}

- (void)commandRunnerDidStart:(id)runner record:(NSDictionary *)record
{
    if (_runner==nil || runner!=_runner) return;
    [_runButton setEnabled:NO];
    [_stopButton setEnabled:YES];
    [_statusLabel setStringValue:@"Command running…"];
}

- (void)commandRunnerDidFinish:(id)runner record:(NSDictionary *)record
{
    BOOL unsettled;
    if (_runner==nil || runner!=_runner) return;
    unsettled=PCCommandsPaneOwnerUnsettled(_runner);
    [_runButton setEnabled:!unsettled];
    [_stopButton setEnabled:unsettled];
    if ([PCCommandsPaneReopenedOwners containsObject:[NSValue valueWithPointer:self]]) {
        [_statusLabel setStringValue:(unsettled ? @"A prior command remains unsettled; Stop remains available." : @"The prior command has ended; retained history remains available.")];
        [_outputTextView setString:@"Select a retained command to view its output.\n"];
        [self reloadHistory];
        return;
    }
    if ([record objectForKey:@"not_started_message"] != nil) {   /* G5C16 Group 2 (PD-17): the audit record failed; nothing ran */
        [_statusLabel setStringValue:[NSString stringWithFormat:@"Command not started: %@",[record objectForKey:@"not_started_message"]]];
        [_outputTextView setString:[NSString stringWithFormat:@"%@\n", [record objectForKey:@"not_started_message"]]];
        return;
    }
    /* Rev5 closure S5 (W1-28-006, K2): the headline carries the run's effective outcome (residual processes, incomplete capture)
     * and says when its evidence was not fully retained, instead of the leader's exit alone. */
    {
        id retained = [record objectForKey:@"evidence_retention_complete"];
        NSString *retention = @"";
        if ([retained isKindOfClass:[NSNumber class]] && ![retained boolValue]) {
            id persistError = [record objectForKey:@"command_history_persistence_error"];
            retention = ([[record objectForKey:@"command_history_persisted"] isKindOfClass:[NSNumber class]] &&
                         ![[record objectForKey:@"command_history_persisted"] boolValue])
                ? [NSString stringWithFormat:@" • NOT RETAINED: the command record could not be saved%@",
                    ([persistError isKindOfClass:[NSString class]] ? [NSString stringWithFormat:@" (%@)", persistError] : @"")]
                : @" • logs not completely retained";
        }
        [_statusLabel setStringValue:[NSString stringWithFormat:@"Last command: %@ • exit %@%@",
            PCCommandDisplayedStatus(record),
            ([record objectForKey:@"exit_status"] != nil ? [record objectForKey:@"exit_status"] : @"—"),
            retention]];
    }
    [self reloadHistoryPreservingStatus:YES];
    if ([_history count] > 0) {
        [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
        [self showRecord:[_history objectAtIndex:0]];
    }
}

- (NSString *)displayDate:(NSDate *)date
{
    if (date == nil) return @"";
    return PCRegionalDate(date);
}

- (NSString *)displayTime:(NSDate *)date
{
    if (date == nil) return @"";
    return PCRegionalTime(date);
}

- (void)reloadHistory
{
    [self reloadHistoryPreservingStatus:NO];
}

- (void)reloadHistoryPreservingStatus:(BOOL)preserveStatus
{
    NSString *currentStatus = (preserveStatus ? [[_statusLabel stringValue] copy] : nil);
    [_history release];
    NSString *historyFailure = nil;
    NSArray *listed = [PCCommandHistoryStore historyForWorkspaceRoot:_workspaceRoot failure:&historyFailure];
    _history = [(listed != nil ? listed : [NSArray array]) retain];
    [_tableView reloadData];
    if (historyFailure != nil) {   /* Rev5 P11-03 (as the Tasks pane, W1-29-005): an unreadable history is reported, never shown as empty */
        BOOL priorOwner=([PCCommandsPaneReopenedOwners containsObject:[NSValue valueWithPointer:self]] && PCCommandsPaneOwnerUnsettled(_runner));
        NSString *notice=([listed count]>0U ? @"Command history is incomplete" : @"Command history could not be read");
        if (currentStatus != nil)
            [_statusLabel setStringValue:[NSString stringWithFormat:@"%@  %@: %@.", currentStatus, notice, historyFailure]];
        else
            [_statusLabel setStringValue:[NSString stringWithFormat:(priorOwner ? @"A prior command remains unsettled; Stop remains available. %@: %@." : @"%@: %@. Current command identity is unavailable."),notice,historyFailure]];
        if ([listed count]==0U && !priorOwner && !preserveStatus) [_outputTextView setString:@"Command history could not be read.\n"];
    }
    else if (!preserveStatus && [_history count] == 0 && !PCCommandsPaneOwnerUnsettled(_runner)) {
        [_statusLabel setStringValue:@"No commands yet. Run a local toolchain command to create the first record."];
        [_outputTextView setString:@"No command output.\n"];
    }
    [currentStatus release];
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_history count];
}

- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row
{
    if (row < 0 || (NSUInteger)row >= [_history count]) return @"";
    NSDictionary *record = [_history objectAtIndex:(NSUInteger)row];
    NSString *identifier = [column identifier];
    if ([identifier isEqualToString:@"workspace_owner"]) return @"Unverified";
    if ([identifier isEqualToString:@"date"]) return [self displayDate:[record objectForKey:@"started_at"]];
    if ([identifier isEqualToString:@"time"]) return [self displayTime:[record objectForKey:@"started_at"]];
    if ([identifier isEqualToString:@"origin"]) return ([record objectForKey:@"origin"] != nil ? [record objectForKey:@"origin"] : @"");
    if ([identifier isEqualToString:@"command"]) return ([record objectForKey:@"command"] != nil ? [record objectForKey:@"command"] : @"");
    if ([identifier isEqualToString:@"status"]) return PCCommandDisplayedStatus(record);
    if ([identifier isEqualToString:@"exit"]) return ([[record objectForKey:@"exit_status"] isKindOfClass:[NSNumber class]] ? [[record objectForKey:@"exit_status"] stringValue] : @"—");
    if ([identifier isEqualToString:@"duration"]) return ([[record objectForKey:@"duration_seconds"] isKindOfClass:[NSNumber class]] ? [NSString stringWithFormat:@"%.1fs", [[record objectForKey:@"duration_seconds"] doubleValue]] : @"—");
    return @"";
}

- (void)tableSelectionChanged:(NSNotification *)notification
{
    NSInteger row = [_tableView selectedRow];
    if (row >= 0 && (NSUInteger)row < [_history count])
        [self showRecord:[_history objectAtIndex:(NSUInteger)row]];
}

- (void)showRecord:(NSDictionary *)record
{
    BOOL stdoutAvailable=NO, stderrAvailable=NO, stdoutTruncated=NO, stderrTruncated=NO;
    NSMutableString *text = [NSMutableString stringWithString:@"This retained record matches the saved workspace path. Workspace ownership is unverified.\n"];
    [text appendFormat:@"Command: %@\nWorking directory: %@\nOrigin: %@\n",
        ([record objectForKey:@"command"] != nil ? [record objectForKey:@"command"] : @""),
        ([record objectForKey:@"working_directory"] != nil ? [record objectForKey:@"working_directory"] : @""),
        ([record objectForKey:@"origin"] != nil ? [record objectForKey:@"origin"] : @"")];
    if ([record objectForKey:@"task_identifier"] != nil)
        [text appendFormat:@"Task: %@\n", [record objectForKey:@"task_identifier"]];
    [text appendFormat:@"Result: %@\nExit: %@\nDuration: %@\n",
        PCCommandDisplayedStatus(record),
        ([[record objectForKey:@"exit_status"] isKindOfClass:[NSNumber class]] ? [record objectForKey:@"exit_status"] : @"—"),
        ([[record objectForKey:@"duration_seconds"] isKindOfClass:[NSNumber class]] ? [NSString stringWithFormat:@"%.2fs",[[record objectForKey:@"duration_seconds"] doubleValue]] : @"unavailable")];
    if ([[record objectForKey:@"recorded_state"] isEqual:@"RUNNING"] && [[record objectForKey:@"state"] isEqual:@"RUNNING"] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
        [text appendFormat:@"%@\n",[record objectForKey:@"message"]];
    if (([[record objectForKey:@"evidence_retention_complete"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"evidence_retention_complete"] boolValue]) ||
        ([[record objectForKey:@"command_history_persisted"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"command_history_persisted"] boolValue]) ||
        ([[record objectForKey:@"stdout_log_complete"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"stdout_log_complete"] boolValue]) ||
        ([[record objectForKey:@"stderr_log_complete"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"stderr_log_complete"] boolValue]) ||
        ([[record objectForKey:@"combined_log_complete"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"combined_log_complete"] boolValue]))
        [text appendString:@"Evidence retention incomplete.\n"];
    if ([[record objectForKey:@"stdout_presentation_available"] isEqual:[NSNumber numberWithBool:NO]])
        [text appendFormat:@"stdout command preview unavailable: %@\n", [record objectForKey:@"stdout_presentation_error"]];
    if ([[record objectForKey:@"stderr_presentation_available"] isEqual:[NSNumber numberWithBool:NO]])
        [text appendFormat:@"stderr command preview unavailable: %@\n", [record objectForKey:@"stderr_presentation_error"]];
    /* The local pane reads raw log tails independently of the command preview. */
    NSString *stdoutText = [PCCommandHistoryStore logTextForCommandRecord:record
                                                                      key:@"stdout_log_path"
                                                                 maxBytes:PCCommandsPaneMaximumShownLogBytes available:&stdoutAvailable truncated:&stdoutTruncated];
    NSString *stderrText = [PCCommandHistoryStore logTextForCommandRecord:record
                                                                      key:@"stderr_log_path"
                                                                 maxBytes:PCCommandsPaneMaximumShownLogBytes available:&stderrAvailable truncated:&stderrTruncated];
    if (!stdoutAvailable) [text appendString:@"stdout local log unavailable.\n"];
    if (!stderrAvailable) [text appendString:@"stderr local log unavailable.\n"];
    if ([stdoutText length] > 0) {
        [text appendFormat:@"\n--- stdout (raw local log%@; log: %@) ---\n", (stdoutTruncated ? @" tail truncated to 1 MiB" : @""), [record objectForKey:@"stdout_log_path"]];
        [text appendString:stdoutText];
    }
    if ([stderrText length] > 0) {
        [text appendFormat:@"\n--- stderr (raw local log%@; log: %@) ---\n", (stderrTruncated ? @" tail truncated to 1 MiB" : @""), [record objectForKey:@"stderr_log_path"]];
        [text appendString:stderrText];
    }
    [_outputTextView setString:text];
}

- (void)dealloc
{
    [PCCommandsPaneReopenedOwners removeObject:[NSValue valueWithPointer:self]];
    [[NSNotificationCenter defaultCenter] removeObserver:self];

    if (_runner != nil) {
        [_runner setDelegate:nil];
        [_runner cancel];
    }

    [_runner release];
    [_workspaceRoot release];
    [_history release];
    [_commandField release];
    [_runButton release];
    [_stopButton release];
    [_statusLabel release];
    [_tableView release];
    [_outputTextView release];
    [super dealloc];
}

@end
