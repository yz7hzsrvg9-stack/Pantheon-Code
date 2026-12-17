#import "../UI/PCRegionalDate.h"
#import "PCW33TableSizing.h"
#import "PCDebuggerPane.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Debugger/PCDebuggerManager.h"
#import "../Runtime/PCRuntimeScenarioStore.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

static NSString *PCDebuggerTranscriptPresentation(NSDictionary *record)
{
    id path=[record objectForKey:@"transcript_path"];
    struct stat before,opened; int fd;
    if (![path isKindOfClass:[NSString class]] || ![path isAbsolutePath] ||
        lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return @"unavailable";
    fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return @"unavailable";
    BOOL available=(fstat(fd,&opened)==0 && S_ISREG(opened.st_mode) && opened.st_dev==before.st_dev && opened.st_ino==before.st_ino);
    if (close(fd)!=0) available=NO;
    if (!available) return @"unavailable";
    id complete=[record objectForKey:@"transcript_capture_complete"];
    return ([complete isKindOfClass:[NSNumber class]] && [complete boolValue] ? @"available" : @"incomplete");
}

static NSString *PCDebuggerRetentionPresentation(NSDictionary *record)
{
    id value=[record objectForKey:@"evidence_retention_complete"];
    if (![value isKindOfClass:[NSNumber class]]) return @"unavailable";
    return ([value boolValue] ? @"complete" : @"incomplete");
}

@interface PCDebuggerPane (Private)
- (void)debuggerDidUpdate:(NSNotification *)notification;
- (void)tableSelectionChanged:(NSNotification *)notification;
- (void)showRecord:(NSDictionary *)record;
- (void)layoutContentViews;
- (void)refreshTerminationAvailability;
- (void)terminatePressed:(id)sender;
- (void)terminateDebuggerWorker:(PCDebuggerManager *)manager;
- (void)terminateDebuggerFinished:(NSDictionary *)envelope;
- (NSString *)dateText:(NSDate *)date;
- (NSString *)timeText:(NSDate *)date;
- (void)appendDictionary:(NSDictionary *)dictionary
                   title:(NSString *)title
                  toText:(NSMutableString *)text;
@end

@implementation PCDebuggerPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _workspaceRoot = nil;
        _debuggerManager = nil;
        _records = [[NSArray alloc] init];

        _stateLabel = [[NSTextField alloc]
            initWithFrame:NSMakeRect(8, NSHeight(frame)-29, 185, 18)];
        [_stateLabel setEditable:NO];
        [_stateLabel setSelectable:NO];
        [_stateLabel setBordered:NO];
        [_stateLabel setDrawsBackground:NO];
        [_stateLabel setFont:[NSFont boldSystemFontOfSize:10.0]];
        [_stateLabel setStringValue:@"Debugger: DISCONNECTED"];
        [_stateLabel setAutoresizingMask:NSViewMaxXMargin | NSViewMinYMargin];
        [self addSubview:_stateLabel];

        _identityLabel = [[NSTextField alloc]
            initWithFrame:NSMakeRect(198, NSHeight(frame)-29,
                MAX((CGFloat)40.0, NSWidth(frame)-366.0), 18)];
        [_identityLabel setEditable:NO];
        [_identityLabel setSelectable:NO];
        [_identityLabel setBordered:NO];
        [_identityLabel setDrawsBackground:NO];
        [_identityLabel setFont:[NSFont systemFontOfSize:10.0]];
        [_identityLabel setTextColor:[NSColor darkGrayColor]];
        [_identityLabel setStringValue:@"No debugger target."];
        [_identityLabel setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_identityLabel];

        _terminateButton = [[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-162, NSHeight(frame)-32, 154, 24)];
        [_terminateButton setTitle:@"Terminate Debugger"];
        [_terminateButton setBezelStyle:NSRoundedBezelStyle];
        [_terminateButton setTarget:self]; [_terminateButton setAction:@selector(terminatePressed:)];
        [_terminateButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
        [_terminateButton setEnabled:NO]; [self addSubview:_terminateButton];

        _tableScrollView = [[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, NSHeight(frame)-98, NSWidth(frame), 62)];
        [_tableScrollView setHasVerticalScroller:YES];
        [_tableScrollView setBorderType:NSBezelBorder];
        [_tableScrollView setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];

        _tableView = [[NSTableView alloc]
            initWithFrame:[[_tableScrollView contentView] bounds]];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];

        NSArray *columns = [NSArray arrayWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"kind", @"id", @"Type", @"title", [NSNumber numberWithFloat:74.0], @"width", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"date", @"id", @"Date", @"title", [NSNumber numberWithFloat:82.0], @"width", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"time", @"id", @"Time", @"title", [NSNumber numberWithFloat:56.0], @"width", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"state", @"id", @"State / Result", @"title", [NSNumber numberWithFloat:120.0], @"width", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"target", @"id", @"Target", @"title", [NSNumber numberWithFloat:175.0], @"width", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"task", @"id", @"Task", @"title", [NSNumber numberWithFloat:135.0], @"width", nil], nil];
        NSEnumerator *columnEnumerator = [columns objectEnumerator];
        NSDictionary *columnInfo = nil;
        while ((columnInfo = [columnEnumerator nextObject]) != nil) {
            NSTableColumn *column = [[[NSTableColumn alloc]
                initWithIdentifier:[columnInfo objectForKey:@"id"]] autorelease];
            [[column headerCell] setStringValue:[columnInfo objectForKey:@"title"]];
            [column setWidth:[[columnInfo objectForKey:@"width"] floatValue]];
            [_tableView addTableColumn:column];
        }
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];
        [_tableScrollView setDocumentView:_tableView]; PCW33ConfigureTable(_tableView,_tableScrollView,@"PantheonCode.Table.Debug",@"target");
        [self addSubview:_tableScrollView];

        [[NSNotificationCenter defaultCenter]
            addObserver:self selector:@selector(tableSelectionChanged:)
                   name:NSTableViewSelectionDidChangeNotification object:_tableView];
        [[NSNotificationCenter defaultCenter]
            addObserver:self selector:@selector(debuggerDidUpdate:)
                   name:PCDebuggerManagerDidUpdateNotification object:nil];

        _detailScrollView = [[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 0, NSWidth(frame), MAX((CGFloat)1.0, NSHeight(frame)-102.0))];
        [_detailScrollView setHasVerticalScroller:YES];
        [_detailScrollView setHasHorizontalScroller:YES];
        [_detailScrollView setBorderType:NSBezelBorder];
        [_detailScrollView setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];

        _detailTextView = [[NSTextView alloc]
            initWithFrame:[[_detailScrollView contentView] bounds]];
        [_detailTextView setEditable:NO];
        [_detailTextView setSelectable:YES];
        [_detailTextView setRichText:NO];
        [_detailTextView setFont:[NSFont userFixedPitchFontOfSize:10.0]];
        [_detailTextView setString:@"Debugger state, provenance and Runtime Scenario evidence will appear here."];
        [_detailScrollView setDocumentView:_detailTextView];
        [self addSubview:_detailScrollView];
        [self layoutContentViews];
    }
    return self;
}

- (void)layoutContentViews
{
    CGFloat width = NSWidth([self bounds]);
    CGFloat height = NSHeight([self bounds]);
    CGFloat available = MAX((CGFloat)1.0, height - 36.0);
    CGFloat tableHeight = 62.0;
    if (available > 100.0)
        tableHeight = MIN((CGFloat)210.0, MAX((CGFloat)62.0, available * 0.38));
    CGFloat tableY = height - 36.0 - tableHeight;
    [_tableScrollView setFrame:NSMakeRect(0, tableY, width, tableHeight)];
    [_detailScrollView setFrame:NSMakeRect(0, 0, width, MAX((CGFloat)1.0, tableY - 4.0))];
}

- (void)setFrameSize:(NSSize)newSize
{
    [super setFrameSize:newSize];
    [self layoutContentViews];
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    if (_workspaceRoot == workspaceRoot || [_workspaceRoot isEqualToString:workspaceRoot])
        return;
    [_workspaceRoot release];
    _workspaceRoot = [workspaceRoot copy];
    [self reloadData];
}

- (void)setDebuggerManager:(PCDebuggerManager *)manager
{
    if (_debuggerManager == manager) return;
    [_debuggerManager release];
    _debuggerManager = [manager retain];
    [self reloadData];
}

- (NSString *)dateText:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalDate(date);
}

- (NSString *)timeText:(NSDate *)date
{
    if (date == nil) return @"—";
    return PCRegionalTime(date);
}

- (void)reloadData
{
    [self refreshTerminationAvailability];
    NSMutableArray *combined = [NSMutableArray array];
    if ([_workspaceRoot length] > 0) {
        NSArray *debugRecords = (_debuggerManager != nil
            ? [_debuggerManager debuggerHistory] : [NSArray array]);
        if (debugRecords==nil) debugRecords=[NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"state",@"Debugger history is unavailable; workspace association is unknown.",@"message",nil]];
        NSEnumerator *debugEnumerator = [debugRecords objectEnumerator];
        NSDictionary *record = nil;
        while ((record = [debugEnumerator nextObject]) != nil) {
            NSMutableDictionary *copy = [NSMutableDictionary dictionaryWithDictionary:record];
            [copy setObject:@"Debugger" forKey:@"_record_kind"];
            id date = [record objectForKey:@"started_at"];
            if (date != nil) [copy setObject:date forKey:@"_display_date"];
            [combined addObject:copy];
        }

        NSArray *scenarios = [PCRuntimeScenarioStore scenariosForWorkspaceRoot:_workspaceRoot];
        if (scenarios==nil) scenarios=[NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"result",@"Scenario history is unavailable.",@"title",@"The retained scenario directory could not be read.",@"message",nil]];
        NSEnumerator *scenarioEnumerator = [scenarios objectEnumerator];
        while ((record = [scenarioEnumerator nextObject]) != nil) {
            NSMutableDictionary *copy = [NSMutableDictionary dictionaryWithDictionary:record];
            [copy setObject:@"Scenario" forKey:@"_record_kind"];
            id date = [record objectForKey:@"created_at"];
            if (date != nil) [copy setObject:date forKey:@"_display_date"];
            [combined addObject:copy];
        }
    }

    NSSortDescriptor *sort = [[[NSSortDescriptor alloc]
        initWithKey:@"_display_date" ascending:NO] autorelease];
    [combined sortUsingDescriptors:[NSArray arrayWithObject:sort]];
    [_records release];
    _records = [combined copy];
    [_tableView reloadData];
    if ([_tableView selectedRow] >= (NSInteger)[_records count]) [_tableView deselectAll:nil];
    [self showCurrentDebugger];
    if ([_tableView selectedRow] >= 0) [self tableSelectionChanged:nil];
}

- (void)showCurrentDebugger
{
    NSDictionary *status = (_debuggerManager != nil
        ? [_debuggerManager debuggerStatus] : nil);
    NSString *state = [status objectForKey:@"state"];
    [_stateLabel setStringValue:[NSString stringWithFormat:@"Debugger: %@",
        ([state length] > 0 ? state : @"DISCONNECTED")]];

    NSDictionary *record = [status objectForKey:@"record"];
    NSString *application = [[record objectForKey:@"application_path"] lastPathComponent];
    NSNumber *pid = [record objectForKey:@"inferior_pid"];
    NSString *architecture = [[[record objectForKey:@"provenance"] objectForKey:@"host_architecture"] description];
    if ([application length] > 0) {
        [_identityLabel setStringValue:[NSString stringWithFormat:@"%@%@%@",
            application,
            (pid != nil ? [NSString stringWithFormat:@" • PID %@", pid] : @""),
            ([architecture length] > 0 ? [NSString stringWithFormat:@" • %@", architecture] : @"")]];
    }
    else if ([pid intValue] > 0) {
        NSString *mode = [record objectForKey:@"mode"];
        [_identityLabel setStringValue:[NSString stringWithFormat:@"%@PID %@%@",
            ([mode isEqualToString:@"attach"] ? @"Attached " : @""), pid,
            ([architecture length] > 0 ? [NSString stringWithFormat:@" • %@", architecture] : @"")]];
    }
    else {
        [_identityLabel setStringValue:@"No debugger target."];
    }

    if ([_tableView selectedRow] < 0) {
        if (record != nil) [self showRecord:record];
        else [_detailTextView setString:@"No active debugger session. Previous debugger sessions and Runtime Scenarios appear above."];
    }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_records count];
}

- (id)tableView:(NSTableView *)tableView
 objectValueForTableColumn:(NSTableColumn *)tableColumn
            row:(NSInteger)row
{
    if (row < 0 || (NSUInteger)row >= [_records count]) return @"";
    NSDictionary *record = [_records objectAtIndex:(NSUInteger)row];
    NSString *column = [tableColumn identifier];
    NSString *kind = [record objectForKey:@"_record_kind"];
    NSDate *date = [record objectForKey:@"_display_date"];
    if ([column isEqualToString:@"kind"]) return kind;
    if ([column isEqualToString:@"date"]) return [self dateText:date];
    if ([column isEqualToString:@"time"]) return [self timeText:date];
    if ([column isEqualToString:@"state"]) {
        NSString *value = ([kind isEqualToString:@"Scenario"]
            ? [record objectForKey:@"result"] : [record objectForKey:@"state"]);
        if ([kind isEqualToString:@"Debugger"] && [[record objectForKey:@"recorded_state"] isEqual:value] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
            return [value stringByAppendingString:@" (current state unavailable)"];
        if ([kind isEqualToString:@"Scenario"]) {
            id captured=[record objectForKey:@"captured_evidence"];
            if ([captured isKindOfClass:[NSDictionary class]] && [captured objectForKey:@"debugger_identifier"]!=nil) {
                NSMutableArray *qualification=[NSMutableArray array];
                id complete=[captured objectForKey:@"transcript_capture_complete"];
                id retained=[captured objectForKey:@"evidence_retention_complete"];
                if (![complete isKindOfClass:[NSNumber class]]) [qualification addObject:@"capture unavailable"];
                else if (![complete boolValue]) [qualification addObject:@"capture incomplete"];
                if (![retained isKindOfClass:[NSNumber class]]) [qualification addObject:@"retention unavailable"];
                else if (![retained boolValue]) [qualification addObject:@"retention incomplete"];
                if ([qualification count]>0U) return [NSString stringWithFormat:@"%@ (%@)",
                    ([value length]>0 ? value : @"—"),[qualification componentsJoinedByString:@", "]];
            }
        }
        return ([value length] > 0 ? value : @"—");
    }
    if ([column isEqualToString:@"target"]) {
        NSString *value = ([kind isEqualToString:@"Scenario"]
            ? [record objectForKey:@"title"] : [[record objectForKey:@"application_path"] lastPathComponent]);
        return ([value length] > 0 ? value : @"—");
    }
    if ([column isEqualToString:@"task"]) {
        NSString *value = [record objectForKey:@"task_identifier"];
        return ([value length] > 0 ? value : @"—");
    }
    return @"";
}

- (void)tableSelectionChanged:(NSNotification *)notification
{
    NSInteger row = [_tableView selectedRow];
    if (row < 0 || (NSUInteger)row >= [_records count]) {
        [self showCurrentDebugger];
        return;
    }
    [self showRecord:[_records objectAtIndex:(NSUInteger)row]];
}

- (void)appendDictionary:(NSDictionary *)dictionary
                   title:(NSString *)title
                  toText:(NSMutableString *)text
{
    if (![dictionary isKindOfClass:[NSDictionary class]]) return;
    if ([title length] > 0) [text appendFormat:@"\n%@:\n", title];
    NSArray *keys = [[dictionary allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSEnumerator *enumerator = [keys objectEnumerator];
    NSString *key = nil;
    while ((key = [enumerator nextObject]) != nil) {
        id value = [dictionary objectForKey:key];
        if ([key hasPrefix:@"_"]) continue;
        [text appendFormat:@"  %@: %@\n", key, value];
    }
}

- (void)showRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return;
    NSString *kind = [record objectForKey:@"_record_kind"];
    NSMutableString *text = [NSMutableString string];
    if ([[record objectForKey:@"message"] isKindOfClass:[NSString class]] &&
        ([[record objectForKey:@"state"] isEqual:@"UNAVAILABLE"] || [[record objectForKey:@"result"] isEqual:@"UNAVAILABLE"])) {
        [_detailTextView setString:[record objectForKey:@"message"]]; return;
    }
    if ([kind isEqualToString:@"Scenario"]) {
        [text appendFormat:@"Runtime Scenario\n\nTitle: %@\nResult: %@\nReplayable: %@\n",
            ([record objectForKey:@"title"] != nil ? [record objectForKey:@"title"] : @"—"),
            ([record objectForKey:@"result"] != nil ? [record objectForKey:@"result"] : @"INCONCLUSIVE"),
            ([[record objectForKey:@"replayable"] boolValue] ? @"yes" : @"no — evidence foundation only")];
        NSArray *keys = [NSArray arrayWithObjects:@"preconditions", @"actions", @"settling_conditions", @"expected_observations", @"postconditions", nil];
        NSEnumerator *enumerator = [keys objectEnumerator];
        NSString *key = nil;
        while ((key = [enumerator nextObject]) != nil) {
            id value = [record objectForKey:key];
            if (value != nil) [text appendFormat:@"\n%@: %@\n", key, value];
        }
        [self appendDictionary:[record objectForKey:@"build_runtime_identity"] title:@"Build / runtime identity" toText:text];
        id captured=[record objectForKey:@"captured_evidence"];
        if ([captured isKindOfClass:[NSDictionary class]] && [captured objectForKey:@"debugger_identifier"]!=nil)
            [text appendFormat:@"\nTranscript: %@\nEvidence retention: %@\n",PCDebuggerTranscriptPresentation(captured),PCDebuggerRetentionPresentation(captured)];
        [self appendDictionary:captured title:@"Captured evidence" toText:text];
    }
    else {
        [text appendFormat:@"Debugger Session\n\nState: %@\nMode: %@\nTask: %@\nTarget: %@\nPID: %@\nStop reason: %@\nTranscript: %@\n",
            ([record objectForKey:@"state"] != nil ? [record objectForKey:@"state"] : @"—"),
            ([record objectForKey:@"mode"] != nil ? [record objectForKey:@"mode"] : @"—"),
            ([record objectForKey:@"task_identifier"] != nil ? [record objectForKey:@"task_identifier"] : @"—"),
            ([[record objectForKey:@"application_path"] lastPathComponent] != nil ? [[record objectForKey:@"application_path"] lastPathComponent] : @"—"),
            ([record objectForKey:@"inferior_pid"] != nil ? [record objectForKey:@"inferior_pid"] : @"—"),
            ([record objectForKey:@"stop_reason"] != nil ? [record objectForKey:@"stop_reason"] : @"—"),
            ([record objectForKey:@"transcript_path"] != nil ? [record objectForKey:@"transcript_path"] : @"—")];
        [text appendFormat:@"Transcript status: %@\nEvidence retention: %@\n",PCDebuggerTranscriptPresentation(record),PCDebuggerRetentionPresentation(record)];
        if ([[record objectForKey:@"recorded_state"] isEqual:[record objectForKey:@"state"]] && [[record objectForKey:@"message"] isKindOfClass:[NSString class]])
            [text appendFormat:@"%@\n",[record objectForKey:@"message"]];
        [self appendDictionary:[record objectForKey:@"provenance"] title:@"Provenance" toText:text];
        [self appendDictionary:[record objectForKey:@"last_stop_record"] title:@"Last stop record" toText:text];
    }
    [_detailTextView setString:text];
}

- (void)debuggerDidUpdate:(NSNotification *)notification
{
    if (_debuggerManager != nil && [notification object] != _debuggerManager)
        return;
    [self reloadData];
}

- (void)refreshTerminationAvailability
{
    [_terminateButton setEnabled:(!_terminateInFlight && [_debuggerManager hasUnsettledOperation])];
}

- (void)terminatePressed:(id)sender
{
    (void)sender;
    if (_terminateInFlight || ![_debuggerManager hasUnsettledOperation]) { NSBeep(); return; }
    _terminateInFlight = YES;
    [self refreshTerminationAvailability];
    [NSThread detachNewThreadSelector:@selector(terminateDebuggerWorker:) toTarget:self withObject:_debuggerManager];
}

- (void)terminateDebuggerWorker:(PCDebuggerManager *)manager
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    NSDictionary *result = nil;
    @try { result = [manager terminateDebugger]; }
    @catch (NSException *exception) { result = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"ok", [exception reason], @"error", nil]; }
    [self performSelectorOnMainThread:@selector(terminateDebuggerFinished:) withObject:[NSDictionary dictionaryWithObjectsAndKeys:manager,@"manager",(result != nil ? result : [NSDictionary dictionary]),@"result",nil] waitUntilDone:NO];
    [pool drain];
}

- (void)terminateDebuggerFinished:(NSDictionary *)envelope
{
    _terminateInFlight = NO;
    if ([envelope objectForKey:@"manager"] != _debuggerManager) { [self refreshTerminationAvailability]; return; }
    NSDictionary *result = [envelope objectForKey:@"result"];
    if (![[result objectForKey:@"ok"] boolValue])
        NSRunAlertPanel(@"Unable to Terminate Debugger", @"%@", @"OK", nil, nil, ([result objectForKey:@"error"] ?: @"Debugger settlement could not be confirmed."));
    [self reloadData];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_workspaceRoot release];
    [_debuggerManager release];
    [_records release];
    [_stateLabel release];
    [_identityLabel release];
    [_terminateButton release];
    [_tableView release];
    [_tableScrollView release];
    [_detailTextView release];
    [_detailScrollView release];
    [super dealloc];
}

@end
