#import "../UI/PCRegionalDate.h"
#import "../UI/PCW33TableSizing.h"
#import "PCChangesPane.h"

static NSInteger PCChangesCompareEntries(id left, id right, void *context)
{
    NSDate *leftDate = [left objectForKey:@"eventDate"];
    NSDate *rightDate = [right objectForKey:@"eventDate"];

    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedAscending;
    if (rightDate == nil) return NSOrderedDescending;
    return [leftDate compare:rightDate];
}

static BOOL PCChangesSameEntry(NSDictionary *left, NSDictionary *right)
{
    NSString *kind = [left objectForKey:@"entryKind"];
    NSString *key = nil;
    if (![kind isEqual:[right objectForKey:@"entryKind"]] ||
        ![[left objectForKey:@"taskIdentifier"] isEqual:[right objectForKey:@"taskIdentifier"]]) return NO;
    if ([kind isEqual:@"edit"]) key = @"editIdentifier";
    else if ([kind isEqual:@"checkpoint"]) key = @"checkpointIdentifier";
    else if ([kind isEqual:@"operation"]) key = @"operationIdentifier";
    else return ([kind isEqual:@"task"] || [kind isEqual:@"recovery"]);
    return ([[left objectForKey:key] isKindOfClass:[NSString class]] &&
            [[left objectForKey:key] length] > 0 && [[left objectForKey:key] isEqual:[right objectForKey:key]]);
}

@interface PCChangesPane (Private)
- (void)rebuildEntries;
- (void)updateSummary;
- (void)updateSelectedDetail;
- (NSString *)shortTimeForDate:(NSDate *)date;
- (void)revertLast:(id)sender;
- (void)revertFile:(id)sender;
- (void)revertCheckpoint:(id)sender;
- (void)revertTask:(id)sender;
@end

@implementation PCChangesPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];

    if (self) {
        _edits = [[NSArray alloc] init];
        _checkpoints = [[NSArray alloc] init];
        _entries = [[NSArray alloc] init];
        _histories = [[NSArray alloc] init];

        _summaryField = [[NSTextField alloc]
            initWithFrame:NSMakeRect(
                8, NSHeight(frame) - 24,
                MAX((CGFloat)1.0, NSWidth(frame) - 16.0), 18)];

        [_summaryField setEditable:NO];
        [_summaryField setSelectable:YES];
        [_summaryField setBordered:NO];
        [_summaryField setDrawsBackground:NO];
        [_summaryField setFont:
            [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [_summaryField setStringValue:([_histories count]>0U && _taskManifest==nil ? @"Current Changes task unavailable; retained history is read-only." : @"No retained agent changes.")];
        [_summaryField setAutoresizingMask:
            NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_summaryField];

        /* 13 Dec (owner): the "Selected: <request> • time • state" line is gone.  The request is several lines for a
         * Fix, so only its first line fitted and the top of the next showed through; the list says which task it is. */
        [[_summaryField cell] setLineBreakMode:NSLineBreakByTruncatingTail];

        CGFloat right = NSWidth(frame) - 8.0;

        _revertTaskButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(
                right - 96.0, NSHeight(frame) - 56, 96, 26)];
        [_revertTaskButton setTitle:@"Revert Task"];
        [_revertTaskButton setBezelStyle:NSRoundedBezelStyle];
        [_revertTaskButton setTarget:self];
        [_revertTaskButton setAction:@selector(revertTask:)];
        [_revertTaskButton setAutoresizingMask:
            NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_revertTaskButton];

        right -= 104.0;

        _revertCheckpointButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(
                right - 124.0, NSHeight(frame) - 56, 124, 26)];
        [_revertCheckpointButton setTitle:@"Revert Checkpoint"];
        [_revertCheckpointButton setBezelStyle:NSRoundedBezelStyle];
        [_revertCheckpointButton setTarget:self];
        [_revertCheckpointButton setAction:@selector(revertCheckpoint:)];
        [_revertCheckpointButton setAutoresizingMask:
            NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_revertCheckpointButton];

        right -= 132.0;

        _revertFileButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(
                right - 90.0, NSHeight(frame) - 56, 90, 26)];
        [_revertFileButton setTitle:@"Revert File"];
        [_revertFileButton setBezelStyle:NSRoundedBezelStyle];
        [_revertFileButton setTarget:self];
        [_revertFileButton setAction:@selector(revertFile:)];
        [_revertFileButton setAutoresizingMask:
            NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_revertFileButton];

        right -= 98.0;

        _revertLastButton = [[NSButton alloc]
            initWithFrame:NSMakeRect(
                right - 96.0, NSHeight(frame) - 56, 96, 26)];
        [_revertLastButton setTitle:@"Revert Last"];
        [_revertLastButton setBezelStyle:NSRoundedBezelStyle];
        [_revertLastButton setTarget:self];
        [_revertLastButton setAction:@selector(revertLast:)];
        [_revertLastButton setAutoresizingMask:
            NSViewMinXMargin | NSViewMinYMargin];
        [self addSubview:_revertLastButton];

        NSSplitView *split = [[[NSSplitView alloc]
            initWithFrame:NSMakeRect(
                0, 0, NSWidth(frame),
                MAX((CGFloat)1.0, NSHeight(frame) - 60.0))]
            autorelease];

        [split setVertical:YES];
        [split setDividerStyle:NSSplitViewDividerStyleThin];
        [split setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];

        NSScrollView *tableScroll = [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 0, 260, 100)] autorelease];
        [tableScroll setHasVerticalScroller:YES];
        [tableScroll setHasHorizontalScroller:NO];
        [tableScroll setAutohidesScrollers:YES];
        [tableScroll setBorderType:NSBezelBorder];

        _tableView = [[NSTableView alloc]
            initWithFrame:[[tableScroll contentView] bounds]];
        [_tableView setRowHeight:20.0];
        [_tableView setUsesAlternatingRowBackgroundColors:YES];
        [_tableView setAllowsMultipleSelection:NO];
        [_tableView setDataSource:self];
        [_tableView setDelegate:self];

        NSTableColumn *itemColumn = [[[NSTableColumn alloc]
            initWithIdentifier:@"item"] autorelease];
        [itemColumn setWidth:190.0];
        [[itemColumn headerCell] setStringValue:@"Change"];
        [_tableView addTableColumn:itemColumn];

        NSTableColumn *stateColumn = [[[NSTableColumn alloc]
            initWithIdentifier:@"state"] autorelease];
        [stateColumn setWidth:68.0];
        [[stateColumn headerCell] setStringValue:@"State"];
        [_tableView addTableColumn:stateColumn];

        [tableScroll setDocumentView:_tableView]; PCW33ConfigureTable(_tableView,tableScroll,@"PantheonCode.Table.Changes",@"item");
        [split addSubview:tableScroll];

        NSScrollView *detailScroll = [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 0, 390, 100)] autorelease];
        [detailScroll setHasVerticalScroller:YES];
        [detailScroll setHasHorizontalScroller:YES];
        [detailScroll setAutohidesScrollers:YES];
        [detailScroll setBorderType:NSBezelBorder];

        _diffTextView = [[NSTextView alloc]
            initWithFrame:[[detailScroll contentView] bounds]];
        [_diffTextView setEditable:NO];
        [_diffTextView setSelectable:YES];
        [_diffTextView setRichText:YES];
        [_diffTextView setFont:[NSFont userFixedPitchFontOfSize:10.0]];
        [_diffTextView setAutoresizingMask:
            NSViewWidthSizable | NSViewHeightSizable];
        [_diffTextView setString:
            @"Select an edit or checkpoint to inspect it."];

        [detailScroll setDocumentView:_diffTextView];
        [split addSubview:detailScroll];
        [self addSubview:split];
        [split adjustSubviews];

        if (NSWidth([split bounds]) > 500.0)
            [split setPosition:260.0 ofDividerAtIndex:0];

        [self updateSummary];
    }

    return self;
}

- (void)setDelegate:(id)delegate
{
    _delegate = delegate;
}

- (void)setWorkspaceHeldByAgent:(BOOL)held
{
    _workspaceHeldByAgent = held;
    [self updateSummary];
}

- (void)setChangeHistories:(NSArray *)histories
{
    NSInteger selectedRow = [_tableView selectedRow];
    NSDictionary *selectedEntry = nil;
    if (selectedRow >= 0 && (NSUInteger)selectedRow < [_entries count])
        selectedEntry = [[_entries objectAtIndex:(NSUInteger)selectedRow] retain];
    [_histories release];
    _histories =
        [(histories != nil ? histories : [NSArray array]) copy];

    NSDictionary *latestHistory = nil;
    NSEnumerator *historyEnumerator = [_histories objectEnumerator];
    NSDictionary *candidateHistory = nil;

    while ((candidateHistory =
                [historyEnumerator nextObject]) != nil) {
        if ([[candidateHistory objectForKey:@"isLatestTask"] boolValue])
            latestHistory = candidateHistory;
    }

    [_taskManifest release];
    _taskManifest =
        [[latestHistory objectForKey:@"manifest"] copy];

    [_edits release];
    _edits =
        [[latestHistory objectForKey:@"edits"] copy];

    if (_edits == nil)
        _edits = [[NSArray alloc] init];

    [_checkpoints release];
    _checkpoints =
        [[latestHistory objectForKey:@"checkpoints"] copy];

    if (_checkpoints == nil)
        _checkpoints = [[NSArray alloc] init];

    [self rebuildEntries];
    [_tableView reloadData];
    [self updateSummary];

    if ([_entries count] > 0) {
        NSUInteger row = [_entries count] - 1;
        NSUInteger i;
        for (i = 0; i < [_entries count]; i++) {
            if (PCChangesSameEntry(selectedEntry, [_entries objectAtIndex:i])) { row = i; break; }
        }
        [_tableView selectRowIndexes:
            [NSIndexSet indexSetWithIndex:row]
               byExtendingSelection:NO];
        [self updateSelectedDetail];
        [self updateSummary];
    }
    else {
        [_diffTextView setString:
            @"No retained agent changes for this workspace."];
    }
    [selectedEntry release];
}

- (void)setChangeHistories:(NSArray *)histories failure:(NSString *)failure
{
    if ([failure length]>0U) {
        NSMutableArray *readOnly=[NSMutableArray array];
        NSArray *source=(histories != nil ? histories : _histories);
        for (NSDictionary *history in source) {
            NSMutableDictionary *row=[NSMutableDictionary dictionaryWithDictionary:history];
            [row setObject:[NSNumber numberWithBool:NO] forKey:@"isLatestTask"];
            [readOnly addObject:row];
        }
        [self setChangeHistories:readOnly];
        [_summaryField setStringValue:@"Changes history incomplete or unavailable."];
        [_diffTextView setString:failure];
    } else if (histories != nil) [self setChangeHistories:histories];
}

- (BOOL)selectEditIdentifier:(NSString *)editIdentifier taskIdentifier:(NSString *)taskIdentifier
{
    NSUInteger i; for (i=0;i<[_entries count];i++) {
        NSDictionary *entry=[_entries objectAtIndex:i];
        if ([[entry objectForKey:@"entryKind"] isEqual:@"edit"] && [[entry objectForKey:@"editIdentifier"] isEqual:editIdentifier] && [[entry objectForKey:@"taskIdentifier"] isEqual:taskIdentifier]) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO]; [_tableView scrollRowToVisible:(NSInteger)i]; return YES;
        }
    }
    return NO;
}

- (void)clearChanges
{
    [self setChangeHistories:[NSArray array]];
}

- (void)showChangesUnavailable:(NSString *)reason
{
    NSString *text = ([reason length] > 0U ? reason : @"The retained Changes history could not be read.");
    [self setChangeHistories:[NSArray array]];
    [_summaryField setStringValue:@"Changes history unavailable."];
    [_diffTextView setString:text];
}

- (void)rebuildEntries
{
    NSMutableArray *entries = [NSMutableArray array];

    NSEnumerator *historyEnumerator = [_histories objectEnumerator];
    NSDictionary *history = nil;

    while ((history = [historyEnumerator nextObject]) != nil) {
        NSDictionary *manifest = [history objectForKey:@"manifest"];
        NSArray *edits = [history objectForKey:@"edits"];
        NSArray *checkpoints = [history objectForKey:@"checkpoints"];
        NSString *taskIdentifier =
            [history objectForKey:@"taskIdentifier"];
        NSString *taskName = [manifest objectForKey:@"name"];
        NSString *taskState = ([manifest objectForKey:@"revertedAt"] != nil ? @"reverted" : nil);
        NSDate *taskCreated = [manifest objectForKey:@"created"];
        BOOL historyReadOnly =
            ![[history objectForKey:@"isLatestTask"] boolValue];
        if ([[manifest objectForKey:@"metadataUnreadable"] boolValue]) {
            [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"task",@"entryKind",taskIdentifier,@"taskIdentifier",
                [NSNumber numberWithBool:YES],@"metadataUnreadable",[NSNumber numberWithBool:YES],@"historyReadOnly",@"TASK_METADATA_UNREADABLE",@"reason",nil]];
        }

        if ([[history objectForKey:@"recoveryNeeded"] boolValue] && !historyReadOnly) {
            NSMutableDictionary *recovery=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"recovery",@"entryKind",taskIdentifier,@"taskIdentifier",[NSNumber numberWithBool:NO],@"historyReadOnly",nil];
            if (taskName!=nil) [recovery setObject:taskName forKey:@"taskName"];
            if (taskCreated!=nil) [recovery setObject:taskCreated forKey:@"taskCreated"];
            [entries addObject:recovery];
        }

        for (NSDictionary *operation in [history objectForKey:@"operations"]) {
            NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithDictionary:operation];
            [entry setObject:@"operation" forKey:@"entryKind"];
            [entry setObject:taskIdentifier forKey:@"taskIdentifier"];
            [entry setObject:[NSNumber numberWithBool:YES] forKey:@"historyReadOnly"];
            if (taskName!=nil) [entry setObject:taskName forKey:@"taskName"];
            if (taskCreated!=nil) [entry setObject:taskCreated forKey:@"taskCreated"];
            [entries addObject:entry];
        }
        NSEnumerator *editEnumerator = [edits objectEnumerator];
        NSDictionary *edit = nil;

        while ((edit = [editEnumerator nextObject]) != nil) {
            NSMutableDictionary *entry =
                [NSMutableDictionary dictionaryWithDictionary:edit];

            [entry setObject:@"edit" forKey:@"entryKind"];
            [entry setObject:[NSNumber numberWithBool:(historyReadOnly || [[edit objectForKey:@"metadataUnreadable"] boolValue])]
                      forKey:@"historyReadOnly"];

            if (taskIdentifier != nil)
                [entry setObject:taskIdentifier forKey:@"taskIdentifier"];
            if (taskName != nil)
                [entry setObject:taskName forKey:@"taskName"];
            if (taskState != nil)
                [entry setObject:taskState forKey:@"taskState"];
            if (taskCreated != nil)
                [entry setObject:taskCreated forKey:@"taskCreated"];

            NSDate *date = [edit objectForKey:@"completedAt"];
            if (date == nil)
                date = [edit objectForKey:@"retainedAt"];
            if (date != nil)
                [entry setObject:date forKey:@"eventDate"];

            [entries addObject:entry];
        }

        NSEnumerator *checkpointEnumerator =
            [checkpoints objectEnumerator];
        NSDictionary *checkpoint = nil;

        while ((checkpoint =
                    [checkpointEnumerator nextObject]) != nil) {
            NSMutableDictionary *entry =
                [NSMutableDictionary
                    dictionaryWithDictionary:checkpoint];

            [entry setObject:@"checkpoint" forKey:@"entryKind"];
            [entry setObject:[NSNumber numberWithBool:(historyReadOnly || [[checkpoint objectForKey:@"metadataUnreadable"] boolValue])]
                      forKey:@"historyReadOnly"];

            if (taskIdentifier != nil)
                [entry setObject:taskIdentifier forKey:@"taskIdentifier"];
            if (taskName != nil)
                [entry setObject:taskName forKey:@"taskName"];
            if (taskState != nil)
                [entry setObject:taskState forKey:@"taskState"];
            if (taskCreated != nil)
                [entry setObject:taskCreated forKey:@"taskCreated"];

            NSDate *date = [checkpoint objectForKey:@"createdAt"];
            if (date != nil)
                [entry setObject:date forKey:@"eventDate"];

            [entries addObject:entry];
        }
    }

    [entries sortUsingFunction:PCChangesCompareEntries context:NULL];

    [_entries release];
    _entries = [entries copy];
}

- (NSString *)shortTimeForDate:(NSDate *)date
{
    if (date == nil) return @"—";
    return [NSString stringWithFormat:@"%@ %@", PCRegionalDate(date), PCRegionalTime(date)];
}

- (void)updateSummary
{
    BOOL incompleteEdits = NO, inactiveSelected = NO;
    if ([_entries count] == 0) {
        [_summaryField setStringValue:@"No retained agent changes."];
        [_revertLastButton setEnabled:NO];
        [_revertFileButton setEnabled:NO];
        [_revertCheckpointButton setEnabled:NO];
        [_revertTaskButton setEnabled:NO];
        return;
    }

    [_summaryField setStringValue:
        [NSString stringWithFormat:
            @"Change history — %lu task%@%@",
            (unsigned long)[_histories count],
            ([_histories count] == 1 ? @"" : @"s"),
            (_taskManifest==nil ? @" • current task unavailable; history is read-only" : @"")]];

    NSInteger selected = [_tableView selectedRow];
    NSDictionary *entry =
        (selected >= 0 && (NSUInteger)selected < [_entries count]
            ? [_entries objectAtIndex:(NSUInteger)selected]
            : nil);

    BOOL anyActive = NO;
    NSEnumerator *enumerator = [_edits objectEnumerator];
    NSDictionary *candidate = nil;

    while ((candidate = [enumerator nextObject]) != nil) {
        if ([[candidate objectForKey:@"metadataUnreadable"] boolValue]) incompleteEdits=YES;
        else if ([[candidate objectForKey:@"active"] boolValue]) anyActive=YES;
    }

    BOOL historyReadOnly =
        (_workspaceHeldByAgent || entry == nil ||
         [[entry objectForKey:@"historyReadOnly"] boolValue]);

    inactiveSelected=([[entry objectForKey:@"entryKind"] isEqual:@"edit"] && ![[entry objectForKey:@"active"] boolValue]);
    [_revertLastButton setEnabled:(anyActive && !incompleteEdits && !historyReadOnly && !inactiveSelected)];
    [_revertTaskButton setEnabled:(anyActive && !incompleteEdits && !historyReadOnly && !inactiveSelected)];

    NSString *kind = [entry objectForKey:@"entryKind"];

    BOOL activeEdit =
        (!historyReadOnly &&
         [kind isEqualToString:@"edit"] &&
         [[entry objectForKey:@"active"] boolValue]);

    BOOL restorableCheckpoint =
        (!historyReadOnly &&
         [kind isEqualToString:@"checkpoint"] &&
         [[entry objectForKey:@"restorable"] boolValue]);

    [_revertFileButton setEnabled:activeEdit];
    [_revertCheckpointButton setEnabled:restorableCheckpoint];
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView
{
    return (NSInteger)[_entries count];
}

- (id)tableView:(NSTableView *)tableView
 objectValueForTableColumn:(NSTableColumn *)column
            row:(NSInteger)row
{
    if (row < 0 || (NSUInteger)row >= [_entries count])
        return @"";

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];
    NSString *kind = [entry objectForKey:@"entryKind"];
    NSString *identifier = [column identifier];

    if ([identifier isEqualToString:@"item"]) {
        if ([[entry objectForKey:@"metadataUnreadable"] boolValue]) return @"Retained metadata unavailable";
        if ([kind isEqualToString:@"checkpoint"]) {
            return [NSString stringWithFormat:
                @"Source checkpoint captured after Build — %@",
                [self shortTimeForDate:[entry objectForKey:@"createdAt"]]];
        }

        NSString *path = [entry objectForKey:@"relativePath"];
        return (path != nil ? path : @"");
    }

    if ([identifier isEqualToString:@"state"]) {
        if ([[entry objectForKey:@"metadataUnreadable"] boolValue]) return @"Unavailable";
        if ([kind isEqualToString:@"checkpoint"] && [entry objectForKey:@"retentionAvailable"]!=nil && ![[entry objectForKey:@"retentionAvailable"] boolValue]) return @"Unavailable";
        if ([[entry objectForKey:@"historyReadOnly"] boolValue])
            return @"Historical";

        if ([kind isEqualToString:@"checkpoint"]) {
            if ([[entry objectForKey:@"atCurrentState"] boolValue])
                return @"Current edit sequence";
            if ([[entry objectForKey:@"restorable"] boolValue])
                return @"Restorable";
            return @"Historical";
        }

        if ([[entry objectForKey:@"annotationUnavailable"] boolValue])
            return ([[entry objectForKey:@"active"] boolValue] ? @"Active; annotation unavailable" : @"Inactive; annotation unavailable");
        return ([[entry objectForKey:@"active"] boolValue] ? @"Active" : @"Inactive");
    }

    return @"";
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification
{
    [self updateSelectedDetail];
    [self updateSummary];
}

- (void)updateSelectedDetail
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_entries count]) {
        [_diffTextView setString:
            @"Select an edit or checkpoint to inspect it."];
        return;
    }

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];
    NSString *kind = [entry objectForKey:@"entryKind"];

    if ([[entry objectForKey:@"metadataUnreadable"] boolValue]) {
        [_diffTextView setString:[NSString stringWithFormat:@"Retained metadata is unavailable (%@).",([entry objectForKey:@"reason"] ?: @"unknown")]];
        return;
    }
    if ([kind isEqualToString:@"recovery"]) {
        [_diffTextView setString:@"An interrupted revert requires recovery. An explicit Revert action will acquire the workspace fence and revalidate recovery before changing source."];
        return;
    }
    if ([kind isEqualToString:@"operation"]) {
        NSMutableString *detail=[NSMutableString stringWithFormat:@"Retained operation summary: %@\n",([entry objectForKey:@"type"] ?: @"unavailable")];
        for (NSString *key in [NSArray arrayWithObjects:@"operationIdentifier",@"checkpointIdentifier",@"createdAt",@"completionQualification",nil])
            if ([entry objectForKey:key]!=nil) [detail appendFormat:@"%@: %@\n",key,[entry objectForKey:key]];
        for (NSString *path in [entry objectForKey:@"affectedPaths"]) [detail appendFormat:@"Affected: %@\n",path];
        [_diffTextView setString:detail];
        return;
    }
    if ([kind isEqualToString:@"checkpoint"]) {
        NSMutableString *detail = [NSMutableString string];

        [detail appendString:@"SOURCE CHECKPOINT CAPTURED AFTER BUILD\n\n"];
        if ([entry objectForKey:@"retentionAvailable"]!=nil && ![[entry objectForKey:@"retentionAvailable"] boolValue]) {
            [detail appendString:@"The retained checkpoint could not be confirmed durable and is unavailable for restore.\n"];
            [_diffTextView setString:detail]; return;
        }
        [detail appendString:@"The copies were captured after the Build; they do not establish the compiler inputs or that the source is known good.\n\n"];
        if ([[entry objectForKey:@"reason"] isEqual:@"build_passed"]) [detail appendString:@"Related Build outcome: passed\n"];
        [detail appendFormat:@"Created: %@\n",
            [self shortTimeForDate:[entry objectForKey:@"createdAt"]]];

        NSString *buildIdentifier = [entry objectForKey:@"buildIdentifier"];
        if ([buildIdentifier length] > 0)
            [detail appendFormat:@"Build: %@\n", buildIdentifier];

        NSString *checkpointIdentifier =
            [entry objectForKey:@"checkpointIdentifier"];
        if ([checkpointIdentifier length] > 0)
            [detail appendFormat:@"Checkpoint: %@\n", checkpointIdentifier];

        NSArray *files = [entry objectForKey:@"files"];
        [detail appendFormat:@"Files: %lu\n\n",
            (unsigned long)[files count]];

        NSEnumerator *enumerator = [files objectEnumerator];
        NSDictionary *file = nil;

        while ((file = [enumerator nextObject]) != nil) {
            [detail appendFormat:@"• %@\n",
                [file objectForKey:@"relativePath"]];
        }

        if ([[entry objectForKey:@"historyReadOnly"] boolValue]) {
            [detail appendString:@"\nThis task is historical and read-only. Checkpoint retention is shown separately from current-task restorability."];
        }
        else if ([[entry objectForKey:@"atCurrentState"] boolValue]) {
            [detail appendString:
                @"\nThis checkpoint matches the current retained edit sequence; current source bytes may differ."];
        }
        else if ([[entry objectForKey:@"restorable"] boolValue]) {
            [detail appendString:
                @"\nLater retained edits can be reverted back to this "
                 "retained edit sequence."];
        }
        else {
            [detail appendString:
                @"\nThis checkpoint is historical and is not directly "
                 "restorable from the current retained edit sequence."];
        }

        [_diffTextView setString:detail];
        [_diffTextView scrollRangeToVisible:NSMakeRange(0, 0)];
        return;
    }

    NSString *diff = [entry objectForKey:@"diff"];

    if ([diff length] == 0)
        diff = @"No textual diff is available for this edit.";

    NSMutableAttributedString *output =
        [[[NSMutableAttributedString alloc]
            initWithString:diff
                attributes:[NSDictionary dictionaryWithObjectsAndKeys:
                    [NSFont userFixedPitchFontOfSize:10.0],
                        NSFontAttributeName,
                    [NSColor controlTextColor],
                        NSForegroundColorAttributeName,
                    nil]] autorelease];

    NSString *string = [output string];
    NSUInteger location = 0;

    while (location < [string length]) {
        NSRange lineRange =
            [string lineRangeForRange:NSMakeRange(location, 0)];

        NSString *line = [string substringWithRange:lineRange];
        NSColor *color = nil;

        if ([line hasPrefix:@"+++"] || [line hasPrefix:@"---"]) {
            color = [NSColor colorWithCalibratedRed:(91.0 / 255.0)
                                              green:(44.0 / 255.0)
                                               blue:(111.0 / 255.0)
                                              alpha:1.0];
        }
        else if ([line hasPrefix:@"+"]) {
            color = [NSColor colorWithCalibratedRed:0.0
                                              green:(85.0 / 255.0)
                                               blue:0.0 alpha:1.0];
        }
        else if ([line hasPrefix:@"-"]) {
            color = [NSColor colorWithCalibratedRed:(122.0 / 255.0)
                                              green:(31.0 / 255.0)
                                               blue:(31.0 / 255.0)
                                              alpha:1.0];
        }

        if (color != nil) {
            [output addAttribute:NSForegroundColorAttributeName
                           value:color range:lineRange];
        }

        location = NSMaxRange(lineRange);
    }

    [[_diffTextView textStorage] setAttributedString:output];
    [_diffTextView scrollRangeToVisible:NSMakeRange(0, 0)];
}

- (void)revertLast:(id)sender
{
    BOOL anyActive=NO;
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_entries count]) {
        NSBeep();
        return;
    }

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];
    NSString *taskIdentifier = [entry objectForKey:@"taskIdentifier"];

    for (NSDictionary *candidate in _edits) {
        if ([[candidate objectForKey:@"metadataUnreadable"] boolValue]) { NSBeep(); return; }
        if ([[candidate objectForKey:@"active"] boolValue]) anyActive=YES;
    }
    if (!anyActive) { NSBeep(); return; }
    if ([[entry objectForKey:@"historyReadOnly"] boolValue] ||
        ([[entry objectForKey:@"entryKind"] isEqual:@"edit"] && ![[entry objectForKey:@"active"] boolValue]) ||
        [taskIdentifier length] == 0) {
        NSBeep();
        return;
    }

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(changesPane:didRequestRevertLastEditForTask:)]) {
        [_delegate changesPane:self
 didRequestRevertLastEditForTask:taskIdentifier];
    }
}

- (void)revertFile:(id)sender
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_entries count]) {
        NSBeep();
        return;
    }

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];

    if (![[entry objectForKey:@"entryKind"] isEqualToString:@"edit"] ||
        [[entry objectForKey:@"historyReadOnly"] boolValue] ||
        ![[entry objectForKey:@"active"] boolValue]) {
        NSBeep();
        return;
    }

    NSString *path = [entry objectForKey:@"relativePath"];
    NSString *taskIdentifier = [entry objectForKey:@"taskIdentifier"];

    if (_delegate != nil &&
        [path length] > 0 &&
        [taskIdentifier length] > 0 &&
        [_delegate respondsToSelector:
            @selector(changesPane:didRequestRevertFile:taskIdentifier:)]) {
        [_delegate changesPane:self
          didRequestRevertFile:path
                taskIdentifier:taskIdentifier];
    }
}

- (void)revertCheckpoint:(id)sender
{
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_entries count]) {
        NSBeep();
        return;
    }

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];

    if (![[entry objectForKey:@"entryKind"] isEqualToString:@"checkpoint"] ||
        [[entry objectForKey:@"historyReadOnly"] boolValue] ||
        ![[entry objectForKey:@"restorable"] boolValue]) {
        NSBeep();
        return;
    }

    NSString *identifier = [entry objectForKey:@"checkpointIdentifier"];
    NSString *taskIdentifier = [entry objectForKey:@"taskIdentifier"];

    if (_delegate != nil &&
        [identifier length] > 0 &&
        [taskIdentifier length] > 0 &&
        [_delegate respondsToSelector:
            @selector(changesPane:didRequestRevertCheckpoint:taskIdentifier:)]) {
        [_delegate changesPane:self
 didRequestRevertCheckpoint:identifier
               taskIdentifier:taskIdentifier];
    }
}

- (void)revertTask:(id)sender
{
    BOOL anyActive=NO;
    NSInteger row = [_tableView selectedRow];

    if (row < 0 || (NSUInteger)row >= [_entries count]) {
        NSBeep();
        return;
    }

    NSDictionary *entry = [_entries objectAtIndex:(NSUInteger)row];
    NSString *taskIdentifier = [entry objectForKey:@"taskIdentifier"];

    for (NSDictionary *candidate in _edits) {
        if ([[candidate objectForKey:@"metadataUnreadable"] boolValue]) { NSBeep(); return; }
        if ([[candidate objectForKey:@"active"] boolValue]) anyActive=YES;
    }
    if (!anyActive) { NSBeep(); return; }
    if ([[entry objectForKey:@"historyReadOnly"] boolValue] ||
        ([[entry objectForKey:@"entryKind"] isEqual:@"edit"] && ![[entry objectForKey:@"active"] boolValue]) ||
        [taskIdentifier length] == 0) {
        NSBeep();
        return;
    }

    if (_delegate != nil &&
        [_delegate respondsToSelector:
            @selector(changesPane:didRequestRevertTask:)]) {
        [_delegate changesPane:self didRequestRevertTask:taskIdentifier];
    }
}

- (void)dealloc
{
    [_summaryField release];
    [_tableView release];
    [_diffTextView release];
    [_revertLastButton release];
    [_revertFileButton release];
    [_revertCheckpointButton release];
    [_revertTaskButton release];
    [_edits release];
    [_checkpoints release];
    [_entries release];
    [_taskManifest release];
    [_histories release];
    [super dealloc];
}

@end
